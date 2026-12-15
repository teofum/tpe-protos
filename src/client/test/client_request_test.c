#include <arpa/inet.h>
#include <check.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <client/client.h>
#include <client/request.h>
#include <client/state.h>
#include <shared/admin_types.h>
#include <shared/types.h>
#include <shared/utils.h>

/*
 * The client hardcodes its transport setup (TCP socket to localhost:1081).
 * These wrappers replace only the socket creation/connection with a
 * socketpair, so the request path can be driven through the public API while
 * the test owns the server end. send() is wrapped to make partial writes and
 * EAGAIN deterministic.
 */

static bool use_socketpair;
static i32 server_fd = -1;
static usize send_limit;
static u32 send_eagain_count;

int __real_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol) {
  (void) domain;
  (void) type;
  (void) protocol;

  if (!use_socketpair) return __real_socket(domain, type, protocol);

  i32 sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
  server_fd = sv[1];
  return sv[0];
}

int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len) {
  (void) fd;
  (void) addr;
  (void) len;

  // The socketpair is already connected.
  return 0;
}

ssize_t __real_send(int fd, const void *buf, size_t len, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
  if (send_eagain_count > 0) {
    send_eagain_count--;
    errno = EAGAIN;
    return -1;
  }

  if (send_limit > 0 && len > send_limit) len = send_limit;
  return __real_send(fd, buf, len, flags);
}

/* -- Helpers --------------------------------------------------------------- */

static client *client_new() {
  client *cli = cl_init();
  ck_assert_ptr_nonnull(cli);
  return cli;
}

/**
 * Consume whatever bytes have been sent to the server side. The server fd is
 * nonblocking only through MSG_DONTWAIT, so EAGAIN means "nothing available".
 */
static usize server_drain(u8 *out, usize cap) {
  usize total = 0;

  while (total < cap) {
    isize n = recv(server_fd, out + total, cap - total, MSG_DONTWAIT);
    if (n > 0) {
      total += (usize) n;
      continue;
    }
    if (n == 0) break;
    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
    ck_abort_msg("server recv failed: %s", strerror(errno));
  }

  return total;
}

static client_request request_new(const u8 *data, usize len) {
  client_request req = {
    .data = malloc(len),
    .len = len,
  };
  ck_assert_ptr_nonnull(req.data);
  memcpy(req.data, data, len);
  return req;
}

/**
 * Complete the connection and authentication phases through the public API,
 * leaving the client in CS_READY with a fake server on the other end.
 */
static client *client_ready() {
  client *cli = client_new();

  ck_assert(cl_connect(cli, "user", "passwd"));
  ck_assert_int_eq(cl_state(cli), CS_HANDSHAKE);

  // Let the client write its auth request and check it reached the server.
  ck_assert(cl_select(cli));
  u8 auth[256];
  usize auth_len = server_drain(auth, sizeof(auth));
  ck_assert_uint_eq(
    auth_len,
    4 + 1 + 4 + 1 + 6
  ); // magic, ulen, user, plen, passwd

  const u8 reply[] = {'A', 'B', 'F', 'R', AR_SUCCESS, ROLE_MONITOR};
  ck_assert_int_eq(write(server_fd, reply, sizeof(reply)), sizeof(reply));

  ck_assert(cl_select(cli));
  ck_assert_int_eq(cl_state(cli), CS_READY);

  return cli;
}

static void client_destroy(client *cli) {
  cl_shutdown(cli);
  if (server_fd != -1) {
    close(server_fd);
    server_fd = -1;
  }
}

/* -- Tests ----------------------------------------------------------------- */

START_TEST(test_full_queue_rejects_without_modifying_request) {
  client *cli = client_ready();

  usize queued = 0;
  for (;;) {
    u8 value = (u8) queued;
    client_request req = request_new(&value, 1);
    if (!cl_push_request(cli, &req)) {
      free(req.data);
      break;
    }
    queued++;
    ck_assert_uint_lt(queued, 1024);
  }

  ck_assert_uint_gt(queued, 0);

  u8 rejected_value = 0xFF;
  client_request rejected = request_new(&rejected_value, 1);
  client_request before = rejected;

  ck_assert(!cl_push_request(cli, &rejected));
  ck_assert_mem_eq(&rejected, &before, sizeof(rejected));
  ck_assert(!cl_push_request(cli, &rejected));

  free(rejected.data);
  client_destroy(cli);
}
END_TEST

START_TEST(test_full_queue_preserves_all_queued_requests) {
  client *cli = client_ready();

  u8 expected[64];
  usize queued = 0;
  for (;;) {
    u8 value = (u8) queued;
    client_request req = request_new(&value, 1);
    if (!cl_push_request(cli, &req)) {
      free(req.data);
      break;
    }
    expected[queued++] = value;
    ck_assert_uint_lt(queued, sizeof(expected));
  }
  ck_assert_uint_gt(queued, 0);

  // The rejected request must not be written or replace a queued one.
  u8 rejected_value = 0xEE;
  client_request rejected = request_new(&rejected_value, 1);
  ck_assert(!cl_push_request(cli, &rejected));
  free(rejected.data);

  // The queue is full while the client is ready; the accepted requests must
  // still be sent in insertion order.
  u8 received[64];
  usize total = 0;
  for (usize i = 0; i < queued; i++) {
    ck_assert(cl_select(cli));
    usize n = server_drain(received + total, sizeof(received) - total);
    ck_assert_uint_eq(n, 1);
    ck_assert_uint_eq(received[total], expected[i]);
    total += n;
  }
  ck_assert_uint_eq(total, queued);

  client_destroy(cli);
}
END_TEST

START_TEST(test_requests_are_sent_in_order) {
  client *cli = client_ready();

  static const u8 payloads[][4] = {"one", "two", "six"};
  u8 expected[sizeof(payloads)];

  usize total = 0;
  for (usize i = 0; i < 3; i++) {
    client_request req = request_new(payloads[i], sizeof(payloads[i]) - 1);
    ck_assert(cl_push_request(cli, &req));
    memcpy(expected + total, payloads[i], sizeof(payloads[i]) - 1);
    total += sizeof(payloads[i]) - 1;
  }

  u8 received[32];
  usize got = 0;
  for (usize i = 0; i < 3; i++) {
    ck_assert(cl_select(cli));
    got += server_drain(received + got, sizeof(received) - got);
  }

  ck_assert_uint_eq(got, total);
  ck_assert_mem_eq(received, expected, total);

  client_destroy(cli);
}
END_TEST

START_TEST(test_partial_send_resumes_at_correct_offset) {
  client *cli = client_ready();

  const u8 payload[] = "abcdefghij";
  const usize payload_len = sizeof(payload) - 1;

  send_limit = 3;
  client_request req = request_new(payload, payload_len);
  ck_assert(cl_push_request(cli, &req));

  u8 received[32];
  usize got = 0;
  unsigned iterations = 0;

  while (got < payload_len) {
    ck_assert_uint_lt(iterations++, 100);
    ck_assert(cl_select(cli));

    usize n = server_drain(received + got, sizeof(received) - got);
    ck_assert_uint_le(n, payload_len - got);
    ck_assert_mem_eq(received + got, payload + got, n);
    got += n;
  }

  ck_assert_uint_eq(got, payload_len);
  ck_assert_mem_eq(received, payload, payload_len);

  send_limit = 0;
  client_destroy(cli);
}
END_TEST

START_TEST(test_send_eagain_retries_same_request) {
  client *cli = client_ready();

  const u8 payload[] = "retry";
  const usize payload_len = sizeof(payload) - 1;

  client_request req = request_new(payload, payload_len);
  ck_assert(cl_push_request(cli, &req));

  send_eagain_count = 2;

  u8 received[16];
  usize got = 0;
  unsigned iterations = 0;

  while (got < payload_len) {
    ck_assert_uint_lt(iterations++, 100);
    ck_assert(cl_select(cli));
    got += server_drain(received + got, sizeof(received) - got);
  }

  ck_assert_uint_eq(got, payload_len);
  ck_assert_mem_eq(received, payload, payload_len);

  client_destroy(cli);
}
END_TEST

START_TEST(test_request_after_queue_drains_is_sent) {
  client *cli = client_ready();

  const u8 first[] = "first";
  const u8 second[] = "second";
  const usize first_len = sizeof(first) - 1;
  const usize second_len = sizeof(second) - 1;

  client_request req = request_new(first, first_len);
  ck_assert(cl_push_request(cli, &req));

  u8 received[32];
  ck_assert(cl_select(cli));
  usize got = server_drain(received, sizeof(received));
  ck_assert_uint_eq(got, first_len);
  ck_assert_mem_eq(received, first, first_len);

  // The queue is now empty and the client has cleared its write interest.
  // A new submission must re-enable writes.
  req = request_new(second, second_len);
  ck_assert(cl_push_request(cli, &req));

  ck_assert(cl_select(cli));
  got = server_drain(received, sizeof(received));
  ck_assert_uint_eq(got, second_len);
  ck_assert_mem_eq(received, second, second_len);

  client_destroy(cli);
}
END_TEST

START_TEST(test_req_sessions_builds_list_request) {
  client *cli = client_ready();

  const u64 cursor = 0x0102030405060708ull;
  ck_assert(req_sessions(cli, cursor));

  ck_assert(cl_select(cli));
  u8 received[32];
  usize n = server_drain(received, sizeof received);
  ck_assert_uint_eq(n, 5 + 9);
  ck_assert_uint_eq(received[0], AM_LIST_SESSION);

  u32 dlen_net;
  memcpy(&dlen_net, received + 1, sizeof dlen_net);
  ck_assert_uint_eq(ntohl(dlen_net), 9);
  ck_assert_uint_eq(received[5], SESSIONS_MAX);

  u64 cursor_net;
  memcpy(&cursor_net, received + 6, sizeof cursor_net);
  ck_assert_uint_eq(ntohll(cursor_net), cursor);

  ck_assert(!req_sessions(NULL, 0));

  client_destroy(cli);
}
END_TEST

START_TEST(test_req_kill_session_builds_request) {
  client *cli = client_ready();
  cs_client cs = {0};

  const u64 session_id = 0x0102030405060708ull;
  ck_assert(req_kill_session(cli, &cs, session_id));
  ck_assert_uint_eq(cs.sessions.pending_kill_id, session_id);

  ck_assert(cl_select(cli));
  u8 received[32];
  usize n = server_drain(received, sizeof received);
  ck_assert_uint_eq(n, 5 + 8);
  ck_assert_uint_eq(received[0], AM_KILL_SESSION);

  u32 dlen_net;
  memcpy(&dlen_net, received + 1, sizeof dlen_net);
  ck_assert_uint_eq(ntohl(dlen_net), 8);

  u64 id_net;
  memcpy(&id_net, received + 5, sizeof id_net);
  ck_assert_uint_eq(ntohll(id_net), session_id);

  ck_assert(!req_kill_session(NULL, &cs, session_id));

  client_destroy(cli);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

static Suite *client_request_suite() {
  Suite *s = suite_create("client_request");
  TCase *tc = tcase_create("request_path");

  tcase_add_test(tc, test_full_queue_rejects_without_modifying_request);
  tcase_add_test(tc, test_full_queue_preserves_all_queued_requests);
  tcase_add_test(tc, test_requests_are_sent_in_order);
  tcase_add_test(tc, test_partial_send_resumes_at_correct_offset);
  tcase_add_test(tc, test_send_eagain_retries_same_request);
  tcase_add_test(tc, test_request_after_queue_drains_is_sent);
  tcase_add_test(tc, test_req_sessions_builds_list_request);
  tcase_add_test(tc, test_req_kill_session_builds_request);

  suite_add_tcase(s, tc);
  return s;
}

int main() {
  use_socketpair = true;

  SRunner *sr = srunner_create(client_request_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);

  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
