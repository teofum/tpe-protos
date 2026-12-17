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
#include <shared/admin_config.h>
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

START_TEST(test_get_and_set_config_wire_requests) {
  client *cli = client_ready();

  ck_assert(req_get_config(cli, AC_LOG_ENABLED));
  ck_assert(cl_select(cli));
  u8 received[32];
  usize got = server_drain(received, sizeof received);
  const u8 get_expected[] = {AM_GET_CONFIG, 0, 0, 0, 1, AC_LOG_ENABLED};
  ck_assert_uint_eq(got, sizeof get_expected);
  ck_assert_mem_eq(received, get_expected, got);

  ck_assert(req_get_config_batch(cli));
  ck_assert(cl_select(cli));
  got = server_drain(received, sizeof received);
  const u8 get_batch_expected[] = {AM_GET_CONFIG_BATCH, 0, 0, 0, 0};
  ck_assert_uint_eq(got, sizeof get_batch_expected);
  ck_assert_mem_eq(received, get_batch_expected, got);

  admin_config_value value =
    {.key = AC_LOG_PATH, .type = AC_STRING, .value.string = "new.log"};
  ck_assert(req_set_config(cli, &value));
  ck_assert(cl_select(cli));
  got = server_drain(received, sizeof received);
  const u8 set_expected[] = {
    AM_SET_CONFIG,
    0,
    0,
    0,
    10,
    AC_LOG_PATH,
    AC_STRING,
    7,
    'n',
    'e',
    'w',
    '.',
    'l',
    'o',
    'g'
  };
  ck_assert_uint_eq(got, sizeof set_expected);
  ck_assert_mem_eq(received, set_expected, got);

  client_destroy(cli);
}
END_TEST

START_TEST(test_req_sessions_builds_list_request) {
  client *cli = client_ready();

  const u64 cursor = 0x0102030405060708ull;
  ck_assert(req_sessions(cli, SESSIONS_MAX, cursor));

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

  ck_assert(!req_sessions(NULL, SESSIONS_MAX, 0));

  client_destroy(cli);
}
END_TEST

START_TEST(test_invalid_config_request_is_not_queued) {
  client *cli = client_ready();
  ck_assert(!req_get_config(cli, 0xFF));
  ck_assert(!req_get_config(cli, 0x01));
  ck_assert(!req_get_config(cli, 0x100));

  admin_config_value value =
    {.key = AC_LOG_PATH, .type = AC_U32, .value.number = 1};
  ck_assert(!req_set_config(cli, &value));
  value.key = 0x100;
  value.type = AC_STRING;
  memcpy(value.value.string, "path", sizeof "path");
  ck_assert(!req_set_config(cli, &value));
  u8 received[16];
  ck_assert_uint_eq(server_drain(received, sizeof received), 0);

  client_destroy(cli);
}
END_TEST

START_TEST(test_batch_set_config_wire_request) {
  client *cli = client_ready();
  const admin_config_value values[] = {
    {.key = AC_RELAY_BUFFER_SIZE, .type = AC_U32, .value.number = 16384},
    {.key = AC_LOG_ENABLED, .type = AC_BOOL, .value.boolean = false},
    {.key = AC_LOG_PATH, .type = AC_STRING, .value.string = "new.log"},
  };
  ck_assert(req_set_config_batch(cli, values, 3));
  ck_assert(cl_select(cli));

  u8 received[64];
  usize got = server_drain(received, sizeof received);
  const u8 expected[] = {
    AM_SET_CONFIG_BATCH,
    0,
    0,
    0,
    20,
    3,
    AC_RELAY_BUFFER_SIZE,
    AC_U32,
    0,
    0,
    0x40,
    0,
    AC_LOG_ENABLED,
    AC_BOOL,
    0,
    AC_LOG_PATH,
    AC_STRING,
    7,
    'n',
    'e',
    'w',
    '.',
    'l',
    'o',
    'g',
  };
  ck_assert_uint_eq(got, sizeof expected);
  ck_assert_mem_eq(received, expected, got);
  client_destroy(cli);
}
END_TEST

START_TEST(test_batch_set_config_rejects_duplicate_keys) {
  client *cli = client_ready();
  const admin_config_value values[] = {
    {.key = AC_LOG_ENABLED, .type = AC_BOOL, .value.boolean = false},
    {.key = AC_LOG_ENABLED, .type = AC_BOOL, .value.boolean = true},
  };
  ck_assert(!req_set_config_batch(cli, values, 0));
  ck_assert(!req_set_config_batch(cli, values, ADMIN_CONFIG_KEY_COUNT + 1));
  ck_assert(!req_set_config_batch(cli, values, 2));
  u8 received[16];
  ck_assert_uint_eq(server_drain(received, sizeof received), 0);
  client_destroy(cli);
}
END_TEST

static void assert_queued_wire(client *cli, const u8 *expected, usize len) {
  ck_assert(cl_select(cli));
  u8 received[64];
  ck_assert_uint_le(len, sizeof received);
  usize got = server_drain(received, sizeof received);
  ck_assert_uint_eq(got, len);
  ck_assert_mem_eq(received, expected, len);
}

START_TEST(test_user_method_wire_requests) {
  client *cli = client_ready();
  ck_assert(req_list_users(cli));
  const u8 list[] = {AM_LIST_USERS, 0, 0, 0, 0};
  assert_queued_wire(cli, list, sizeof list);

  ck_assert(req_create_user(cli, "bob", "secret", ROLE_MONITOR));
  const u8 create[] = {
    AM_CREATE_USER,
    0,
    0,
    0,
    12,
    3,
    'b',
    'o',
    'b',
    6,
    's',
    'e',
    'c',
    'r',
    'e',
    't',
    ROLE_MONITOR,
  };
  assert_queued_wire(cli, create, sizeof create);

  ck_assert(req_passwd_user(cli, "bob", "new"));
  const u8 passwd[] = {
    AM_PASSWD_USER,
    0,
    0,
    0,
    8,
    3,
    'b',
    'o',
    'b',
    3,
    'n',
    'e',
    'w',
  };
  assert_queued_wire(cli, passwd, sizeof passwd);

  ck_assert(req_grant_user(cli, "bob", ROLE_ADMIN));
  const u8 grant[] = {AM_GRANT_USER, 0, 0, 0, 5, 3, 'b', 'o', 'b', ROLE_ADMIN};
  assert_queued_wire(cli, grant, sizeof grant);

  ck_assert(req_delete_user(cli, "bob"));
  const u8 del[] = {AM_DELETE_USER, 0, 0, 0, 4, 3, 'b', 'o', 'b'};
  assert_queued_wire(cli, del, sizeof del);
  client_destroy(cli);
}
END_TEST

START_TEST(test_invalid_user_requests_are_not_queued) {
  client *cli = client_ready();
  ck_assert(!req_create_user(cli, "", "pw", ROLE_USER));
  ck_assert(!req_create_user(cli, "bob", "", ROLE_USER));
  ck_assert(!req_create_user(cli, "bob", "pw", 0xff));
  ck_assert(!req_create_user(cli, NULL, "pw", ROLE_USER));
  ck_assert(!req_passwd_user(cli, "bob", NULL));
  ck_assert(!req_grant_user(cli, "bob", 0xff));
  ck_assert(!req_delete_user(cli, NULL));
  u8 received[16];
  ck_assert_uint_eq(server_drain(received, sizeof received), 0);
  client_destroy(cli);
}
END_TEST

START_TEST(test_req_kill_session_builds_request) {
  client *cli = client_ready();

  const u64 session_id = 0x0102030405060708ull;
  ck_assert(req_kill_session(cli, session_id));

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

  ck_assert(!req_kill_session(NULL, session_id));

  client_destroy(cli);
}
END_TEST

START_TEST(test_req_logs_builds_request) {
  client *cli = client_ready();

  const cs_log_filter filter = {
    .from_ms = 0x0102030405060708ull,
    .before_ms = 0x1112131415161718ull,
    .type_mask = 0x06,
    .run_id = 0x0A0B0C0D,
    .session_id = 0x2021222324252627ull,
    .username = "alice",
  };
  const u64 cursor = 0x3031323334353637ull;
  const u16 max_records = 17;

  ck_assert(req_logs(cli, &filter, cursor, max_records));
  ck_assert(cl_select(cli));

  u8 received[128];
  usize n = server_drain(received, sizeof received);
  ck_assert_uint_eq(n, 5 + 40 + 5);
  ck_assert_uint_eq(received[0], AM_LOGS);

  u32 dlen_net;
  memcpy(&dlen_net, received + 1, sizeof dlen_net);
  ck_assert_uint_eq(ntohl(dlen_net), 45);

  const u8 *p = received + 5;
  u64 value64;
  u32 value32;
  u16 value16;

  memcpy(&value64, p, sizeof value64);
  ck_assert_uint_eq(ntohll(value64), filter.from_ms);
  p += 8;
  memcpy(&value64, p, sizeof value64);
  ck_assert_uint_eq(ntohll(value64), filter.before_ms);
  p += 8;
  ck_assert_uint_eq(*p++, filter.type_mask);
  memcpy(&value32, p, sizeof value32);
  ck_assert_uint_eq(ntohl(value32), filter.run_id);
  p += 4;
  memcpy(&value64, p, sizeof value64);
  ck_assert_uint_eq(ntohll(value64), filter.session_id);
  p += 8;
  memcpy(&value64, p, sizeof value64);
  ck_assert_uint_eq(ntohll(value64), cursor);
  p += 8;
  memcpy(&value16, p, sizeof value16);
  ck_assert_uint_eq(ntohs(value16), max_records);
  p += 2;
  ck_assert_uint_eq(*p++, 5);
  ck_assert_mem_eq(p, "alice", 5);

  client_destroy(cli);
}
END_TEST

START_TEST(test_req_logs_rejects_invalid_requests) {
  client *cli = client_ready();
  const cs_log_filter valid = {0};

  ck_assert(!req_logs(NULL, &valid, 0, 1));
  ck_assert(!req_logs(cli, NULL, 0, 1));
  ck_assert(!req_logs(cli, &valid, 0, 0));
  ck_assert(!req_logs(cli, &valid, 0, LOGS_MAX + 1));

  cs_log_filter bad_range = {.from_ms = 10, .before_ms = 5};
  ck_assert(!req_logs(cli, &bad_range, 0, 1));

  cs_log_filter bad_name = {.type_mask = 0x01};
  memset(bad_name.username, 'a', sizeof bad_name.username);
  ck_assert(!req_logs(cli, &bad_name, 0, 1));

  u8 received[16];
  ck_assert_uint_eq(server_drain(received, sizeof received), 0);
  client_destroy(cli);
}
END_TEST

START_TEST(test_logs_live_poll_pattern) {
  client *cli = client_ready();
  cs_client cs = {0};
  const cs_log_filter filter = {
    .from_ms = 1234,
    .type_mask = 0x02,
    .username = "bob",
  };

  cs_logs_start_live(&cs, &filter, 1000);
  ck_assert_int_eq(cs.logs.fill_mode, CS_LOGS_FILL_PREPEND);
  ck_assert(!cs.logs.loaded);
  ck_assert_uint_eq(cs.logs.cursor, 0);
  ck_assert_int_eq(cs.logs.timer.mode, TIMER_ENABLED);

  const u16 poll_count = 17;
  ck_assert(!req_logs_live_poll(cli, &cs, 0));
  ck_assert(req_logs_live_poll(cli, &cs, poll_count));
  ck_assert(cs.logs.poll_pending);
  ck_assert(!req_logs_live_poll(cli, &cs, poll_count));

  ck_assert(cl_select(cli));
  u8 received[128];
  usize n = server_drain(received, sizeof received);
  ck_assert_uint_eq(n, 5 + 40 + 3);
  ck_assert_uint_eq(received[0], AM_LOGS);

  u64 value64;
  memcpy(&value64, received + 5, sizeof value64);
  ck_assert_uint_eq(ntohll(value64), filter.from_ms);
  ck_assert_uint_eq(received[5 + 16], filter.type_mask);
  u16 max_net;
  memcpy(&max_net, received + 5 + 37, sizeof max_net);
  ck_assert_uint_eq(ntohs(max_net), poll_count);
  ck_assert_uint_eq(received[5 + 39], 3);
  ck_assert_mem_eq(received + 5 + 40, "bob", 3);

  // Cursor from the previous response is reused by the next poll.
  cs.logs.poll_pending = false;
  cs.logs.cursor = 0x0102030405060708ull;
  ck_assert(req_logs_live_poll(cli, &cs, poll_count));
  ck_assert(cl_select(cli));
  n = server_drain(received, sizeof received);
  ck_assert_uint_eq(n, 5 + 40 + 3);
  memcpy(&value64, received + 5 + 29, sizeof value64);
  ck_assert_uint_eq(ntohll(value64), cs.logs.cursor);

  // A due timer queues a poll while the logs timer is running.
  cs.logs.poll_pending = false;
  cs.logs.timer.counter.tv_sec = 5;
  ck_assert(req_logs_live_tick(cli, &cs, poll_count));
  ck_assert(cs.logs.poll_pending);

  cs_logs_stop_live(&cs);
  ck_assert_int_eq(cs.logs.timer.mode, TIMER_DISABLED);
  client_destroy(cli);
}
END_TEST

START_TEST(test_logs_live_reset_and_toggle) {
  cs_client cs = {0};
  const cs_log_filter filter = {.from_ms = 1, .type_mask = 0x02};
  cs_logs_start_live(&cs, &filter, 1000);

  cs.logs.n_records = 5;
  cs.logs.cursor = 42;
  cs.logs.reached_end = false;
  cs.logs.loaded = true;

  ck_assert_int_eq(cs.logs.timer.mode, TIMER_ENABLED);
  cs_logs_toggle_live(&cs);
  ck_assert_int_eq(cs.logs.timer.mode, TIMER_DISABLED);
  cs_logs_toggle_live(&cs);
  ck_assert_int_eq(cs.logs.timer.mode, TIMER_ENABLED);

  cs_logs_reset_live(&cs);
  ck_assert_uint_eq(cs.logs.n_records, 0);
  ck_assert_uint_eq(cs.logs.cursor, 0);
  ck_assert(!cs.logs.reached_end);
  ck_assert(!cs.logs.loaded);
  ck_assert_uint_eq(cs.logs.filter.type_mask, filter.type_mask);
  ck_assert(cs.logs.filter.from_ms > filter.from_ms);
  ck_assert_int_eq(cs.logs.timer.mode, TIMER_ENABLED);
}
END_TEST

START_TEST(test_logs_ui_filter_conversion) {
  cs_logs_ui ui = {0};
  ui_textbuf_init(&ui.username, AUTH_MAX_CREDENTIAL_LENGTH);
  cs_logs_ui_clear(&ui);

  ck_assert(!ui.from_enabled);
  ck_assert(!ui.to_enabled);
  ck_assert_uint_eq(ui.username.len, 0);
  for (i32 type = LOG_TYPE_AUTH; type <= LOG_TYPE_POP3_CRED; type++) {
    ck_assert(ui.types[type]);
  }

  // Leap years allow Feb 29; non-leap years clamp the day.
  ui.from_year.val = 2024;
  ui.from_month.val = 2;
  ui.from_day.val = 29;
  cs_logs_ui_update_bounds(&ui);
  ck_assert_uint_eq(ui.from_day.max, 29);
  ck_assert_uint_eq(ui.from_day.val, 29);

  ui.from_year.val = 2023;
  cs_logs_ui_update_bounds(&ui);
  ck_assert_uint_eq(ui.from_day.max, 28);
  ck_assert_uint_eq(ui.from_day.val, 28);

  ui.from_enabled = true;
  ui.from_year.val = 2024;
  ui.from_month.val = 2;
  ui.from_day.val = 29;
  ui.from_hour.val = 12;
  ui.from_minute.val = 34;

  ui.to_enabled = true;
  ui.to_year.val = 2024;
  ui.to_month.val = 3;
  ui.to_day.val = 1;
  ui.to_hour.val = 0;
  ui.to_minute.val = 0;

  for (i32 type = LOG_TYPE_AUTH; type <= LOG_TYPE_POP3_CRED; type++) {
    ui.types[type] = false;
  }
  ui.types[LOG_TYPE_AUTH] = true;
  ui.types[LOG_TYPE_CLOSE] = true;

  strlcpy(ui.username.buf, "alice", ui.username.cap + 1);
  ui.username.len = strlen("alice");

  cs_log_filter filter;
  cs_logs_ui_build_filter(&ui, &filter);
  ck_assert(filter.from_ms != 0);
  ck_assert(filter.before_ms > filter.from_ms);
  ck_assert_uint_eq(
    filter.type_mask,
    (1u << LOG_TYPE_AUTH) | (1u << LOG_TYPE_CLOSE)
  );
  ck_assert_str_eq(filter.username, "alice");

  free(ui.username.buf);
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
  tcase_add_test(tc, test_get_and_set_config_wire_requests);
  tcase_add_test(tc, test_invalid_config_request_is_not_queued);
  tcase_add_test(tc, test_batch_set_config_wire_request);
  tcase_add_test(tc, test_batch_set_config_rejects_duplicate_keys);
  tcase_add_test(tc, test_user_method_wire_requests);
  tcase_add_test(tc, test_invalid_user_requests_are_not_queued);
  tcase_add_test(tc, test_req_sessions_builds_list_request);
  tcase_add_test(tc, test_req_kill_session_builds_request);
  tcase_add_test(tc, test_req_logs_builds_request);
  tcase_add_test(tc, test_req_logs_rejects_invalid_requests);
  tcase_add_test(tc, test_logs_live_poll_pattern);
  tcase_add_test(tc, test_logs_live_reset_and_toggle);
  tcase_add_test(tc, test_logs_ui_filter_conversion);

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
