/*
 * ============================================================================
 * SCOPE: THIS FILE TESTS CLIENT RESPONSE FLOW / FRAMING ONLY.
 * ============================================================================
 *
 * This suite exists to exercise the client response transport/state machine:
 * header/body buffering, split reads, response queue ordering and backpressure,
 * EOF and oversized DLEN handling, reconnect cleanup, and generic response
 * failure handling.
 *
 * THIS IS *NOT* A PLACE TO TEST METHOD HANDLERS OR DESERIALIZERS.
 *
 * Do NOT add tests here for config, user, session, log, or stats response
 * payloads, validation, or state updates. Those are feature/domain tests and
 * belong in their own focused test files, if anywhere. Keep fixtures minimal
 * (socketpair, response framing helpers, and a fake server).
 * ============================================================================
 */

#include <arpa/inet.h>
#include <check.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <client_shared/client.h>
#include <client/response.h>
#include <client/state.h>
#include <shared/admin_types.h>
#include <shared/selector.h>
#include <shared/types.h>

/*
 * The client opens its TCP transport through cl_connect(). These wrappers
 * replace socket creation/connection with a socketpair so the test owns the
 * server end and can feed arbitrary response bytes through the public client
 * API.
 */

static bool use_socketpair;
static i32 server_fd = -1;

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

/* -- Helpers --------------------------------------------------------------- */

static fd_selector test_selector;

static client *client_new() {
  struct selector_init init = {
    .signal = SIGUSR2,
    .select_timeout = {.tv_sec = 0, .tv_nsec = 20 * 1000000},
  };
  ck_assert_int_eq(selector_init(&init), SELECTOR_SUCCESS);
  test_selector = selector_new(FD_SETSIZE);
  ck_assert_ptr_nonnull(test_selector);

  client *cli = cl_init(test_selector);
  ck_assert_ptr_nonnull(cli);
  return cli;
}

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

static void server_write_all(const void *buf, usize len) {
  const u8 *ptr = buf;

  while (len > 0) {
    isize n = write(server_fd, ptr, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      ck_abort_msg("server write failed: %s", strerror(errno));
    }
    ck_assert_int_gt(n, 0);
    ptr += n;
    len -= (usize) n;
  }
}

static void authenticate(client *cli) {
  ck_assert(cl_connect(cli, "user", "passwd"));
  ck_assert_int_eq(cl_state(cli), CS_HANDSHAKE);

  // Flush the auth request so it does not get mixed with responses.
  ck_assert(cl_select(cli));
  u8 auth[256];
  usize auth_len = server_drain(auth, sizeof(auth));
  ck_assert_uint_eq(auth_len, 4 + 1 + 4 + 1 + 6);

  const u8 reply[] = {'A', 'B', 'F', 'R', AR_SUCCESS, ROLE_MONITOR};
  server_write_all(reply, sizeof(reply));

  ck_assert(cl_select(cli));
  ck_assert_int_eq(cl_state(cli), CS_READY);
}

static client *client_ready() {
  client *cli = client_new();
  authenticate(cli);
  return cli;
}

static void client_destroy(client *cli) {
  cl_shutdown(cli);
  selector_destroy(test_selector);
  test_selector = NULL;
  selector_close();
  if (server_fd != -1) {
    close(server_fd);
    server_fd = -1;
  }
}

static void response_header(u8 out[6], u8 method, u8 status, u32 dlen) {
  u32 network_dlen = htonl(dlen);
  out[0] = method;
  out[1] = status;
  memcpy(out + 2, &network_dlen, sizeof(network_dlen));
}

static void response_write(u8 method, u8 status, const u8 *body, u32 dlen) {
  u8 header[6];
  response_header(header, method, status, dlen);
  server_write_all(header, sizeof(header));
  if (dlen > 0) server_write_all(body, dlen);
}

static bool wait_response(client *cli, client_response *out) {
  for (unsigned i = 0; i < 20; i++) {
    if (cl_pop_response(cli, out)) return true;
    ck_assert(cl_select(cli));
  }

  return false;
}

/* -- Tests ----------------------------------------------------------------- */

START_TEST(test_response_with_body) {
  client *cli = client_ready();

  const u8 body[] = {0x00, 0x11, 0x22, 0x33, 0xFE};
  response_write(AM_STATS, AR_SUCCESS, body, sizeof(body));

  client_response res;
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, sizeof(body));
  ck_assert_ptr_nonnull(res.data);
  ck_assert_mem_eq(res.data, body, sizeof(body));
  ck_assert(!cl_pop_response(cli, &res));

  free(res.data);
  client_destroy(cli);
}
END_TEST

START_TEST(test_empty_body_is_queued_after_header) {
  client *cli = client_ready();

  response_write(AM_STATS, AR_SUCCESS, NULL, 0);

  client_response res;
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, 0);
  ck_assert_ptr_null(res.data);

  client_destroy(cli);
}
END_TEST

START_TEST(test_split_header) {
  client *cli = client_ready();

  u8 header[6];
  response_header(header, AM_STATS, AR_SUCCESS, 0);

  server_write_all(header, 3);
  ck_assert(cl_select(cli));
  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  server_write_all(header + 3, 3);
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, 0);

  client_destroy(cli);
}
END_TEST

START_TEST(test_split_body) {
  client *cli = client_ready();

  const u8 body[] = "abcdef";
  u8 header[6];
  response_header(header, AM_LOGS, AR_SUCCESS, sizeof(body));

  server_write_all(header, sizeof(header));
  ck_assert(cl_select(cli));

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  server_write_all(body, 2);
  ck_assert(cl_select(cli));
  ck_assert(!cl_pop_response(cli, &res));

  server_write_all(body + 2, sizeof(body) - 2);
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_LOGS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, sizeof(body));
  ck_assert_mem_eq(res.data, body, sizeof(body));

  free(res.data);
  client_destroy(cli);
}
END_TEST

START_TEST(test_multiple_responses_are_queued_in_order) {
  client *cli = client_ready();

  response_write(AM_STATS, AR_SUCCESS, NULL, 0);
  response_write(AM_LOGS, AR_SERVFAIL, NULL, 0);
  response_write(AM_GET_CONFIG, AR_BAD_REQUEST, NULL, 0);

  const u8 methods[] = {AM_STATS, AM_LOGS, AM_GET_CONFIG};
  const u8 statuses[] = {AR_SUCCESS, AR_SERVFAIL, AR_BAD_REQUEST};

  for (usize i = 0; i < sizeof(methods); i++) {
    client_response res;
    ck_assert(wait_response(cli, &res));
    ck_assert_int_eq(res.method, methods[i]);
    ck_assert_int_eq(res.status, statuses[i]);
    ck_assert_uint_eq(res.dlen, 0);
  }

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_full_response_queue_stops_reading_and_resumes) {
  client *cli = client_ready();

  // RESPONSE_BUF_SIZE - 1 entries fit before read interest is cleared.
  for (unsigned i = 0; i < 16; i++) {
    response_write(AM_STATS, AR_SUCCESS, NULL, 0);
  }

  // The first 15 responses are queued; the last one stays in the socket.
  for (unsigned i = 0; i < 20; i++) ck_assert(cl_select(cli));

  client_response res;
  unsigned popped = 0;
  while (cl_pop_response(cli, &res)) {
    ck_assert_int_eq(res.method, AM_STATS);
    ck_assert_int_eq(res.status, AR_SUCCESS);
    ck_assert_uint_eq(res.dlen, 0);
    popped++;
    ck_assert_uint_lt(popped, 16);
  }
  ck_assert_uint_eq(popped, 15);

  // Popping made room and appended OP_READ; the final response must arrive.
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_uint_eq(res.dlen, 0);
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_eof_mid_body_disconnects) {
  client *cli = client_ready();

  u8 header[6];
  response_header(header, AM_LOGS, AR_SUCCESS, 5);
  server_write_all(header, sizeof(header));
  ck_assert(cl_select(cli));

  const u8 partial[] = {0x01, 0x02};
  server_write_all(partial, sizeof(partial));
  ck_assert(cl_select(cli));

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  ck_assert_int_eq(shutdown(server_fd, SHUT_WR), 0);
  ck_assert(cl_select(cli));

  ck_assert_int_eq(cl_state(cli), CS_DISCONNECTED);
  ck_assert_ptr_nonnull(cl_error(cli));
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_oversized_dlen_disconnects) {
  client *cli = client_ready();

  u8 header[6];
  response_header(header, AM_STATS, AR_SUCCESS, ADMIN_MAX_DLEN + 1);
  server_write_all(header, sizeof(header));

  ck_assert(cl_select(cli));

  ck_assert_int_eq(cl_state(cli), CS_DISCONNECTED);
  ck_assert_ptr_nonnull(cl_error(cli));

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_reconnect_resets_partial_and_queued_responses) {
  client *cli = client_ready();

  // Leave a partial response and a complete response behind.
  u8 header[6];
  response_header(header, AM_LOGS, AR_SUCCESS, 4);
  server_write_all(header, sizeof(header));
  ck_assert(cl_select(cli));
  server_write_all((const u8 *) "x", 1);
  ck_assert(cl_select(cli));

  cl_disconnect(cli);
  ck_assert_int_eq(cl_state(cli), CS_DISCONNECTED);

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  close(server_fd);
  server_fd = -1;
  authenticate(cli);

  response_write(AM_STATS, AR_SUCCESS, NULL, 0);
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);

  client_destroy(cli);
}
END_TEST

START_TEST(test_response_failure_is_reported) {
  client *cli = client_ready();
  cs_client cs = {0};

  // Non-success server statuses fail response handling and set an error.
  response_write(AM_STATS, AR_SERVFAIL, NULL, 0);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(!res_handle_responses(cli, &cs));
  ck_assert_ptr_nonnull(cs.error);
  free(cs.error);
  cs.error = NULL;

  // Unknown response methods also fail response handling.
  response_write(0xFE, AR_SUCCESS, NULL, 0);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(!res_handle_responses(cli, &cs));
  ck_assert_ptr_nonnull(cs.error);
  free(cs.error);

  client_destroy(cli);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

static Suite *client_response_suite() {
  Suite *s = suite_create("client_response");
  TCase *tc = tcase_create("response_path");

  tcase_add_test(tc, test_response_with_body);
  tcase_add_test(tc, test_empty_body_is_queued_after_header);
  tcase_add_test(tc, test_split_header);
  tcase_add_test(tc, test_split_body);
  tcase_add_test(tc, test_multiple_responses_are_queued_in_order);
  tcase_add_test(tc, test_full_response_queue_stops_reading_and_resumes);
  tcase_add_test(tc, test_eof_mid_body_disconnects);
  tcase_add_test(tc, test_oversized_dlen_disconnects);
  tcase_add_test(tc, test_reconnect_resets_partial_and_queued_responses);
  tcase_add_test(tc, test_response_failure_is_reported);

  suite_add_tcase(s, tc);
  return s;
}

int main() {
  use_socketpair = true;

  SRunner *sr = srunner_create(client_response_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);

  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
