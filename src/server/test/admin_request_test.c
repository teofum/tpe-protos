/*
 * ============================================================================
 * SCOPE: THIS FILE TESTS ADMIN REQUEST FLOW / FRAMING ONLY.
 * ============================================================================
 *
 * This suite exists to exercise the admin request state machine: buffering
 * complete and partial frames, pipelined requests, payloads split across reads,
 * unknown methods, EOF, and malformed/oversized DLEN handling.
 *
 * THIS IS *NOT* A PLACE TO TEST THE ACTUAL ADMIN METHODS.
 *
 * Do NOT add tests here for method handlers or their payloads, validation,
 * authorization, persistence, or serialization (stats, config get/set/batch,
 * user management, session listing, session killing, wire record layouts,
 * etc.). Those are method/domain tests and belong in their own focused test
 * files, if anywhere. They used to live here and turned this state-machine
 * suite into a huge auth/config/metrics/SOCKS fixture that was painful to
 * maintain and broke whenever unrelated handler code changed.
 *
 * Scope creep is a bug: keep fixtures minimal (a socketpair, buffers, and a
 * request state) and use only the bare minimum method dispatch needed to
 * drive request flow assertions.
 * ============================================================================
 */

#include <arpa/inet.h>
#include <assert.h>
#include <check.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// Include the implementations and their dependencies, since the generic server
// test rule only links shared sources. The response state has private helpers
// with the same names as the request state's; scope them to this translation
// unit under different names.
#include "../admin_request.c"
#define _sd_init _response_sd_init
#define _sd_destroy _response_sd_destroy
#include "../admin_response.c"
#undef _sd_init
#undef _sd_destroy
#define _store _auth_store
#include "../auth_store.c"
#undef _store
#include "../admin_logs.c"
#include "../admin_session_state.c"
#include "../config.c"
#include "../log_query.c"
#include "../log_record.c"
#include "../log_store.c"
#include "../metrics_store.c"
#include "server/admin.h"
#include "server/admin_request.h"
#include "server/admin_response.h"
#include "server/config.h"

// Link-time stubs for method handlers that this suite never exercises. The
// request state machine dispatches by method, so the handler table still
// references these symbols even though no test here calls those handlers.
usize socks_session_count(socks_server *srv) {
  (void) srv;
  return 0;
}

usize socks_session_lower_bound(socks_server *srv, u64 session_id) {
  (void) srv;
  (void) session_id;
  return 0;
}

socks_session *socks_session_at(socks_server *srv, usize index) {
  (void) srv;
  (void) index;
  return NULL;
}

bool socks_session_kill(socks_server *srv, u64 session_id) {
  (void) srv;
  (void) session_id;
  return false;
}

#define HEADER_SIZE 6 // Method + Status + DLEN
#define BUFFER_SIZE 512

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  admin_session session;
  selector_key key;
  i32 peer_fd;
} admin_fixture;

static void fixture_init(admin_fixture *f) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  assert(
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0
  );

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.authenticated_role = ROLE_MONITOR;
  f->session.request_status = AR_SUCCESS;
  strlcpy(f->session.user, "test", sizeof f->session.user);
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  buffer_inita(&f->session.in, BUFFER_SIZE);
  buffer_inita(&f->session.out, BUFFER_SIZE);

  met_reset();
  config_init();
  auth_init();
  ck_assert_int_eq(
    auth_add_user("test", "password", ROLE_MONITOR),
    AUTH_SUCCESS
  );
}

static void fixture_destroy(admin_fixture *f) {
  free(f->session.in.data);
  free(f->session.out.data);
  close(f->key.fd);
  close(f->peer_fd);
  auth_shutdown();
}

static void fixture_send(admin_fixture *f, const u8 *bytes, usize n) {
  isize written = write(f->peer_fd, bytes, n);
  assert(written == (isize) n);
}

static void fixture_shutdown_write(admin_fixture *f) {
  assert(shutdown(f->peer_fd, SHUT_WR) == 0);
}

/** Places bytes in the session input buffer as if a previous read received
 * them.
 */
static void fixture_buffer_put(admin_fixture *f, const u8 *bytes, usize n) {
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&f->session.in, &avail);
  assert(avail >= n);
  memcpy(write_ptr, bytes, n);
  buffer_write_adv(&f->session.in, n);
}

static void fixture_recv_exact(admin_fixture *f, u8 *bytes, usize n) {
  usize read = 0;
  while (read < n) {
    isize got = recv(f->peer_fd, bytes + read, n - read, 0);
    ck_assert_int_gt(got, 0);
    read += (usize) got;
  }
}

static void _assert_no_reply(admin_fixture *f) {
  u8 byte;
  isize n = recv(f->peer_fd, &byte, sizeof byte, MSG_DONTWAIT);
  ck_assert_int_eq(n, -1);
  ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);
}

/** Builds METHOD | DLEN | DATA. Returns its length. */
static usize build_request(u8 *out, u8 method, const u8 *data, usize data_len) {
  u32 dlen_net = htonl((u32) data_len);
  out[0] = method;
  memcpy(out + 1, &dlen_net, sizeof dlen_net);
  if (data_len > 0) memcpy(out + 1 + sizeof dlen_net, data, data_len);
  return 1 + sizeof dlen_net + data_len;
}

static void fixture_begin(admin_fixture *f) {
  ash_request_begin(0, &f->key);
}

static void fixture_end_request(admin_fixture *f) {
  ash_request_end(0, &f->key);
}

static admin_state fixture_write(admin_fixture *f) {
  return ash_request_write(&f->key);
}

static void _expect_response(
  admin_fixture *f,
  u8 method,
  admin_status status,
  usize dlen,
  bool zero_data,
  admin_state expected_state
) {
  ash_response_begin(0, &f->key);
  ck_assert_int_eq(ash_response_write(&f->key), expected_state);

  u8 header[HEADER_SIZE];
  fixture_recv_exact(f, header, sizeof header);
  ck_assert_uint_eq(header[0], method);
  ck_assert_uint_eq(header[1], (u8) status);
  u32 dlen_net;
  memcpy(&dlen_net, header + 2, sizeof dlen_net);
  ck_assert_uint_eq(ntohl(dlen_net), dlen);

  if (dlen > 0) {
    u8 *data = malloc(dlen);
    ck_assert_ptr_nonnull(data);
    fixture_recv_exact(f, data, dlen);
    if (zero_data) {
      for (usize i = 0; i < dlen; i++) ck_assert_uint_eq(data[i], 0);
    }
    free(data);
  }

  ash_response_end(0, &f->key);
}

static void fixture_expect_stats_response(admin_fixture *f) {
  _expect_response(
    f,
    AM_STATS,
    AR_SUCCESS,
    sizeof(metrics_snapshot),
    true,
    AS_REQUEST
  );
}

/* -- Tests ----------------------------------------------------------------- */

#define LOGS_MAX_AND_ULEN_LEN 3u
#define LOGS_MAX_OFFSET (ADMIN_LOGS_FIXED_REQUEST_LEN - LOGS_MAX_AND_ULEN_LEN)
#define LOGS_ONE_RECORD 1u
#define ADMIN_USER "root"
#define ADMIN_PASSWORD "password"

static bool _logs_job_sees_credentials(admin_session *session) {
  u8 request[ADMIN_LOGS_FIXED_REQUEST_LEN] = {0};
  u16 max_records = htons(LOGS_ONE_RECORD);
  memcpy(request + LOGS_MAX_OFFSET, &max_records, sizeof max_records);

  ck_assert_int_eq(_mp_logs(session, request, sizeof request), AR_SUCCESS);
  ar_logs_job *job = session->method_context;
  bool sees_credentials = job->reader_sees_credentials;
  free(job);
  session->method_context = NULL;
  return sees_credentials;
}

START_TEST(test_logs_job_grants_credentials_only_to_admin) {
  admin_fixture f;
  fixture_init(&f);
  ck_assert(!_logs_job_sees_credentials(&f.session));

  ck_assert_int_eq(
    auth_add_user(ADMIN_USER, ADMIN_PASSWORD, ROLE_ADMIN),
    AUTH_SUCCESS
  );
  strlcpy(f.session.user, ADMIN_USER, sizeof f.session.user);
  ck_assert(_logs_job_sees_credentials(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_complete_request_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, request, n);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_two_pipelined_requests_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, request, n);
  fixture_buffer_put(&f, request, n);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_partial_request_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  u8 *split = request + 3;
  usize split_len = n - 3;
  fixture_buffer_put(&f, request, 3);

  fixture_begin(&f);
  fixture_send(&f, split, split_len);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);

  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_complete_request_and_partial_next_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, request, n);
  fixture_buffer_put(&f, request, 2);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_begin(&f);
  fixture_send(&f, request + 2, n - 2);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_request_split_across_reads) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_begin(&f);

  fixture_send(&f, request, 1);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  fixture_send(&f, request + 1, 2);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  fixture_send(&f, request + 3, n - 3);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);

  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_request_body_split_across_reads) {
  admin_fixture f;
  fixture_init(&f);

  const u8 body[] = {'a', 'b', 'c', 'd'};
  u8 request[16];
  usize n = build_request(request, 0x7F, body, sizeof body);
  fixture_begin(&f);

  fixture_send(&f, request, 1 + 4 + 2);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  fixture_send(&f, request + 1 + 4 + 2, n - (1 + 4 + 2));
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);

  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  _expect_response(&f, 0x7F, AR_UNAVAILABLE, 0, false, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_unknown_method_with_body_and_pipelined_request) {
  admin_fixture f;
  fixture_init(&f);

  const u8 body[] = {'a', 'b', 'c', 'd'};
  u8 unknown[16], stats[16];
  usize unknown_len = build_request(unknown, 0x7F, body, sizeof body);
  usize stats_len = build_request(stats, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, unknown, unknown_len);
  fixture_buffer_put(&f, stats, stats_len);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  _expect_response(&f, 0x7F, AR_UNAVAILABLE, 0, false, AS_REQUEST);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_oversized_dlen_closes_without_response) {
  admin_fixture f;
  fixture_init(&f);

  // 4GB DLEN, well over DLEN_MAX. Nothing beyond the header is sent; the
  // server must not wait for (or answer) the advertised payload.
  const u8 request[] = {AM_STATS, 0xFF, 0xFF, 0xFF, 0xFF};
  fixture_buffer_put(&f, request, sizeof request);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_ERROR);
  fixture_end_request(&f);
  _assert_no_reply(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_eof_closes_without_response) {
  admin_fixture f;
  fixture_init(&f);

  fixture_begin(&f);
  fixture_shutdown_write(&f);

  admin_state state;
  do { state = ash_request_read(&f.key); } while (state == AS_REQUEST);

  ck_assert_int_eq(state, AS_ERROR);
  _assert_no_reply(&f);
  fixture_end_request(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_partial_request_then_eof_closes_without_response) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  build_request(request, AM_STATS, NULL, 0);
  fixture_begin(&f);
  fixture_send(&f, request, 3);
  fixture_shutdown_write(&f);

  admin_state state;
  do { state = ash_request_read(&f.key); } while (state == AS_REQUEST);

  ck_assert_int_eq(state, AS_ERROR);
  _assert_no_reply(&f);
  fixture_end_request(&f);

  fixture_destroy(&f);
}
END_TEST

static Suite *_admin_request_suite() {
  Suite *s = suite_create("server_admin_request");
  TCase *tc = tcase_create("request_states");
  tcase_add_test(tc, test_complete_request_buffered_at_begin);
  tcase_add_test(tc, test_two_pipelined_requests_buffered_at_begin);
  tcase_add_test(tc, test_partial_request_buffered_at_begin);
  tcase_add_test(tc, test_complete_request_and_partial_next_buffered_at_begin);
  tcase_add_test(tc, test_request_split_across_reads);
  tcase_add_test(tc, test_request_body_split_across_reads);
  tcase_add_test(tc, test_unknown_method_with_body_and_pipelined_request);
  tcase_add_test(tc, test_oversized_dlen_closes_without_response);
  tcase_add_test(tc, test_eof_closes_without_response);
  tcase_add_test(tc, test_partial_request_then_eof_closes_without_response);
  tcase_add_test(tc, test_logs_job_grants_credentials_only_to_admin);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  SRunner *sr = srunner_create(_admin_request_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
