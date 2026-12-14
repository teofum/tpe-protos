#include <assert.h>
#include <check.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation to access the handler under test.
#include "../state_auth_reply.c"

#include "access_log_mock.c"

#define N(x) (sizeof(x) / sizeof((x)[0]))

// RFC 1929: version + status.
#define REPLY_SIZE 2
#define AUTH_VERSION 0x01
#define AUTH_STATUS_SUCCESS 0x00

#define LOGGED_USERNAME "alice"
#define LOGGED_SESSION_ID 7u
#define ONE_CALL 1u

static socks_access_info fixture_access;

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  socks_session session;
  selector_key key;
  i32 peer_fd;
  u8 output_storage[REPLY_SIZE];
} reply_fixture;

static void fixture_init(reply_fixture *f, bool authenticated) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.remote_fd = -1;
  f->session.auth_method = S5A_USER_PASS;
  f->session.access = fixture_access;
  f->session.access.auth_result =
    authenticated ? AUTH_SUCCESS : AUTH_PASSWD_INCORRECT;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  // Keep the peer nonblocking so a failed assertion can't hang the test.
  assert(selector_fd_set_nio(f->peer_fd) == 0);

  // The session provides the output buffer before entering the reply state.
  buffer_init(&f->session.hs_out, sizeof f->output_storage, f->output_storage);
  sh_auth_reply_begin(0, &f->key);

  ck_assert(buffer_can_read(&f->session.hs_out));
}

static void fixture_recv(reply_fixture *f, u8 *buff, usize n) {
  isize got = recv(f->peer_fd, buff, n, 0);
  ck_assert_int_eq(got, (isize) n);
}

/** Fills the socket send buffer so that the next send returns EAGAIN. */
static void fill_send_buffer(i32 fd) {
  static const u8 junk[4096];

  while (send(fd, junk, N(junk), 0) > 0) {}
  assert(errno == EAGAIN);
}

/** Drains every byte available on a nonblocking socket. */
static void drain_socket(i32 fd) {
  u8 buff[4096];

  while (recv(fd, buff, N(buff), 0) > 0) {}
  assert(errno == EAGAIN);
}

static void fixture_destroy(reply_fixture *f) {
  sh_auth_reply_end(0, &f->key);

  if (f->key.fd >= 0) close(f->key.fd);
  if (f->peer_fd >= 0) close(f->peer_fd);
}

/* -- Handler tests --------------------------------------------------------- */

START_TEST(test_write_auth_success) {
  reply_fixture f;
  fixture_init(&f, true);

  // Success: the client may proceed to the request state.
  ck_assert_int_eq(sh_auth_reply_write(&f.key), ST_REQUEST);

  u8 reply[REPLY_SIZE];
  fixture_recv(&f, reply, N(reply));
  ck_assert_uint_eq(reply[0], AUTH_VERSION);
  ck_assert_uint_eq(reply[1], AUTH_STATUS_SUCCESS);

  ck_assert(!buffer_can_read(&f.session.hs_out));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_write_auth_failure_closes) {
  reply_fixture f;
  fixture_init(&f, false);

  // Failure: the server must close the connection.
  ck_assert_int_eq(sh_auth_reply_write(&f.key), ST_DONE);

  u8 reply[REPLY_SIZE];
  fixture_recv(&f, reply, N(reply));
  ck_assert_uint_eq(reply[0], AUTH_VERSION);
  ck_assert_uint_ne(
    reply[1],
    AUTH_STATUS_SUCCESS
  ); // Any non-zero means failure

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_write_eagain_then_retry) {
  reply_fixture f;
  fixture_init(&f, true);

  // Fill the send buffer so the handler can't write anything yet.
  assert(selector_fd_set_nio(f.key.fd) == 0);
  fill_send_buffer(f.key.fd);

  // Not writable: stay in the same state and keep the reply queued.
  ck_assert_int_eq(sh_auth_reply_write(&f.key), ST_AUTH_REPLY);
  ck_assert(buffer_can_read(&f.session.hs_out));

  // Once the socket drains the retry sends the whole reply.
  drain_socket(f.peer_fd);
  ck_assert_int_eq(sh_auth_reply_write(&f.key), ST_REQUEST);

  u8 reply[REPLY_SIZE];
  fixture_recv(&f, reply, N(reply));
  ck_assert_uint_eq(reply[0], AUTH_VERSION);
  ck_assert_uint_eq(reply[1], AUTH_STATUS_SUCCESS);
  ck_assert(!buffer_can_read(&f.session.hs_out));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_write_peer_closed) {
  reply_fixture f;
  fixture_init(&f, true);

  // Sending to a closed socket raises SIGPIPE unless it's ignored.
  assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  close(f.peer_fd);
  f.peer_fd = -1;

  ck_assert_int_eq(sh_auth_reply_write(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

/* -- Metrics reporting ----------------------------------------------------- */

START_TEST(test_reports_outcome_after_complete_reply) {
  reply_fixture success;
  fixture_init(&success, true);
  ck_assert_int_eq(sh_auth_reply_write(&success.key), ST_REQUEST);
  ck_assert_int_eq(success.session.outcome, SES_ABORTED);
  fixture_destroy(&success);

  reply_fixture failure;
  fixture_init(&failure, false);
  ck_assert_int_eq(sh_auth_reply_write(&failure.key), ST_DONE);
  ck_assert_int_eq(failure.session.outcome, SES_AUTH_FAIL);
  fixture_destroy(&failure);
}
END_TEST

START_TEST(test_reports_aborted_before_reply_completes) {
  reply_fixture queued;
  fixture_init(&queued, true);
  assert(selector_fd_set_nio(queued.key.fd) == 0);
  fill_send_buffer(queued.key.fd);
  ck_assert_int_eq(sh_auth_reply_write(&queued.key), ST_AUTH_REPLY);
  ck_assert_int_eq(queued.session.outcome, SES_ABORTED);
  fixture_destroy(&queued);

  reply_fixture closed;
  fixture_init(&closed, true);
  assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  close(closed.peer_fd);
  closed.peer_fd = -1;
  ck_assert_int_eq(sh_auth_reply_write(&closed.key), ST_ERROR);
  ck_assert_int_eq(closed.session.outcome, SES_ABORTED);
  fixture_destroy(&closed);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

START_TEST(test_begin_logs_auth_event) {
  access_log_mock_reset();
  fixture_access.session_id = LOGGED_SESSION_ID;
  snprintf(
    fixture_access.username,
    sizeof fixture_access.username,
    "%s",
    LOGGED_USERNAME
  );

  reply_fixture f;
  fixture_init(&f, false);

  ck_assert_uint_eq(access_log_mock.auth_calls, ONE_CALL);
  ck_assert_uint_eq(access_log_mock.access.session_id, LOGGED_SESSION_ID);
  ck_assert_str_eq(access_log_mock.access.username, LOGGED_USERNAME);
  ck_assert_int_eq(access_log_mock.access.auth_result, AUTH_PASSWD_INCORRECT);

  fixture_destroy(&f);
}
END_TEST

Suite *suite() {
  Suite *s = suite_create("server_state_auth_reply");
  TCase *tc = tcase_create("state_auth_reply");

  tcase_add_test(tc, test_write_auth_success);
  tcase_add_test(tc, test_write_auth_failure_closes);
  tcase_add_test(tc, test_write_eagain_then_retry);
  tcase_add_test(tc, test_write_peer_closed);
  tcase_add_test(tc, test_begin_logs_auth_event);
  tcase_add_test(tc, test_reports_outcome_after_complete_reply);
  tcase_add_test(tc, test_reports_aborted_before_reply_completes);
  suite_add_tcase(s, tc);

  return s;
}

int main() {
  SRunner *sr = srunner_create(suite());
  int number_failed;

  srunner_run_all(sr, CK_NORMAL);
  number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
