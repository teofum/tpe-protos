#include <assert.h>
#include <check.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation so the generic server test rule can build it on
// its own (server state tests only link the shared sources).
#include "../state_hello_reply.c"

#define N(x) (sizeof(x) / sizeof((x)[0]))

#define REPLY_SIZE 2 // Version + Method

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  socks_session session;
  selector_key key;
  i32 peer_fd;
  u8 output_storage[REPLY_SIZE];
} reply_fixture;

static void fixture_init(reply_fixture *f, socks_auth_method method) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.remote_fd = -1;
  f->session.auth_method = method;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  // Keep the peer nonblocking so a failed assertion can't hang the test.
  assert(selector_fd_set_nio(f->peer_fd) == 0);

  buffer_init(&f->session.hs_out, sizeof f->output_storage, f->output_storage);
  sh_hello_reply_begin(0, &f->key);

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
  sh_hello_reply_end(0, &f->key);

  if (f->key.fd >= 0) close(f->key.fd);
  if (f->peer_fd >= 0) close(f->peer_fd);
}

/* -- Handler tests --------------------------------------------------------- */

START_TEST(test_write_user_pass) {
  reply_fixture f;
  fixture_init(&f, S5A_USER_PASS);

  ck_assert_int_eq(sh_hello_reply_write(&f.key), ST_AUTH);

  u8 reply[REPLY_SIZE];
  fixture_recv(&f, reply, N(reply));
  ck_assert_uint_eq(reply[0], SOCKS_VER);
  ck_assert_uint_eq(reply[1], S5A_USER_PASS);

  ck_assert(!buffer_can_read(&f.session.hs_out));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_write_no_acceptable_methods_closes) {
  reply_fixture f;
  fixture_init(&f, S5A_NO_ACCEPTABLE_METHODS);

  // Nothing can be negotiated, so the connection is closed after replying.
  ck_assert_int_eq(sh_hello_reply_write(&f.key), ST_DONE);

  u8 reply[REPLY_SIZE];
  fixture_recv(&f, reply, N(reply));
  ck_assert_uint_eq(reply[0], SOCKS_VER);
  ck_assert_uint_eq(reply[1], S5A_NO_ACCEPTABLE_METHODS);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_write_eagain_then_retry) {
  reply_fixture f;
  fixture_init(&f, S5A_USER_PASS);

  // Fill the send buffer so the handler can't write anything yet.
  assert(selector_fd_set_nio(f.key.fd) == 0);
  fill_send_buffer(f.key.fd);

  // Not writable: stay in the same state and keep the reply queued.
  ck_assert_int_eq(sh_hello_reply_write(&f.key), ST_HELLO_REPLY);
  ck_assert(buffer_can_read(&f.session.hs_out));

  // Once the socket drains the retry sends the whole reply.
  drain_socket(f.peer_fd);
  ck_assert_int_eq(sh_hello_reply_write(&f.key), ST_AUTH);

  u8 reply[REPLY_SIZE];
  fixture_recv(&f, reply, N(reply));
  ck_assert_uint_eq(reply[0], SOCKS_VER);
  ck_assert_uint_eq(reply[1], S5A_USER_PASS);
  ck_assert(!buffer_can_read(&f.session.hs_out));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_write_peer_closed) {
  reply_fixture f;
  fixture_init(&f, S5A_USER_PASS);

  // Sending to a closed socket raises SIGPIPE unless it's ignored.
  assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  close(f.peer_fd);
  f.peer_fd = -1;

  ck_assert_int_eq(sh_hello_reply_write(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

/* -- Metrics reporting ----------------------------------------------------- */

START_TEST(test_reports_outcome_after_complete_reply) {
  reply_fixture accepted;
  fixture_init(&accepted, S5A_USER_PASS);
  ck_assert_int_eq(sh_hello_reply_write(&accepted.key), ST_AUTH);
  ck_assert_int_eq(accepted.session.outcome, SES_ABORTED);
  fixture_destroy(&accepted);

  reply_fixture rejected;
  fixture_init(&rejected, S5A_NO_ACCEPTABLE_METHODS);
  ck_assert_int_eq(sh_hello_reply_write(&rejected.key), ST_DONE);
  ck_assert_int_eq(rejected.session.outcome, SES_NO_METHODS);
  fixture_destroy(&rejected);
}
END_TEST

START_TEST(test_reports_aborted_before_reply_completes) {
  reply_fixture queued;
  fixture_init(&queued, S5A_USER_PASS);
  assert(selector_fd_set_nio(queued.key.fd) == 0);
  fill_send_buffer(queued.key.fd);
  ck_assert_int_eq(sh_hello_reply_write(&queued.key), ST_HELLO_REPLY);
  ck_assert_int_eq(queued.session.outcome, SES_ABORTED);
  fixture_destroy(&queued);

  reply_fixture closed;
  fixture_init(&closed, S5A_USER_PASS);
  assert(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  close(closed.peer_fd);
  closed.peer_fd = -1;
  ck_assert_int_eq(sh_hello_reply_write(&closed.key), ST_ERROR);
  ck_assert_int_eq(closed.session.outcome, SES_ABORTED);
  fixture_destroy(&closed);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

Suite *suite() {
  Suite *s = suite_create("server_state_hello_reply");
  TCase *tc = tcase_create("state_hello_reply");

  tcase_add_test(tc, test_write_user_pass);
  tcase_add_test(tc, test_write_no_acceptable_methods_closes);
  tcase_add_test(tc, test_write_eagain_then_retry);
  tcase_add_test(tc, test_write_peer_closed);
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
