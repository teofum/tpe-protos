#include <assert.h>
#include <check.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation and its auth store dependency, since the generic
// server test rule only links shared sources.
#include "../auth_store.c"
#include "../state_auth.c"
#include "server/auth_store.h"

#define N(x) (sizeof(x) / sizeof((x)[0]))

// RFC 1929: username/password sub-negotiation version.
#define AUTH_VERSION 0x01

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  socks_session session;
  selector_key key;
  i32 peer_fd;
} auth_fixture;

static void fixture_init(auth_fixture *f) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.remote_fd = -1;
  f->session.auth_method = S5A_USER_PASS;
  f->session.access.auth_result = AUTH_INVALID_CREDENTIAL;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  // hs_in is created by the hello state and reused by the auth state.
  buffer_inita(&f->session.hs_in, 512);

  auth_init();
  assert(auth_add_user("username", "password", ROLE_USER) == AUTH_SUCCESS);

  sh_auth_begin(0, &f->key);

  ck_assert(f->session.state_data.auth != NULL);
}

static void fixture_send(auth_fixture *f, const u8 *bytes, usize n) {
  isize written = write(f->peer_fd, bytes, n);
  assert(written == (isize) n);
}

/** Builds an RFC 1929 username/password request. Returns its length. */
static usize build_request(u8 *out, const char *user, const char *passwd) {
  usize user_len = strlen(user);
  usize passwd_len = strlen(passwd);

  out[0] = AUTH_VERSION;
  out[1] = (u8) user_len;
  memcpy(out + 2, user, user_len);
  out[2 + user_len] = (u8) passwd_len;
  memcpy(out + 3 + user_len, passwd, passwd_len);

  return 3 + user_len + passwd_len;
}

static void
fixture_auth_request(auth_fixture *f, const char *user, const char *passwd) {
  u8 msg[1024];
  usize n = build_request(msg, user, passwd);

  fixture_send(f, msg, n);
}

static void fixture_destroy(auth_fixture *f) {
  sh_auth_end(0, &f->key);
  ck_assert_ptr_null(f->session.state_data.auth);
  auth_shutdown();
  close(f->key.fd);
  close(f->peer_fd);
}

/* -- Handler tests --------------------------------------------------------- */

START_TEST(test_read_valid_credentials) {
  auth_fixture f;
  fixture_init(&f);

  fixture_auth_request(&f, "username", "password");

  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH_REPLY);
  ck_assert(session_is_authenticated(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_wrong_password) {
  auth_fixture f;
  fixture_init(&f);

  fixture_auth_request(&f, "username", "wrong");

  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH_REPLY);
  ck_assert(!session_is_authenticated(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_wrong_username) {
  auth_fixture f;
  fixture_init(&f);

  fixture_auth_request(&f, "wrong", "password");

  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH_REPLY);
  ck_assert(!session_is_authenticated(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_bad_version) {
  auth_fixture f;
  fixture_init(&f);

  u8 msg[64];
  usize n = build_request(msg, "username", "password");
  msg[0] = AUTH_VERSION + 1;
  fixture_send(&f, msg, n);

  ck_assert_int_eq(sh_auth_read(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_zero_username_len) {
  auth_fixture f;
  fixture_init(&f);

  // RFC 1929: ULEN must be between 1 and 255.
  u8 msg[] = {AUTH_VERSION, 0x00};
  fixture_send(&f, msg, N(msg));

  ck_assert_int_eq(sh_auth_read(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_zero_password_len) {
  auth_fixture f;
  fixture_init(&f);

  // RFC 1929: PLEN must be between 1 and 255.
  u8 msg[] = {AUTH_VERSION, 0x08, 'u', 's', 'e', 'r', 'n', 'a', 'm', 'e', 0x00};
  fixture_send(&f, msg, N(msg));

  ck_assert_int_eq(sh_auth_read(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_partial_username) {
  auth_fixture f;
  fixture_init(&f);

  u8 head[] = {AUTH_VERSION, 0x08, 'u', 's', 'e'};
  fixture_send(&f, head, N(head));

  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH);

  u8 rest[] =
    {'r', 'n', 'a', 'm', 'e', 0x08, 'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};
  fixture_send(&f, rest, N(rest));

  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH_REPLY);
  ck_assert(session_is_authenticated(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_partial_password) {
  auth_fixture f;
  fixture_init(&f);

  u8 msg[64];
  usize n = build_request(msg, "username", "password");

  // Everything except the last few password bytes.
  usize split = n - 3;
  fixture_send(&f, msg, split);
  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH);

  fixture_send(&f, msg + split, n - split);
  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH_REPLY);
  ck_assert(session_is_authenticated(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_byte_by_byte) {
  auth_fixture f;
  fixture_init(&f);

  u8 msg[64];
  usize n = build_request(msg, "username", "password");

  for (usize i = 0; i + 1 < n; i++) {
    fixture_send(&f, msg + i, 1);
    ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH);
  }

  fixture_send(&f, msg + n - 1, 1);
  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH_REPLY);
  ck_assert(session_is_authenticated(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_max_length_username) {
  auth_fixture f;
  fixture_init(&f);

  // RFC 1929 allows usernames up to 255 bytes.
  char user[256];
  memset(user, 'a', 255);
  user[255] = '\0';

  fixture_auth_request(&f, user, "password");

  ck_assert_int_eq(sh_auth_read(&f.key), ST_AUTH_REPLY);
  ck_assert(!session_is_authenticated(&f.session));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_eof) {
  auth_fixture f;
  fixture_init(&f);

  assert(shutdown(f.peer_fd, SHUT_WR) == 0);
  ck_assert_int_eq(sh_auth_read(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

#define VALID_USERNAME "username"
#define VALID_PASSWORD "password"
#define UNKNOWN_USERNAME "wrong"
#define WRONG_PASSWORD "wrong"

START_TEST(test_read_records_username_and_success) {
  auth_fixture f;
  fixture_init(&f);

  fixture_auth_request(&f, VALID_USERNAME, VALID_PASSWORD);
  sh_auth_read(&f.key);

  ck_assert_str_eq(f.session.access.username, VALID_USERNAME);
  ck_assert_int_eq(f.session.access.auth_result, AUTH_SUCCESS);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_records_wrong_password_result) {
  auth_fixture f;
  fixture_init(&f);

  fixture_auth_request(&f, VALID_USERNAME, WRONG_PASSWORD);
  sh_auth_read(&f.key);

  ck_assert_str_eq(f.session.access.username, VALID_USERNAME);
  ck_assert_int_eq(f.session.access.auth_result, AUTH_PASSWD_INCORRECT);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_records_unknown_user_result) {
  auth_fixture f;
  fixture_init(&f);

  fixture_auth_request(&f, UNKNOWN_USERNAME, VALID_PASSWORD);
  sh_auth_read(&f.key);

  ck_assert_str_eq(f.session.access.username, UNKNOWN_USERNAME);
  ck_assert_int_eq(f.session.access.auth_result, AUTH_USER_NOT_FOUND);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_eof_marks_client_closed) {
  auth_fixture f;
  fixture_init(&f);

  assert(shutdown(f.peer_fd, SHUT_WR) == 0);
  sh_auth_read(&f.key);

  ck_assert_int_eq(f.session.access.end_cause, SES_END_CLIENT_CLOSED);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_bad_version_marks_protocol_error) {
  auth_fixture f;
  fixture_init(&f);

  u8 msg[64];
  usize n = build_request(msg, VALID_USERNAME, VALID_PASSWORD);
  msg[0] = AUTH_VERSION + 1;
  fixture_send(&f, msg, n);
  sh_auth_read(&f.key);

  ck_assert_int_eq(f.session.access.end_cause, SES_END_PROTOCOL_ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_username_survives_leaving_auth_state) {
  auth_fixture f;
  fixture_init(&f);

  fixture_auth_request(&f, VALID_USERNAME, VALID_PASSWORD);
  sh_auth_read(&f.key);
  fixture_destroy(&f);

  ck_assert_str_eq(f.session.access.username, VALID_USERNAME);
}
END_TEST

Suite *suite() {
  Suite *s = suite_create("server_state_auth");
  TCase *tc = tcase_create("state_auth");

  tcase_add_test(tc, test_read_valid_credentials);
  tcase_add_test(tc, test_read_records_username_and_success);
  tcase_add_test(tc, test_read_records_wrong_password_result);
  tcase_add_test(tc, test_read_records_unknown_user_result);
  tcase_add_test(tc, test_username_survives_leaving_auth_state);
  tcase_add_test(tc, test_read_wrong_password);
  tcase_add_test(tc, test_read_wrong_username);
  tcase_add_test(tc, test_read_bad_version);
  tcase_add_test(tc, test_read_zero_username_len);
  tcase_add_test(tc, test_read_zero_password_len);
  tcase_add_test(tc, test_read_partial_username);
  tcase_add_test(tc, test_read_partial_password);
  tcase_add_test(tc, test_read_byte_by_byte);
  tcase_add_test(tc, test_read_max_length_username);
  tcase_add_test(tc, test_read_eof);
  tcase_add_test(tc, test_read_eof_marks_client_closed);
  tcase_add_test(tc, test_read_bad_version_marks_protocol_error);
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
