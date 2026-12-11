#include <assert.h>
#include <check.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementations and their auth store dependency, since the
// generic server test rule only links shared sources.
#include "../admin_handshake.c"
#include "../admin_handshake_reply.c"
#include "../auth_store.c"
#include "server/admin.h"
#include "server/admin_handshake.h"
#include "server/admin_handshake_reply.h"

// Normally defined alongside the admin server in admin.c.
const u8 admin_magic[ADMIN_MAGIC_LEN] = {'A', 'B', 'F', 'R'};

#define REPLY_SIZE (ADMIN_MAGIC_LEN + 2)
#define MIN_BUFFER_SIZE 512
#define CREDENTIAL_CAPACITY (AUTH_MAX_CREDENTIAL_LENGTH + 1)

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  admin_session session;
  selector_key key;
  i32 peer_fd;
} admin_fixture;

static void fixture_init(admin_fixture *f) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.authenticated_role = ROLE_USER;
  f->session.request_status = AR_SUCCESS;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  // Mirror the minimum handshake buffer size the admin server may use.
  buffer_inita(&f->session.in, MIN_BUFFER_SIZE);
  buffer_inita(&f->session.out, MIN_BUFFER_SIZE);

  auth_init();
  assert(auth_add_user("monitor", "password", ROLE_MONITOR) == AUTH_SUCCESS);
  assert(auth_add_user("admin", "password", ROLE_ADMIN) == AUTH_SUCCESS);
  assert(auth_add_user("user", "password", ROLE_USER) == AUTH_SUCCESS);

  ash_handshake_begin(0, &f->key);

  ck_assert_ptr_nonnull(f->session.state_data.handshake);
}

static void fixture_send(admin_fixture *f, const u8 *bytes, usize n) {
  isize written = write(f->peer_fd, bytes, n);
  assert(written == (isize) n);
}

static void fixture_shutdown_write(admin_fixture *f) {
  assert(shutdown(f->peer_fd, SHUT_WR) == 0);
}

/** Builds an admin auth request. Returns its length. */
static usize
build_request(u8 *out, const char *user, const char *passwd, usize capacity) {
  usize user_len = strlen(user);
  usize passwd_len = strlen(passwd);
  usize n = ADMIN_MAGIC_LEN + 1 + user_len + 1 + passwd_len;

  assert(n <= capacity);
  memcpy(out, admin_magic, ADMIN_MAGIC_LEN);
  out[ADMIN_MAGIC_LEN] = (u8) user_len;
  memcpy(out + ADMIN_MAGIC_LEN + 1, user, user_len);
  out[ADMIN_MAGIC_LEN + 1 + user_len] = (u8) passwd_len;
  memcpy(out + ADMIN_MAGIC_LEN + 2 + user_len, passwd, passwd_len);

  return n;
}

static void
fixture_auth_request(admin_fixture *f, const char *user, const char *passwd) {
  u8 msg[1024];
  usize n = build_request(msg, user, passwd, sizeof msg);

  fixture_send(f, msg, n);
}

/** Reads events until the handshake settles. Only use after shutdown_write. */
static admin_state fixture_read_until_settled(admin_fixture *f) {
  for (;;) {
    admin_state state = ash_handshake_read(&f->key);
    if (state != AS_HANDSHAKE) return state;
  }
}

static void _expect_reply(
  admin_fixture *f,
  admin_status status,
  auth_role role,
  admin_state expected_state
) {
  // Emulate the state machine's departure from the handshake state.
  ash_handshake_end(0, &f->key);
  ck_assert_ptr_null(f->session.state_data.handshake);

  ash_handshake_reply_begin(0, &f->key);
  admin_state state = ash_handshake_reply_write(&f->key);
  ck_assert_int_eq(state, expected_state);
  ck_assert(!buffer_can_read(&f->session.out));

  u8 reply[REPLY_SIZE];
  isize n = read(f->peer_fd, reply, sizeof reply);
  ck_assert_int_eq(n, (isize) sizeof reply);
  ck_assert_mem_eq(reply, admin_magic, ADMIN_MAGIC_LEN);
  ck_assert_uint_eq(reply[ADMIN_MAGIC_LEN], (u8) status);
  ck_assert_uint_eq(reply[ADMIN_MAGIC_LEN + 1], (u8) role);

  ash_handshake_reply_end(0, &f->key);
  ck_assert(!buffer_can_read(&f->session.out));
}

static void _assert_no_reply(admin_fixture *f) {
  u8 byte;
  isize n = recv(f->peer_fd, &byte, sizeof byte, MSG_DONTWAIT);
  ck_assert_int_eq(n, -1);
  ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);
}

static void fixture_destroy(admin_fixture *f) {
  ash_handshake_end(0, &f->key);
  ck_assert_ptr_null(f->session.state_data.handshake);
  free(f->session.in.data);
  free(f->session.out.data);
  auth_shutdown();
  close(f->key.fd);
  close(f->peer_fd);
}

/* -- Handler tests --------------------------------------------------------- */

START_TEST(test_valid_monitor) {
  admin_fixture f;
  fixture_init(&f);
  fixture_auth_request(&f, "monitor", "password");

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_SUCCESS);
  ck_assert_int_eq(f.session.authenticated_role, ROLE_MONITOR);
  _expect_reply(&f, AR_SUCCESS, ROLE_MONITOR, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_valid_admin) {
  admin_fixture f;
  fixture_init(&f);
  fixture_auth_request(&f, "admin", "password");

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_SUCCESS);
  ck_assert_int_eq(f.session.authenticated_role, ROLE_ADMIN);
  _expect_reply(&f, AR_SUCCESS, ROLE_ADMIN, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_user_is_unauthorized) {
  admin_fixture f;
  fixture_init(&f);
  fixture_auth_request(&f, "user", "password");

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_UNAUTHORIZED);
  ck_assert_int_eq(f.session.authenticated_role, ROLE_USER);
  _expect_reply(&f, AR_UNAUTHORIZED, ROLE_USER, AS_DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_wrong_password) {
  admin_fixture f;
  fixture_init(&f);
  fixture_auth_request(&f, "monitor", "wrong");

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_INVALID_LOGIN);
  ck_assert_int_eq(f.session.authenticated_role, ROLE_USER);
  _expect_reply(&f, AR_INVALID_LOGIN, ROLE_USER, AS_DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_unknown_user) {
  admin_fixture f;
  fixture_init(&f);
  fixture_auth_request(&f, "missing", "password");

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_INVALID_LOGIN);
  _expect_reply(&f, AR_INVALID_LOGIN, ROLE_USER, AS_DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_wrong_magic_closes_without_reply) {
  admin_fixture f;
  fixture_init(&f);
  const u8 msg[] = {'A', 'B', 'F', 'X', 1, 'u', 1, 'p'};
  fixture_send(&f, msg, sizeof msg);

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_ERROR);
  _assert_no_reply(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_truncated_magic_closes_without_reply) {
  admin_fixture f;
  fixture_init(&f);
  const u8 msg[] = {'A', 'B'};
  fixture_send(&f, msg, sizeof msg);
  fixture_shutdown_write(&f);

  ck_assert_int_eq(fixture_read_until_settled(&f), AS_ERROR);
  _assert_no_reply(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_truncated_request_after_magic_is_bad_request) {
  admin_fixture f;
  fixture_init(&f);
  const u8 msg[] = {'A', 'B', 'F', 'R', 5, 'a', 'b'};
  fixture_send(&f, msg, sizeof msg);
  fixture_shutdown_write(&f);

  ck_assert_int_eq(fixture_read_until_settled(&f), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_BAD_REQUEST);
  _expect_reply(&f, AR_BAD_REQUEST, ROLE_USER, AS_DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_zero_username_length_is_bad_request) {
  admin_fixture f;
  fixture_init(&f);
  const u8 msg[] = {'A', 'B', 'F', 'R', 0};
  fixture_send(&f, msg, sizeof msg);

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_BAD_REQUEST);
  _expect_reply(&f, AR_BAD_REQUEST, ROLE_USER, AS_DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_zero_password_length_is_bad_request) {
  admin_fixture f;
  fixture_init(&f);
  const u8 msg[] = {'A', 'B', 'F', 'R', 3, 'b', 'o', 'b', 0};
  fixture_send(&f, msg, sizeof msg);

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_BAD_REQUEST);
  _expect_reply(&f, AR_BAD_REQUEST, ROLE_USER, AS_DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_byte_at_a_time) {
  admin_fixture f;
  fixture_init(&f);
  u8 msg[1024];
  usize n = build_request(msg, "admin", "password", sizeof msg);

  for (usize i = 0; i < n; i++) {
    fixture_send(&f, msg + i, 1);
    admin_state expected = i + 1 == n ? AS_HANDSHAKE_REPLY : AS_HANDSHAKE;
    ck_assert_int_eq(ash_handshake_read(&f.key), expected);
  }
  ck_assert_int_eq(f.session.request_status, AR_SUCCESS);
  _expect_reply(&f, AR_SUCCESS, ROLE_ADMIN, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_max_credentials_min_buffer) {
  admin_fixture f;
  fixture_init(&f);

  char username[CREDENTIAL_CAPACITY], password[CREDENTIAL_CAPACITY];
  memset(username, 'u', AUTH_MAX_CREDENTIAL_LENGTH);
  memset(password, 'p', AUTH_MAX_CREDENTIAL_LENGTH);
  username[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  password[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  assert(auth_add_user(username, password, ROLE_MONITOR) == AUTH_SUCCESS);

  u8 msg[2048];
  usize n = build_request(msg, username, password, sizeof msg);
  ck_assert_uint_eq(
    n,
    ADMIN_MAGIC_LEN + 1 + AUTH_MAX_CREDENTIAL_LENGTH + 1 +
      AUTH_MAX_CREDENTIAL_LENGTH
  );
  ck_assert_uint_gt(n, MIN_BUFFER_SIZE);

  // The 516-byte request exceeds the 512-byte buffer. Deliver a complete
  // first chunk, then the rest on the next read.
  fixture_send(&f, msg, MIN_BUFFER_SIZE);
  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE);
  fixture_send(&f, msg + MIN_BUFFER_SIZE, n - MIN_BUFFER_SIZE);

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_SUCCESS);
  ck_assert_int_eq(f.session.authenticated_role, ROLE_MONITOR);
  _expect_reply(&f, AR_SUCCESS, ROLE_MONITOR, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_pipelined_bytes_are_preserved) {
  admin_fixture f;
  fixture_init(&f);
  u8 msg[1024];
  usize n = build_request(msg, "admin", "password", sizeof msg);
  msg[n] = 0xDE;
  msg[n + 1] = 0xAD;
  fixture_send(&f, msg, n + 2);

  ck_assert_int_eq(ash_handshake_read(&f.key), AS_HANDSHAKE_REPLY);
  ck_assert_int_eq(f.session.request_status, AR_SUCCESS);

  usize avail;
  const u8 *rest = buffer_read_ptr(&f.session.in, &avail);
  ck_assert_uint_eq(avail, 2);
  ck_assert_uint_eq(rest[0], 0xDE);
  ck_assert_uint_eq(rest[1], 0xAD);

  _expect_reply(&f, AR_SUCCESS, ROLE_ADMIN, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

static Suite *_admin_handshake_suite() {
  Suite *s = suite_create("server_admin_handshake");
  TCase *tc = tcase_create("handshake");
  tcase_add_test(tc, test_valid_monitor);
  tcase_add_test(tc, test_valid_admin);
  tcase_add_test(tc, test_user_is_unauthorized);
  tcase_add_test(tc, test_wrong_password);
  tcase_add_test(tc, test_unknown_user);
  tcase_add_test(tc, test_wrong_magic_closes_without_reply);
  tcase_add_test(tc, test_truncated_magic_closes_without_reply);
  tcase_add_test(tc, test_truncated_request_after_magic_is_bad_request);
  tcase_add_test(tc, test_zero_username_length_is_bad_request);
  tcase_add_test(tc, test_zero_password_length_is_bad_request);
  tcase_add_test(tc, test_byte_at_a_time);
  tcase_add_test(tc, test_max_credentials_min_buffer);
  tcase_add_test(tc, test_pipelined_bytes_are_preserved);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  SRunner *sr = srunner_create(_admin_handshake_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
