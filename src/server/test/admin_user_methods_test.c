/*
 * Tests for the user management admin methods (LIST, CREATE, PASSWD, GRANT,
 * DELETE USER) and the per-method role check. Handlers are called directly
 * with a decoded request; request framing is covered by admin_request_test.c.
 */

#include <check.h>
#include <stdlib.h>
#include <string.h>

// Include the implementations, since the generic server test rule only links
// shared sources. auth_store.c and config.c both define a static `_store`.
#include "../admin_request.c"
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

// Link-time stubs for session handlers this suite never calls.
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

/* -- Fixture --------------------------------------------------------------- */

static admin_session session;
static asd_request request;

static void setup() {
  auth_init();
  ck_assert_int_eq(auth_add_user("root", "rootpass", ROLE_ADMIN), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("mon", "monpass", ROLE_MONITOR), AUTH_SUCCESS);

  memset(&session, 0, sizeof session);
  memset(&request, 0, sizeof request);
  strlcpy(session.user, "root", sizeof session.user);
  session.state_data.request = &request;
}

static void teardown() {
  free(session.response_data);
  auth_shutdown();
}

/** Run a handler with DATA = bytes, as if the request state had read it. */
static admin_status
call(ar_method_handler_fn fn, const void *bytes, usize len) {
  free(session.response_data);
  session.response_data = NULL;
  session.response_dlen = 0;

  request.data = (u8 *) bytes;
  request.data_len = (u32) len;
  return fn(&session);
}

static auth_role role_of(const char *username) {
  auth_role role;
  ck_assert_int_eq(auth_get_role(username, &role), AUTH_SUCCESS);
  return role;
}

/** Check that the last call answered with exactly `expected` as DATA. */
static void assert_response(const u8 *expected, usize len) {
  ck_assert_uint_eq(session.response_dlen, len);
  ck_assert_mem_eq(session.response_data, expected, len);
}

/* -- LIST USERS ------------------------------------------------------------ */

START_TEST(test_list_users_is_sorted_without_passwords) {
  ck_assert_int_eq(call(_mh_list_users, NULL, 0), AR_SUCCESS);

  // COUNT=2, then "mon" MONITOR and "root" ADMIN, sorted by name.
  const u8 expected[] = {
    0,
    0,
    0,
    2,
    3,
    'm',
    'o',
    'n',
    ROLE_MONITOR,
    4,
    'r',
    'o',
    'o',
    't',
    ROLE_ADMIN,
  };
  ck_assert_uint_eq(session.response_dlen, sizeof expected);
  ck_assert_mem_eq(session.response_data, expected, sizeof expected);
}
END_TEST

START_TEST(test_list_users_rejects_data) {
  const u8 data[] = {0};
  ck_assert_int_eq(call(_mh_list_users, data, sizeof data), AR_BAD_REQUEST);
}
END_TEST

/* -- CREATE / PASSWD ------------------------------------------------------- */

START_TEST(test_create_user_adds_user) {
  const u8 data[] = {3, 'b', 'o', 'b', 2, 'p', 'w', ROLE_MONITOR};
  ck_assert_int_eq(call(_mh_create_user, data, sizeof data), AR_SUCCESS);
  // Echo without the password: ULEN | UNAME | ROLE.
  const u8 echo[] = {3, 'b', 'o', 'b', ROLE_MONITOR};
  assert_response(echo, sizeof echo);
  ck_assert_int_eq(
    auth_authenticate("bob", "pw", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(role_of("bob"), ROLE_MONITOR);
}
END_TEST

START_TEST(test_create_user_rejects_bad_data) {
  const u8 existing[] = {3, 'm', 'o', 'n', 1, 'x', ROLE_USER};
  const u8 bad_role[] = {3, 'b', 'o', 'b', 1, 'x', 0x03};
  const u8 empty_name[] = {0, 1, 'x', ROLE_USER};
  const u8 nul_name[] = {3, 'b', 0, 'b', 1, 'x', ROLE_USER};
  const u8 short_name[] = {9, 'b', 'o', 'b'};
  const u8 no_role[] = {3, 'b', 'o', 'b', 1, 'x'};
  const u8 trailing[] = {3, 'b', 'o', 'b', 1, 'x', ROLE_USER, 0};
  const struct {
    const u8 *data;
    usize len;
  } cases[] = {
    {existing, sizeof existing},
    {bad_role, sizeof bad_role},
    {empty_name, sizeof empty_name},
    {nul_name, sizeof nul_name},
    {short_name, sizeof short_name},
    {no_role, sizeof no_role},
    {trailing, sizeof trailing},
    {NULL, 0},
  };

  for (usize i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    ck_assert_int_eq(
      call(_mh_create_user, cases[i].data, cases[i].len),
      AR_BAD_REQUEST
    );
  }
  auth_role role;
  ck_assert_int_eq(auth_get_role("bob", &role), AUTH_USER_NOT_FOUND);
}
END_TEST

START_TEST(test_passwd_user_changes_password) {
  const u8 data[] = {3, 'm', 'o', 'n', 3, 'n', 'e', 'w'};
  ck_assert_int_eq(call(_mh_passwd_user, data, sizeof data), AR_SUCCESS);
  const u8 echo[] = {3, 'm', 'o', 'n'};
  assert_response(echo, sizeof echo);
  ck_assert_int_eq(
    auth_authenticate("mon", "new", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("mon", "monpass", ROLE_USER, NULL),
    AUTH_PASSWD_INCORRECT
  );

  const u8 missing[] = {3, 'b', 'o', 'b', 1, 'x'};
  ck_assert_int_eq(
    call(_mh_passwd_user, missing, sizeof missing),
    AR_BAD_REQUEST
  );
}
END_TEST

/* -- GRANT / DELETE -------------------------------------------------------- */

START_TEST(test_grant_user_changes_role) {
  const u8 data[] = {3, 'm', 'o', 'n', ROLE_ADMIN};
  ck_assert_int_eq(call(_mh_grant_user, data, sizeof data), AR_SUCCESS);
  assert_response(data, sizeof data); // Same layout as the request
  ck_assert_int_eq(role_of("mon"), ROLE_ADMIN);

  const u8 bad_role[] = {3, 'm', 'o', 'n', 0xFF};
  const u8 missing[] = {3, 'b', 'o', 'b', ROLE_USER};
  ck_assert_int_eq(
    call(_mh_grant_user, bad_role, sizeof bad_role),
    AR_BAD_REQUEST
  );
  ck_assert_int_eq(
    call(_mh_grant_user, missing, sizeof missing),
    AR_BAD_REQUEST
  );
}
END_TEST

START_TEST(test_delete_user_removes_user) {
  const u8 data[] = {3, 'm', 'o', 'n'};
  ck_assert_int_eq(call(_mh_delete_user, data, sizeof data), AR_SUCCESS);
  assert_response(data, sizeof data); // Same layout as the request
  auth_role role;
  ck_assert_int_eq(auth_get_role("mon", &role), AUTH_USER_NOT_FOUND);

  // Deleting again: the user no longer exists.
  ck_assert_int_eq(call(_mh_delete_user, data, sizeof data), AR_BAD_REQUEST);
}
END_TEST

START_TEST(test_delete_rejects_self) {
  // The session user is "root"; it can't delete itself.
  const u8 remove[] = {4, 'r', 'o', 'o', 't'};
  ck_assert_int_eq(
    call(_mh_delete_user, remove, sizeof remove),
    AR_BAD_REQUEST
  );
  ck_assert_int_eq(role_of("root"), ROLE_ADMIN);

  // Another ADMIN can delete root.
  ck_assert_int_eq(auth_add_user("root2", "pw", ROLE_ADMIN), AUTH_SUCCESS);
  strlcpy(session.user, "root2", sizeof session.user);
  ck_assert_int_eq(call(_mh_delete_user, remove, sizeof remove), AR_SUCCESS);
  auth_role role;
  ck_assert_int_eq(auth_get_role("root", &role), AUTH_USER_NOT_FOUND);
}
END_TEST

START_TEST(test_grant_rejects_own_role) {
  // The session user is "root"; any role, even the current one, is rejected.
  const u8 demote[] = {4, 'r', 'o', 'o', 't', ROLE_MONITOR};
  const u8 keep[] = {4, 'r', 'o', 'o', 't', ROLE_ADMIN};
  ck_assert_int_eq(call(_mh_grant_user, demote, sizeof demote), AR_BAD_REQUEST);
  ck_assert_int_eq(call(_mh_grant_user, keep, sizeof keep), AR_BAD_REQUEST);
  ck_assert_int_eq(role_of("root"), ROLE_ADMIN);

  // Another ADMIN can change root's role.
  ck_assert_int_eq(auth_add_user("root2", "pw", ROLE_ADMIN), AUTH_SUCCESS);
  strlcpy(session.user, "root2", sizeof session.user);
  ck_assert_int_eq(call(_mh_grant_user, demote, sizeof demote), AR_SUCCESS);
  ck_assert_int_eq(role_of("root"), ROLE_MONITOR);
}
END_TEST

/* -- Role check ------------------------------------------------------------ */

START_TEST(test_user_methods_require_role) {
  strlcpy(session.user, "mon", sizeof session.user);
  ck_assert_int_eq(_check_method(AM_LIST_USERS, &session), AR_SUCCESS);
  ck_assert_int_eq(_check_method(AM_CREATE_USER, &session), AR_UNAUTHORIZED);
  ck_assert_int_eq(_check_method(AM_PASSWD_USER, &session), AR_UNAUTHORIZED);
  ck_assert_int_eq(_check_method(AM_GRANT_USER, &session), AR_UNAUTHORIZED);
  ck_assert_int_eq(_check_method(AM_DELETE_USER, &session), AR_UNAUTHORIZED);

  strlcpy(session.user, "root", sizeof session.user);
  ck_assert_int_eq(_check_method(AM_DELETE_USER, &session), AR_SUCCESS);
}
END_TEST

START_TEST(test_role_is_checked_on_every_request) {
  // The session keeps its user name, but the store is the source of truth.
  strlcpy(session.user, "mon", sizeof session.user);
  ck_assert_int_eq(auth_update_role("mon", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(_check_method(AM_LIST_USERS, &session), AR_UNAUTHORIZED);

  ck_assert_int_eq(auth_delete_user("mon"), AUTH_SUCCESS);
  ck_assert_int_eq(_check_method(AM_LIST_USERS, &session), AR_UNAUTHORIZED);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

static Suite *admin_user_methods_suite() {
  Suite *s = suite_create("admin_user_methods");
  TCase *tc = tcase_create("user_methods");
  tcase_add_checked_fixture(tc, setup, teardown);

  tcase_add_test(tc, test_list_users_is_sorted_without_passwords);
  tcase_add_test(tc, test_list_users_rejects_data);
  tcase_add_test(tc, test_create_user_adds_user);
  tcase_add_test(tc, test_create_user_rejects_bad_data);
  tcase_add_test(tc, test_passwd_user_changes_password);
  tcase_add_test(tc, test_grant_user_changes_role);
  tcase_add_test(tc, test_delete_user_removes_user);
  tcase_add_test(tc, test_delete_rejects_self);
  tcase_add_test(tc, test_grant_rejects_own_role);
  tcase_add_test(tc, test_user_methods_require_role);
  tcase_add_test(tc, test_role_is_checked_on_every_request);

  suite_add_tcase(s, tc);
  return s;
}

int main() {
  SRunner *sr = srunner_create(admin_user_methods_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
