#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <server/auth_store.h>
#include <server/config.h>

#include "config_test_utils.h"

static void _fixture_init() {
  auth_init();
  config_init();
}

static void _fixture_destroy() {
  auth_shutdown();
}

static void _assert_user_count(usize count) {
  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, count);
  auth_free_users_snapshot(&snapshot);
}

START_TEST(test_empty_store) {
  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 0);
  ck_assert_ptr_null(snapshot.users);
  ck_assert_int_eq(
    auth_authenticate("missing", "pass", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(
    auth_update_password("missing", "pass"),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(
    auth_update_role("missing", ROLE_ADMIN),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(auth_delete_user("missing"), AUTH_USER_NOT_FOUND);
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_add_and_authenticate) {
  ck_assert_int_eq(auth_add_user("alice", "secret", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "wrong", ROLE_USER, NULL),
    AUTH_PASSWD_INCORRECT
  );
  ck_assert_int_eq(
    auth_authenticate("bob", "secret", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  _assert_user_count(1);
}
END_TEST

START_TEST(test_duplicate_preserves_password) {
  ck_assert_int_eq(auth_add_user("alice", "original", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_add_user("alice", "replacement", ROLE_USER),
    AUTH_USER_ALREADY_EXISTS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "original", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_USER, NULL),
    AUTH_PASSWD_INCORRECT
  );
  _assert_user_count(1);
}
END_TEST

START_TEST(test_add_user_result_codes) {
  ck_assert_int_eq(auth_add_user("alice", "original", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_add_user("alice", "replacement", ROLE_USER),
    AUTH_USER_ALREADY_EXISTS
  );
  ck_assert_int_eq(
    auth_add_user(NULL, "pass", ROLE_USER),
    AUTH_INVALID_ARGUMENT
  );
  ck_assert_int_eq(
    auth_add_user("bob", "", ROLE_USER),
    AUTH_INVALID_CREDENTIAL
  );
  ck_assert_int_eq(
    auth_add_user("bob", "pass", (auth_role) 7),
    AUTH_INVALID_ARGUMENT
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "original", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  _assert_user_count(1);
}
END_TEST

START_TEST(test_added_credentials_are_owned) {
  char username[] = "alice";
  char password[] = "secret";
  ck_assert_int_eq(auth_add_user(username, password, ROLE_USER), AUTH_SUCCESS);
  username[0] = 'x';
  password[0] = 'x';

  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate(username, "secret", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(
    auth_authenticate("alice", password, ROLE_USER, NULL),
    AUTH_PASSWD_INCORRECT
  );
}
END_TEST

START_TEST(test_update_password) {
  ck_assert_int_eq(auth_add_user("alice", "original", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("bob", "other", ROLE_USER), AUTH_SUCCESS);
  char password[] = "replacement";
  ck_assert_int_eq(auth_update_password("alice", password), AUTH_SUCCESS);
  password[0] = 'x';

  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "original", ROLE_USER, NULL),
    AUTH_PASSWD_INCORRECT
  );
  ck_assert_int_eq(
    auth_authenticate("bob", "other", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_update_password("missing", "pass"),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(auth_update_password("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  _assert_user_count(2);
}
END_TEST

START_TEST(test_update_role) {
  auth_role role = ROLE_USER;
  ck_assert_int_eq(auth_add_user("alice", "secret", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(auth_update_role("alice", ROLE_MONITOR), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_MONITOR, &role),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(role, ROLE_MONITOR);

  // A wrong password reports the credential error, not the role error.
  role = ROLE_ADMIN;
  ck_assert_int_eq(
    auth_authenticate("alice", "wrong", ROLE_ADMIN, &role),
    AUTH_PASSWD_INCORRECT
  );
  ck_assert_int_eq(role, ROLE_USER);

  ck_assert_int_eq(auth_update_role("alice", ROLE_ADMIN), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_ADMIN, &role),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(role, ROLE_ADMIN);

  ck_assert_int_eq(
    auth_update_role("missing", ROLE_ADMIN),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(
    auth_update_role("alice", (auth_role) 7),
    AUTH_INVALID_ARGUMENT
  );
  ck_assert_int_eq(auth_update_role(NULL, ROLE_ADMIN), AUTH_INVALID_ARGUMENT);
  _assert_user_count(1);
}
END_TEST

START_TEST(test_authenticate_role_matrix) {
  static const char *const names[] = {"u", "m", "a"};
  static const auth_role granted[] = {ROLE_USER, ROLE_MONITOR, ROLE_ADMIN};
  static const auth_role required[] = {ROLE_USER, ROLE_MONITOR, ROLE_ADMIN};
  ck_assert_int_eq(auth_add_user(names[0], "p", granted[0]), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user(names[1], "p", granted[1]), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user(names[2], "p", granted[2]), AUTH_SUCCESS);

  for (usize i = 0; i < 3; i++) {
    for (usize j = 0; j < 3; j++) {
      bool allowed = i >= j;
      auth_role out = ROLE_USER;
      ck_assert_int_eq(
        auth_authenticate(names[i], "p", required[j], &out),
        allowed ? AUTH_SUCCESS : AUTH_UNAUTHORIZED
      );
      ck_assert_int_eq(out, allowed ? granted[i] : ROLE_USER);
    }
  }
}
END_TEST

START_TEST(test_authenticate_role_out_param) {
  auth_role out = (auth_role) 7;
  ck_assert_int_eq(
    auth_add_user("alice", "secret", ROLE_MONITOR),
    AUTH_SUCCESS
  );

  ck_assert_int_eq(
    auth_authenticate("alice", "bad", ROLE_USER, &out),
    AUTH_PASSWD_INCORRECT
  );
  ck_assert_int_eq(out, ROLE_USER);

  out = (auth_role) 7;
  ck_assert_int_eq(
    auth_authenticate("missing", "secret", ROLE_USER, &out),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(out, ROLE_USER);

  out = (auth_role) 7;
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_ADMIN, &out),
    AUTH_UNAUTHORIZED
  );
  ck_assert_int_eq(out, ROLE_USER);

  out = (auth_role) 7;
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_MONITOR, &out),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(out, ROLE_MONITOR);
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", (auth_role) 7, NULL),
    AUTH_INVALID_ARGUMENT
  );
}
END_TEST

START_TEST(test_role_names) {
  auth_role role;
  ck_assert(auth_role_is_valid(ROLE_USER));
  ck_assert(auth_role_is_valid(ROLE_MONITOR));
  ck_assert(auth_role_is_valid(ROLE_ADMIN));
  ck_assert(!auth_role_is_valid((auth_role) 7));
  ck_assert_str_eq(auth_role_name(ROLE_USER), "USER");
  ck_assert_str_eq(auth_role_name(ROLE_MONITOR), "MONITOR");
  ck_assert_str_eq(auth_role_name(ROLE_ADMIN), "ADMIN");
  ck_assert_ptr_null(auth_role_name((auth_role) 7));

  ck_assert(auth_role_parse("USER", &role));
  ck_assert_int_eq(role, ROLE_USER);
  ck_assert(auth_role_parse("MONITOR", &role));
  ck_assert_int_eq(role, ROLE_MONITOR);
  ck_assert(auth_role_parse("ADMIN", &role));
  ck_assert_int_eq(role, ROLE_ADMIN);

  role = (auth_role) 7;
  ck_assert(!auth_role_parse("admin", &role));
  ck_assert_int_eq(role, (auth_role) 7);
  ck_assert(!auth_role_parse("", &role));
  ck_assert(!auth_role_parse(NULL, &role));
  ck_assert(!auth_role_parse("ADMIN", NULL));

  ck_assert(auth_role_allows(ROLE_ADMIN, ROLE_USER));
  ck_assert(auth_role_allows(ROLE_ADMIN, ROLE_ADMIN));
  ck_assert(!auth_role_allows(ROLE_MONITOR, ROLE_ADMIN));
  ck_assert(!auth_role_allows((auth_role) 7, ROLE_USER));
  ck_assert(!auth_role_allows(ROLE_USER, (auth_role) 7));
}
END_TEST

START_TEST(test_role_survives_password_update) {
  ck_assert_int_eq(
    auth_add_user("alice", "original", ROLE_ADMIN),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(auth_update_password("alice", "replacement"), AUTH_SUCCESS);
  auth_role role = ROLE_USER;
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_ADMIN, &role),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(role, ROLE_ADMIN);
}
END_TEST

START_TEST(test_delete_and_register_again) {
  ck_assert_int_eq(
    auth_add_user("alice", "original", ROLE_MONITOR),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(auth_add_user("bob", "other", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(auth_delete_user("alice"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "original", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(auth_delete_user("alice"), AUTH_USER_NOT_FOUND);
  ck_assert_int_eq(
    auth_authenticate("bob", "other", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  _assert_user_count(1);

  ck_assert_int_eq(
    auth_add_user("alice", "replacement", ROLE_USER),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  auth_role role = ROLE_MONITOR;
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_USER, &role),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(role, ROLE_USER);
  _assert_user_count(2);
}
END_TEST

START_TEST(test_credential_length_limits) {
  ck_assert_int_eq(auth_add_user("a", "p", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("a", "p", ROLE_USER, NULL), AUTH_SUCCESS);

  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  memset(username, 'u', AUTH_MAX_CREDENTIAL_LENGTH);
  memset(password, 'p', AUTH_MAX_CREDENTIAL_LENGTH);
  username[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  password[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  ck_assert_int_eq(auth_add_user(username, password, ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate(username, password, ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(auth_update_password("a", password), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("a", password, ROLE_USER, NULL),
    AUTH_SUCCESS
  );

  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 2);
  ck_assert_str_eq(snapshot.users[1].username, username);
  ck_assert_str_eq(snapshot.users[1].data.password, password);
  auth_free_users_snapshot(&snapshot);
  ck_assert_int_eq(auth_delete_user(username), AUTH_SUCCESS);
}
END_TEST

START_TEST(test_invalid_credentials_leave_store_unchanged) {
  ck_assert_int_eq(auth_add_user("alice", "secret", ROLE_USER), AUTH_SUCCESS);
  char too_long[AUTH_MAX_CREDENTIAL_LENGTH + 2];
  memset(too_long, 'a', sizeof(too_long) - 1);
  too_long[sizeof(too_long) - 1] = '\0';
  char unterminated[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  memset(unterminated, 'a', sizeof(unterminated));
  const char *invalid[] = {NULL, "", too_long, unterminated};
  auth_result expected =
    _i == 0 ? AUTH_INVALID_ARGUMENT : AUTH_INVALID_CREDENTIAL;

  ck_assert_int_eq(auth_add_user(invalid[_i], "pass", ROLE_USER), expected);
  ck_assert_int_eq(auth_add_user("bob", invalid[_i], ROLE_USER), expected);
  ck_assert_int_eq(auth_update_password(invalid[_i], "pass"), expected);
  ck_assert_int_eq(auth_update_password("alice", invalid[_i]), expected);
  ck_assert_int_eq(auth_update_role(invalid[_i], ROLE_ADMIN), expected);
  ck_assert_int_eq(auth_delete_user(invalid[_i]), expected);
  ck_assert_int_eq(
    auth_authenticate(invalid[_i], "pass", ROLE_USER, NULL),
    expected
  );
  ck_assert_int_eq(
    auth_authenticate("alice", invalid[_i], ROLE_USER, NULL),
    expected
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  _assert_user_count(1);
}
END_TEST

START_TEST(test_credentials_do_not_reserve_file_delimiters) {
  const char *username = " user:#=\"\\\t ";
  const char *password = " pass:#=\"\\\r\n ";
  ck_assert_int_eq(auth_add_user(username, password, ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate(username, password, ROLE_USER, NULL),
    AUTH_SUCCESS
  );

  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 1);
  ck_assert_str_eq(snapshot.users[0].username, username);
  ck_assert_str_eq(snapshot.users[0].data.password, password);
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_snapshot_is_sorted) {
  ck_assert_int_eq(
    auth_add_user("charlie", "c-pass", ROLE_ADMIN),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(auth_add_user("alice", "a-pass", ROLE_USER), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("bob", "b-pass", ROLE_MONITOR), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();

  ck_assert_uint_eq(snapshot.count, 3);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].data.password, "a-pass");
  ck_assert_int_eq(snapshot.users[0].data.role, ROLE_USER);
  ck_assert_str_eq(snapshot.users[1].username, "bob");
  ck_assert_str_eq(snapshot.users[1].data.password, "b-pass");
  ck_assert_int_eq(snapshot.users[1].data.role, ROLE_MONITOR);
  ck_assert_str_eq(snapshot.users[2].username, "charlie");
  ck_assert_str_eq(snapshot.users[2].data.password, "c-pass");
  ck_assert_int_eq(snapshot.users[2].data.role, ROLE_ADMIN);
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_snapshot_survives_mutations) {
  ck_assert_int_eq(
    auth_add_user("alice", "original", ROLE_ADMIN),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(auth_add_user("bob", "other", ROLE_USER), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_int_eq(auth_update_password("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_delete_user("bob"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("charlie", "new", ROLE_MONITOR), AUTH_SUCCESS);

  ck_assert_uint_eq(snapshot.count, 2);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].data.password, "original");
  ck_assert_int_eq(snapshot.users[0].data.role, ROLE_ADMIN);
  ck_assert_str_eq(snapshot.users[1].username, "bob");
  ck_assert_str_eq(snapshot.users[1].data.password, "other");
  ck_assert_int_eq(snapshot.users[1].data.role, ROLE_USER);
  auth_free_users_snapshot(&snapshot);

  snapshot = auth_get_users();
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].data.password, "replacement");
  ck_assert_str_eq(snapshot.users[1].username, "charlie");
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_snapshots_are_independent) {
  ck_assert_int_eq(auth_add_user("alice", "secret", ROLE_ADMIN), AUTH_SUCCESS);
  auth_users_snapshot first = auth_get_users();
  auth_users_snapshot second = auth_get_users();
  ck_assert_ptr_ne(first.users, second.users);
  strlcpy(first.users[0].username, "changed", sizeof first.users[0].username);
  strlcpy(
    first.users[0].data.password,
    "changed",
    sizeof first.users[0].data.password
  );
  first.users[0].data.role = ROLE_USER;
  auth_free_users_snapshot(&first);

  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_str_eq(second.users[0].username, "alice");
  ck_assert_str_eq(second.users[0].data.password, "secret");
  ck_assert_int_eq(second.users[0].data.role, ROLE_ADMIN);
  auth_free_users_snapshot(&second);
}
END_TEST

START_TEST(test_snapshot_survives_reinit) {
  ck_assert_int_eq(auth_add_user("alice", "secret", ROLE_ADMIN), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();
  auth_shutdown();
  ck_assert_uint_eq(snapshot.count, 1);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].data.password, "secret");
  ck_assert_int_eq(snapshot.users[0].data.role, ROLE_ADMIN);

  auth_init();
  _assert_user_count(0);
  ck_assert_int_eq(
    auth_add_user("alice", "replacement", ROLE_USER),
    AUTH_SUCCESS
  );
  ck_assert_str_eq(snapshot.users[0].data.password, "secret");
  ck_assert_int_eq(snapshot.users[0].data.role, ROLE_ADMIN);
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_free_snapshot_is_idempotent) {
  ck_assert_int_eq(auth_add_user("alice", "secret", ROLE_USER), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();
  auth_free_users_snapshot(&snapshot);
  ck_assert_uint_eq(snapshot.count, 0);
  ck_assert_ptr_null(snapshot.users);
  auth_free_users_snapshot(&snapshot);
  auth_free_users_snapshot(NULL);
}
END_TEST

START_TEST(test_user_store_resizes) {
  char username[32];
  for (unsigned i = 0; i < 300; i++) {
    snprintf(username, sizeof(username), "user-%03u", i);
    ck_assert_int_eq(
      auth_add_user(username, "original", ROLE_USER),
      AUTH_SUCCESS
    );
  }
  for (unsigned i = 0; i < 300; i++) {
    snprintf(username, sizeof(username), "user-%03u", i);
    if (i % 3 == 0) {
      ck_assert_int_eq(auth_delete_user(username), AUTH_SUCCESS);
    } else {
      ck_assert_int_eq(auth_update_password(username, "updated"), AUTH_SUCCESS);
      ck_assert_int_eq(auth_update_role(username, ROLE_MONITOR), AUTH_SUCCESS);
    }
  }
  for (unsigned i = 0; i < 300; i++) {
    snprintf(username, sizeof(username), "user-%03u", i);
    auth_result expected = i % 3 == 0 ? AUTH_USER_NOT_FOUND : AUTH_SUCCESS;
    ck_assert_int_eq(
      auth_authenticate(username, "updated", ROLE_MONITOR, NULL),
      expected
    );
  }
  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 200);
  for (usize i = 1; i < snapshot.count; i++) {
    ck_assert_int_lt(
      strcmp(snapshot.users[i - 1].username, snapshot.users[i].username),
      0
    );
  }
  auth_free_users_snapshot(&snapshot);

  // Delete all remaining users, exercising shrinking and collision repair.
  for (unsigned i = 0; i < 300; i++) {
    if (i % 3 == 0) continue;
    snprintf(username, sizeof(username), "user-%03u", i);
    ck_assert_int_eq(auth_delete_user(username), AUTH_SUCCESS);
  }
  _assert_user_count(0);
  ck_assert_int_eq(auth_add_user("again", "pass", ROLE_USER), AUTH_SUCCESS);
}
END_TEST

START_TEST(test_config_lifecycle_preserves_users) {
  config_finish_startup();
  ck_assert_int_eq(
    auth_add_user("alice", "original", ROLE_ADMIN),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "original", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(auth_add_user("bob", "other", ROLE_USER), AUTH_SUCCESS);

  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 2);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[1].username, "bob");
  ck_assert_int_eq(auth_update_password("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_str_eq(snapshot.users[0].data.password, "original");
  ck_assert_int_eq(auth_delete_user("bob"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("bob", "other", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  auth_free_users_snapshot(&snapshot);
  ck_assert_ptr_null(snapshot.users);
  ck_assert_uint_eq(snapshot.count, 0);
  auth_free_users_snapshot(NULL);
  config_init();
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  _assert_user_count(1);
}
END_TEST

static Suite *_auth_store_suite() {
  Suite *s = suite_create("server_auth_store");
  TCase *tc = tcase_create("users");
  tcase_add_checked_fixture(tc, _fixture_init, _fixture_destroy);
  tcase_add_test(tc, test_empty_store);
  tcase_add_test(tc, test_add_and_authenticate);
  tcase_add_test(tc, test_duplicate_preserves_password);
  tcase_add_test(tc, test_add_user_result_codes);
  tcase_add_test(tc, test_added_credentials_are_owned);
  tcase_add_test(tc, test_update_password);
  tcase_add_test(tc, test_update_role);
  tcase_add_test(tc, test_authenticate_role_matrix);
  tcase_add_test(tc, test_authenticate_role_out_param);
  tcase_add_test(tc, test_role_names);
  tcase_add_test(tc, test_role_survives_password_update);
  tcase_add_test(tc, test_delete_and_register_again);
  tcase_add_test(tc, test_credential_length_limits);
  tcase_add_loop_test(tc, test_invalid_credentials_leave_store_unchanged, 0, 4);
  tcase_add_test(tc, test_credentials_do_not_reserve_file_delimiters);
  tcase_add_test(tc, test_snapshot_is_sorted);
  tcase_add_test(tc, test_snapshot_survives_mutations);
  tcase_add_test(tc, test_snapshots_are_independent);
  tcase_add_test(tc, test_snapshot_survives_reinit);
  tcase_add_test(tc, test_free_snapshot_is_idempotent);
  tcase_add_test(tc, test_user_store_resizes);
  tcase_add_test(tc, test_config_lifecycle_preserves_users);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  return _run_tests(_auth_store_suite());
}
