#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <server/auth_store.h>
#include <server/config.h>

static void fixture_init(void) {
  auth_init();
  config_init();
}

static void fixture_destroy(void) {
  auth_shutdown();
}

static void assert_user_count(usize count) {
  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, count);
  auth_free_users_snapshot(&snapshot);
}

START_TEST(test_empty_store) {
  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 0);
  ck_assert_ptr_null(snapshot.users);
  ck_assert_int_eq(auth_authenticate("missing", "pass"), AUTH_USER_NOT_FOUND);
  ck_assert_int_eq(
    auth_update_password("missing", "pass"),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(auth_delete_user("missing"), AUTH_USER_NOT_FOUND);
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_add_and_authenticate) {
  ck_assert_int_eq(auth_add_user("alice", "secret"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "wrong"), AUTH_PASSWD_INCORRECT);
  ck_assert_int_eq(auth_authenticate("bob", "secret"), AUTH_USER_NOT_FOUND);
  assert_user_count(1);
}
END_TEST

START_TEST(test_duplicate_preserves_password) {
  ck_assert_int_eq(auth_add_user("alice", "original"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_add_user("alice", "replacement"),
    AUTH_USER_ALREADY_EXISTS
  );
  ck_assert_int_eq(auth_authenticate("alice", "original"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "replacement"),
    AUTH_PASSWD_INCORRECT
  );
  assert_user_count(1);
}
END_TEST

START_TEST(test_registration_compatibility) {
  ck_assert(auth_register_user("alice", "original"));
  ck_assert(!auth_register_user("alice", "replacement"));
  ck_assert(!auth_register_user(NULL, "pass"));
  ck_assert(!auth_register_user("bob", ""));
  ck_assert_int_eq(auth_authenticate("alice", "original"), AUTH_SUCCESS);
  assert_user_count(1);
}
END_TEST

START_TEST(test_added_credentials_are_owned) {
  char username[] = "alice";
  char password[] = "secret";
  ck_assert_int_eq(auth_add_user(username, password), AUTH_SUCCESS);
  username[0] = 'x';
  password[0] = 'x';

  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate(username, "secret"), AUTH_USER_NOT_FOUND);
  ck_assert_int_eq(auth_authenticate("alice", password), AUTH_PASSWD_INCORRECT);
}
END_TEST

START_TEST(test_update_password) {
  ck_assert_int_eq(auth_add_user("alice", "original"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("bob", "other"), AUTH_SUCCESS);
  char password[] = "replacement";
  ck_assert_int_eq(auth_update_password("alice", password), AUTH_SUCCESS);
  password[0] = 'x';

  ck_assert_int_eq(auth_authenticate("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "original"),
    AUTH_PASSWD_INCORRECT
  );
  ck_assert_int_eq(auth_authenticate("bob", "other"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_update_password("missing", "pass"),
    AUTH_USER_NOT_FOUND
  );
  assert_user_count(2);
}
END_TEST

START_TEST(test_update_same_password) {
  ck_assert_int_eq(auth_add_user("alice", "secret"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_update_password("alice", "secret"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_SUCCESS);
  assert_user_count(1);
}
END_TEST

START_TEST(test_delete_and_register_again) {
  ck_assert_int_eq(auth_add_user("alice", "original"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("bob", "other"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_delete_user("alice"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "original"), AUTH_USER_NOT_FOUND);
  ck_assert_int_eq(auth_delete_user("alice"), AUTH_USER_NOT_FOUND);
  ck_assert_int_eq(auth_authenticate("bob", "other"), AUTH_SUCCESS);
  assert_user_count(1);

  ck_assert_int_eq(auth_add_user("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "replacement"), AUTH_SUCCESS);
  assert_user_count(2);
}
END_TEST

START_TEST(test_credential_length_limits) {
  ck_assert_int_eq(auth_add_user("a", "p"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("a", "p"), AUTH_SUCCESS);

  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  memset(username, 'u', AUTH_MAX_CREDENTIAL_LENGTH);
  memset(password, 'p', AUTH_MAX_CREDENTIAL_LENGTH);
  username[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  password[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  ck_assert_int_eq(auth_add_user(username, password), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate(username, password), AUTH_SUCCESS);
  ck_assert_int_eq(auth_update_password("a", password), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("a", password), AUTH_SUCCESS);

  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 2);
  ck_assert_str_eq(snapshot.users[1].username, username);
  ck_assert_str_eq(snapshot.users[1].password, password);
  auth_free_users_snapshot(&snapshot);
  ck_assert_int_eq(auth_delete_user(username), AUTH_SUCCESS);
}
END_TEST

START_TEST(test_invalid_credentials_leave_store_unchanged) {
  ck_assert_int_eq(auth_add_user("alice", "secret"), AUTH_SUCCESS);
  char too_long[AUTH_MAX_CREDENTIAL_LENGTH + 2];
  memset(too_long, 'a', sizeof(too_long) - 1);
  too_long[sizeof(too_long) - 1] = '\0';
  char unterminated[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  memset(unterminated, 'a', sizeof(unterminated));
  const char *invalid[] = {NULL, "", too_long, unterminated};
  auth_result expected =
    _i == 0 ? AUTH_INVALID_ARGUMENT : AUTH_INVALID_CREDENTIAL;

  ck_assert_int_eq(auth_add_user(invalid[_i], "pass"), expected);
  ck_assert_int_eq(auth_add_user("bob", invalid[_i]), expected);
  ck_assert_int_eq(auth_update_password(invalid[_i], "pass"), expected);
  ck_assert_int_eq(auth_update_password("alice", invalid[_i]), expected);
  ck_assert_int_eq(auth_delete_user(invalid[_i]), expected);
  ck_assert_int_eq(auth_authenticate(invalid[_i], "pass"), expected);
  ck_assert_int_eq(auth_authenticate("alice", invalid[_i]), expected);
  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_SUCCESS);
  assert_user_count(1);
}
END_TEST

START_TEST(test_credentials_do_not_reserve_file_delimiters) {
  const char *username = " user:#=\"\\\t ";
  const char *password = " pass:#=\"\\\r\n ";
  ck_assert_int_eq(auth_add_user(username, password), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate(username, password), AUTH_SUCCESS);

  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_uint_eq(snapshot.count, 1);
  ck_assert_str_eq(snapshot.users[0].username, username);
  ck_assert_str_eq(snapshot.users[0].password, password);
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_snapshot_is_sorted) {
  ck_assert_int_eq(auth_add_user("charlie", "c-pass"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("alice", "a-pass"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("bob", "b-pass"), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();

  ck_assert_uint_eq(snapshot.count, 3);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].password, "a-pass");
  ck_assert_str_eq(snapshot.users[1].username, "bob");
  ck_assert_str_eq(snapshot.users[1].password, "b-pass");
  ck_assert_str_eq(snapshot.users[2].username, "charlie");
  ck_assert_str_eq(snapshot.users[2].password, "c-pass");
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_snapshot_survives_mutations) {
  ck_assert_int_eq(auth_add_user("alice", "original"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("bob", "other"), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();
  ck_assert_int_eq(auth_update_password("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_delete_user("bob"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_add_user("charlie", "new"), AUTH_SUCCESS);

  ck_assert_uint_eq(snapshot.count, 2);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].password, "original");
  ck_assert_str_eq(snapshot.users[1].username, "bob");
  ck_assert_str_eq(snapshot.users[1].password, "other");
  auth_free_users_snapshot(&snapshot);

  snapshot = auth_get_users();
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].password, "replacement");
  ck_assert_str_eq(snapshot.users[1].username, "charlie");
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_snapshot_is_independent_of_store_and_other_snapshots) {
  ck_assert_int_eq(auth_add_user("alice", "secret"), AUTH_SUCCESS);
  auth_users_snapshot first = auth_get_users();
  auth_users_snapshot second = auth_get_users();
  ck_assert_ptr_ne(first.users, second.users);
  strcpy(first.users[0].username, "changed");
  strcpy(first.users[0].password, "changed");
  auth_free_users_snapshot(&first);

  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_SUCCESS);
  ck_assert_str_eq(second.users[0].username, "alice");
  ck_assert_str_eq(second.users[0].password, "secret");
  auth_free_users_snapshot(&second);
}
END_TEST

START_TEST(test_snapshot_survives_shutdown_and_reinitialization) {
  ck_assert_int_eq(auth_add_user("alice", "secret"), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();
  auth_shutdown();
  ck_assert_uint_eq(snapshot.count, 1);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[0].password, "secret");

  auth_init();
  assert_user_count(0);
  ck_assert_int_eq(auth_add_user("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_str_eq(snapshot.users[0].password, "secret");
  auth_free_users_snapshot(&snapshot);
}
END_TEST

START_TEST(test_free_snapshot_is_idempotent) {
  ck_assert_int_eq(auth_add_user("alice", "secret"), AUTH_SUCCESS);
  auth_users_snapshot snapshot = auth_get_users();
  auth_free_users_snapshot(&snapshot);
  ck_assert_uint_eq(snapshot.count, 0);
  ck_assert_ptr_null(snapshot.users);
  auth_free_users_snapshot(&snapshot);
  auth_free_users_snapshot(NULL);
}
END_TEST

START_TEST(test_user_operations_across_hash_map_resizes) {
  char username[32];
  for (unsigned i = 0; i < 300; i++) {
    snprintf(username, sizeof(username), "user-%03u", i);
    ck_assert_int_eq(auth_add_user(username, "original"), AUTH_SUCCESS);
  }
  for (unsigned i = 0; i < 300; i++) {
    snprintf(username, sizeof(username), "user-%03u", i);
    if (i % 3 == 0) {
      ck_assert_int_eq(auth_delete_user(username), AUTH_SUCCESS);
    } else {
      ck_assert_int_eq(auth_update_password(username, "updated"), AUTH_SUCCESS);
    }
  }
  for (unsigned i = 0; i < 300; i++) {
    snprintf(username, sizeof(username), "user-%03u", i);
    auth_result expected = i % 3 == 0 ? AUTH_USER_NOT_FOUND : AUTH_SUCCESS;
    ck_assert_int_eq(auth_authenticate(username, "updated"), expected);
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
  assert_user_count(0);
  ck_assert_int_eq(auth_add_user("again", "pass"), AUTH_SUCCESS);
}
END_TEST

START_TEST(test_config_and_authentication_share_users_at_runtime) {
  config_finish_startup();
  ck_assert_int_eq(config_add_user("alice", "original"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "original"), AUTH_SUCCESS);
  ck_assert(auth_register_user("bob", "other"));

  auth_users_snapshot snapshot = config_get_users();
  ck_assert_uint_eq(snapshot.count, 2);
  ck_assert_str_eq(snapshot.users[0].username, "alice");
  ck_assert_str_eq(snapshot.users[1].username, "bob");
  ck_assert_int_eq(
    config_update_user_password("alice", "replacement"),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(auth_authenticate("alice", "replacement"), AUTH_SUCCESS);
  ck_assert_str_eq(snapshot.users[0].password, "original");
  ck_assert_int_eq(config_delete_user("bob"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("bob", "other"), AUTH_USER_NOT_FOUND);
  config_free_users_snapshot(&snapshot);
  ck_assert_ptr_null(snapshot.users);
  ck_assert_uint_eq(snapshot.count, 0);
  config_free_users_snapshot(NULL);
}
END_TEST

START_TEST(test_config_forwards_user_errors) {
  ck_assert_int_eq(config_add_user("alice", "secret"), AUTH_SUCCESS);
  ck_assert_int_eq(config_add_user("alice", "other"), AUTH_USER_ALREADY_EXISTS);
  ck_assert_int_eq(config_add_user(NULL, "pass"), AUTH_INVALID_ARGUMENT);
  ck_assert_int_eq(
    config_update_user_password("alice", ""),
    AUTH_INVALID_CREDENTIAL
  );
  ck_assert_int_eq(
    config_update_user_password("missing", "pass"),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(config_delete_user(NULL), AUTH_INVALID_ARGUMENT);
  ck_assert_int_eq(config_delete_user("missing"), AUTH_USER_NOT_FOUND);
  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_SUCCESS);
  assert_user_count(1);
}
END_TEST

START_TEST(test_resetting_settings_preserves_users) {
  ck_assert_int_eq(config_add_user("alice", "secret"), AUTH_SUCCESS);
  config_init();
  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_SUCCESS);
  assert_user_count(1);
}
END_TEST

static Suite *auth_store_suite(void) {
  Suite *s = suite_create("server_auth_store");
  TCase *tc = tcase_create("users");
  tcase_add_checked_fixture(tc, fixture_init, fixture_destroy);
  tcase_add_test(tc, test_empty_store);
  tcase_add_test(tc, test_add_and_authenticate);
  tcase_add_test(tc, test_duplicate_preserves_password);
  tcase_add_test(tc, test_registration_compatibility);
  tcase_add_test(tc, test_added_credentials_are_owned);
  tcase_add_test(tc, test_update_password);
  tcase_add_test(tc, test_update_same_password);
  tcase_add_test(tc, test_delete_and_register_again);
  tcase_add_test(tc, test_credential_length_limits);
  tcase_add_loop_test(tc, test_invalid_credentials_leave_store_unchanged, 0, 4);
  tcase_add_test(tc, test_credentials_do_not_reserve_file_delimiters);
  tcase_add_test(tc, test_snapshot_is_sorted);
  tcase_add_test(tc, test_snapshot_survives_mutations);
  tcase_add_test(tc, test_snapshot_is_independent_of_store_and_other_snapshots);
  tcase_add_test(tc, test_snapshot_survives_shutdown_and_reinitialization);
  tcase_add_test(tc, test_free_snapshot_is_idempotent);
  tcase_add_test(tc, test_user_operations_across_hash_map_resizes);
  tcase_add_test(tc, test_config_and_authentication_share_users_at_runtime);
  tcase_add_test(tc, test_config_forwards_user_errors);
  tcase_add_test(tc, test_resetting_settings_preserves_users);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(auth_store_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
