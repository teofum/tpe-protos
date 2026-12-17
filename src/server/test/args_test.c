#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <server/args.h>

#include "config_test_utils.h"

#define N(x) (sizeof(x) / sizeof((x)[0]))

// parse_args relies on the getopt globals; reset them before each call.
static void _parse(
  char **argv,
  i32 argc,
  config_startup_options *options,
  auth_user *users
) {
  optind = 0;
  parse_args(argc, argv, options, users);
}

// Run parse_args in a child so a parse failure can be observed without
// terminating the test. Returns the child's exit status.
static int _parse_exit_status(char **argv, i32 argc) {
  fflush(NULL);
  pid_t pid = fork();
  ck_assert_int_ge(pid, 0);
  if (pid == 0) {
    if (!freopen("/dev/null", "w", stderr)) _exit(127);
    config_startup_options options;
    auth_user users[MAX_USERS];
    _parse(argv, argc, &options, users);
    _exit(0);
  }
  int status;
  ck_assert_int_eq(waitpid(pid, &status, 0), pid);
  ck_assert(WIFEXITED(status));
  return WEXITSTATUS(status);
}

START_TEST(test_user_records_support_roles_and_escapes) {
  // config_user_parse consumes its input, so every record must be writable.
  char alice[] = "alice:secret";
  char bob[] = "bob:secret:MONITOR";
  char carol[] = "carol:secret:\\x41DMIN";
  char dave[] = "dave\\:east:pa\\:ss:ADMIN";
  char service[] = "\\x20service\\x20:\\x20secret\\x20";
  char *argv[] = {
    "server",
    "-u",
    alice,
    "--user",
    bob,
    "-u",
    carol,
    "-u",
    dave,
    "-u",
    service,
  };
  config_startup_options options;
  auth_user users[MAX_USERS] = {0};
  _parse(argv, (i32) N(argv), &options, users);

  ck_assert_uint_eq(options.overrides.user_count, 5);
  ck_assert_ptr_eq(options.overrides.users, users);
  ck_assert_uint_eq(options.overrides.fields, 0);
  ck_assert_ptr_null(options.file_path);

  ck_assert_str_eq(users[0].username, "alice");
  ck_assert_str_eq(users[0].data.password, "secret");
  ck_assert_int_eq(users[0].data.role, ROLE_USER);
  ck_assert_str_eq(users[1].username, "bob");
  ck_assert_str_eq(users[1].data.password, "secret");
  ck_assert_int_eq(users[1].data.role, ROLE_MONITOR);
  ck_assert_str_eq(users[2].username, "carol");
  ck_assert_str_eq(users[2].data.password, "secret");
  ck_assert_int_eq(users[2].data.role, ROLE_ADMIN);
  ck_assert_str_eq(users[3].username, "dave:east");
  ck_assert_str_eq(users[3].data.password, "pa:ss");
  ck_assert_int_eq(users[3].data.role, ROLE_ADMIN);
  ck_assert_str_eq(users[4].username, " service ");
  ck_assert_str_eq(users[4].data.password, " secret ");
  ck_assert_int_eq(users[4].data.role, ROLE_USER);
}
END_TEST

START_TEST(test_no_dissectors_flag_disables_dissectors) {
  char *argv[] = {"server", "-N"};
  config_startup_options options;
  auth_user users[MAX_USERS] = {0};
  _parse(argv, (i32) N(argv), &options, users);

  ck_assert_uint_eq(options.overrides.fields, CONFIG_OVERRIDE_DISSECTORS);
  ck_assert(!options.overrides.values.dissectors_enabled);
}
END_TEST

START_TEST(test_user_records_keep_other_overrides) {
  char record[] = "ops:secret:ADMIN";
  char *argv[] = {"server", "-p", "1095", "-u", record, "-l", "::1"};
  config_startup_options options;
  auth_user users[MAX_USERS] = {0};
  _parse(argv, (i32) N(argv), &options, users);

  ck_assert_uint_eq(
    options.overrides.fields,
    CONFIG_OVERRIDE_SOCKS_PORT | CONFIG_OVERRIDE_SOCKS_ADDRESS
  );
  ck_assert_uint_eq(options.overrides.values.socks_port, 1095);
  ck_assert_str_eq(options.overrides.values.socks_address, "::1");
  ck_assert_uint_eq(options.overrides.user_count, 1);
  ck_assert_str_eq(users[0].username, "ops");
  ck_assert_str_eq(users[0].data.password, "secret");
  ck_assert_int_eq(users[0].data.role, ROLE_ADMIN);
}
END_TEST

START_TEST(test_invalid_user_records_are_rejected) {
  // Mutable because the parser consumes the record before rejecting it.
  static char records[][24] = {
    "alice",                   // no separator
    "alice\\:secret",          // escaped separator only
    "alice:secret:USER:ADMIN", // too many separators
    ":secret",                 // empty username
    "alice:",                  // empty password
    "alice:secret:",           // empty role
    "alice:secret:admin",      // role names are case-sensitive
    "alice:secret:SUPER",      // unknown role
    "alice:secret\\q",         // unknown escape
  };
  char *argv[] = {"server", "-u", records[_i]};
  ck_assert_int_eq(_parse_exit_status(argv, (i32) N(argv)), 1);
}
END_TEST

START_TEST(test_too_many_user_records_are_rejected) {
  char names[MAX_USERS + 1][8];
  char records[MAX_USERS + 1][16];
  char *argv[2 * (MAX_USERS + 1) + 1];
  i32 argc = 0;
  argv[argc++] = "server";
  for (usize i = 0; i <= MAX_USERS; i++) {
    snprintf(names[i], sizeof(names[i]), "user%zu", i);
    snprintf(records[i], sizeof(records[i]), "%s:secret", names[i]);
    argv[argc++] = "-u";
    argv[argc++] = records[i];
  }
  ck_assert_int_eq(_parse_exit_status(argv, argc), 1);
}
END_TEST

static Suite *_args_suite() {
  Suite *s = suite_create("server_args");
  TCase *tc = tcase_create("user_records");
  tcase_add_test(tc, test_user_records_support_roles_and_escapes);
  tcase_add_test(tc, test_no_dissectors_flag_disables_dissectors);
  tcase_add_test(tc, test_user_records_keep_other_overrides);
  tcase_add_loop_test(tc, test_invalid_user_records_are_rejected, 0, 9);
  tcase_add_test(tc, test_too_many_user_records_are_rejected);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  return _run_tests(_args_suite());
}
