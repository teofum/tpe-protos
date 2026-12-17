#include <check.h>
#include <stdlib.h>
#include <string.h>

#include <tester/args.h>

static tester_args parse(char **argv, int argc) {
  tester_args args;
  tester_parse_args(argc, argv, &args);
  return args;
}

START_TEST(test_short_defaults) {
  char *argv[] = {
    "tester",
    "--admin-user",
    "admin",
    "--admin-pass",
    "secret",
    "-u",
    "user:pass",
    "-w",
    "short",
  };
  tester_args a = parse(argv, (int) (sizeof argv / sizeof argv[0]));
  ck_assert_str_eq(a.admin_address, "127.0.0.1");
  ck_assert_uint_eq(a.admin_port, 1081);
  ck_assert_str_eq(a.socks_address, "127.0.0.1");
  ck_assert_uint_eq(a.socks_port, 1080);
  ck_assert_uint_eq(a.interval_ms, 250);
  ck_assert(a.log_enabled);
  ck_assert_uint_eq(a.concurrency, 500);
  ck_assert_uint_eq(a.ramp_max, 10000);
  ck_assert_uint_eq(a.persistent_max, 100);
  ck_assert_ptr_null(a.output_path);
}
END_TEST

START_TEST(test_combined_args) {
  char *argv[] = {
    "tester",    "-a",
    "10.0.0.1",  "-p",
    "9000",      "--admin-user",
    "admin",     "--admin-pass",
    "secret",    "--socks-addr",
    "10.0.0.2",  "--socks-port",
    "9001",      "-u",
    "alice:one", "-u",
    "bob:two",   "-w",
    "combined",  "-o",
    "out.csv",   "--interval",
    "125",       "--duration",
    "7",         "--log",
    "off",       "--ramp-max",
    "123",       "--persistent-max",
    "45",
  };
  tester_args a = parse(argv, (int) (sizeof argv / sizeof argv[0]));
  ck_assert_str_eq(a.admin_address, "10.0.0.1");
  ck_assert_uint_eq(a.admin_port, 9000);
  ck_assert_str_eq(a.socks_address, "10.0.0.2");
  ck_assert_uint_eq(a.socks_port, 9001);
  ck_assert_uint_eq(a.n_users, 2);
  ck_assert_str_eq(a.users[0].user, "alice");
  ck_assert_str_eq(a.users[0].pass, "one");
  ck_assert_str_eq(a.users[1].user, "bob");
  ck_assert_str_eq(a.users[1].pass, "two");
  ck_assert_int_eq(a.workload, WL_COMBINED);
  ck_assert_str_eq(a.output_path, "out.csv");
  ck_assert_uint_eq(a.interval_ms, 125);
  ck_assert_uint_eq(a.duration_ms, 7000);
  ck_assert(!a.log_enabled);
  ck_assert_uint_eq(a.ramp_max, 123);
  ck_assert_uint_eq(a.persistent_max, 45);
}
END_TEST

START_TEST(test_real_world_concurrency_default) {
  char *argv[] = {
    "tester",
    "--admin-user",
    "admin",
    "--admin-pass",
    "secret",
    "-u",
    "user:pass",
    "-w",
    "real-world",
  };
  tester_args a = parse(argv, (int) (sizeof argv / sizeof argv[0]));
  ck_assert_int_eq(a.workload, WL_REAL_WORLD);
  ck_assert_uint_eq(a.concurrency, 2);
}
END_TEST

static Suite *args_suite(void) {
  Suite *s = suite_create("tester_args");
  TCase *tc = tcase_create("args");
  tcase_add_test(tc, test_short_defaults);
  tcase_add_test(tc, test_combined_args);
  tcase_add_test(tc, test_real_world_concurrency_default);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(args_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
