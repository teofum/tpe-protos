#include <check.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include <client/args.h>
#include <shared/types.h>

START_TEST(test_defaults) {
  char *argv[] = {"client", NULL};
  const char *address = NULL;
  u16 port = 0;

  client_parse_args(1, argv, &address, &port);

  ck_assert_str_eq(address, "127.0.0.1");
  ck_assert_uint_eq(port, 1081);
}
END_TEST

START_TEST(test_short_options) {
  char *argv[] = {"client", "-a", "::1", "-p", "9999", NULL};
  const char *address = NULL;
  u16 port = 0;

  client_parse_args(5, argv, &address, &port);

  ck_assert_str_eq(address, "::1");
  ck_assert_uint_eq(port, 9999);
}
END_TEST

START_TEST(test_long_options) {
  char *argv[] = {
    "client",
    "--address",
    "10.0.0.5",
    "--port=1082",
    NULL,
  };
  const char *address = NULL;
  u16 port = 0;

  client_parse_args(4, argv, &address, &port);

  ck_assert_str_eq(address, "10.0.0.5");
  ck_assert_uint_eq(port, 1082);
}
END_TEST

static Suite *client_args_suite(void) {
  Suite *s = suite_create("client_args");
  TCase *tc = tcase_create("core");

  tcase_add_test(tc, test_defaults);
  tcase_add_test(tc, test_short_options);
  tcase_add_test(tc, test_long_options);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  Suite *s = client_args_suite();
  SRunner *sr = srunner_create(s);

  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
