#include <check.h>
#include <signal.h>
#include <stdlib.h>

#include "../server_signals.c"

#define RAISE_SUCCESS 0

START_TEST(test_install_starts_without_exit_request) {
  server_signals_install();

  ck_assert(!server_signals_exit_requested());
}
END_TEST

START_TEST(test_sigterm_requests_exit) {
  server_signals_install();

  ck_assert_int_eq(raise(SIGTERM), RAISE_SUCCESS);

  ck_assert(server_signals_exit_requested());
}
END_TEST

START_TEST(test_sigint_requests_exit) {
  server_signals_install();

  ck_assert_int_eq(raise(SIGINT), RAISE_SUCCESS);

  ck_assert(server_signals_exit_requested());
}
END_TEST

START_TEST(test_file_size_limit_signal_is_ignored) {
  server_signals_install();

  ck_assert_int_eq(raise(SIGXFSZ), RAISE_SUCCESS);

  ck_assert(!server_signals_exit_requested());
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_signals");
  TCase *tc = tcase_create("server_signals");
  tcase_add_test(tc, test_install_starts_without_exit_request);
  tcase_add_test(tc, test_file_size_limit_signal_is_ignored);
  tcase_add_test(tc, test_sigterm_requests_exit);
  tcase_add_test(tc, test_sigint_requests_exit);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
