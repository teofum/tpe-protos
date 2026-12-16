#include <check.h>
#include <shared/time_utils.h>
#include <stdlib.h>

static struct timespec ts(time_t sec, long nsec) {
  return (struct timespec){.tv_sec = sec, .tv_nsec = nsec};
}

START_TEST(test_deadline_after) {
  struct timespec d = deadline_after(ts(100, 500), 30);
  ck_assert_int_eq(130, d.tv_sec);
  ck_assert_int_eq(500, d.tv_nsec);
  ck_assert(deadline_is_armed(d));
}
END_TEST

START_TEST(test_deadline_none_never_expires) {
  ck_assert(!deadline_is_armed(DEADLINE_NONE));
  ck_assert(!deadline_expired(DEADLINE_NONE, ts(1000000, 0)));
}
END_TEST

START_TEST(test_deadline_expired) {
  struct timespec d = ts(130, 500);

  // Antes: segundo menor, o mismo segundo con nsec menor
  ck_assert(!deadline_expired(d, ts(129, 999999999)));
  ck_assert(!deadline_expired(d, ts(130, 499)));

  // Justo en el deadline o después
  ck_assert(deadline_expired(d, ts(130, 500)));
  ck_assert(deadline_expired(d, ts(130, 501)));
  ck_assert(deadline_expired(d, ts(131, 0)));
}
END_TEST

START_TEST(test_deadline_with_real_clock) {
  struct timespec now = get_monotonic_time();
  struct timespec d = deadline_after(now, 1);
  ck_assert(!deadline_expired(d, now));
  ck_assert(!deadline_expired(d, get_monotonic_time()));
}
END_TEST

Suite *suite() {
  Suite *s = suite_create("time_utils");
  TCase *tc = tcase_create("deadline");

  tcase_add_test(tc, test_deadline_after);
  tcase_add_test(tc, test_deadline_none_never_expires);
  tcase_add_test(tc, test_deadline_expired);
  tcase_add_test(tc, test_deadline_with_real_clock);
  suite_add_tcase(s, tc);

  return s;
}

int main() {
  SRunner *sr = srunner_create(suite());
  srunner_run_all(sr, CK_NORMAL);
  int number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}