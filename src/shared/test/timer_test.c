#include <check.h>
#include <stdlib.h>

#include <shared/time_utils.h>
#include <shared/timer.h>

static struct timespec _ms(u64 ms) {
  return (struct timespec){
    .tv_sec = ms / 1000,
    .tv_nsec = (ms % 1000) * 1000000,
  };
}

static struct timespec _now_minus(u64 ms) {
  struct timespec ts = get_monotonic_time();
  struct timespec d = _ms(ms);

  ts.tv_sec -= d.tv_sec;
  ts.tv_nsec -= d.tv_nsec;
  if (ts.tv_nsec < 0) {
    ts.tv_sec--;
    ts.tv_nsec += 1000000000;
  }
  return ts;
}

START_TEST(test_init) {
  timer t;
  timer_init(&t, 2500, TIMER_ENABLED);

  ck_assert_int_eq(t.interval.tv_sec, 2);
  ck_assert_int_eq(t.interval.tv_nsec, 500000000);
  ck_assert_int_eq(t.counter.tv_sec, 0);
  ck_assert_int_eq(t.counter.tv_nsec, 0);
  ck_assert_int_eq(t.mode, TIMER_ENABLED);

  timer_init(&t, 0, TIMER_DISABLED);
  ck_assert_int_eq(t.interval.tv_sec, 0);
  ck_assert_int_eq(t.interval.tv_nsec, 0);
  ck_assert_int_eq(t.mode, TIMER_DISABLED);
}
END_TEST

START_TEST(test_setters_and_reset) {
  timer t;
  timer_init(&t, 100, TIMER_ENABLED);

  timer_set_interval(&t, 1234);
  ck_assert_int_eq(t.interval.tv_sec, 1);
  ck_assert_int_eq(t.interval.tv_nsec, 234000000);

  timer_set_mode(&t, TIMER_ONCE);
  ck_assert_int_eq(t.mode, TIMER_ONCE);

  t.counter = _ms(500);
  timer_reset(&t);
  ck_assert_int_eq(t.counter.tv_sec, 0);
  ck_assert_int_eq(t.counter.tv_nsec, 0);
}
END_TEST

START_TEST(test_disabled_is_noop) {
  timer t;
  timer_init(&t, 100, TIMER_DISABLED);
  t.counter = _ms(50);
  t.last_update = _now_minus(500);

  ck_assert(!timer_update(&t));
  ck_assert_int_eq(t.counter.tv_sec, 0);
  ck_assert_int_eq(t.counter.tv_nsec, 50000000);
  ck_assert_int_eq(t.mode, TIMER_DISABLED);
}
END_TEST

START_TEST(test_enabled_triggers_and_subtracts) {
  timer t;
  timer_init(&t, 100, TIMER_ENABLED);
  t.counter = _ms(105);
  t.last_update = get_monotonic_time();

  ck_assert(timer_update(&t));
  ck_assert_int_eq(t.mode, TIMER_ENABLED);
  ck_assert(t.counter.tv_sec == 0);
  ck_assert(t.counter.tv_nsec >= 5000000);
  ck_assert(t.counter.tv_nsec < 100000000);
}
END_TEST

START_TEST(test_once_disables_and_resets) {
  timer t;
  timer_init(&t, 100, TIMER_ONCE);
  t.counter = _ms(105);
  t.last_update = get_monotonic_time();

  ck_assert(timer_update(&t));
  ck_assert_int_eq(t.mode, TIMER_DISABLED);
  ck_assert_int_eq(t.counter.tv_sec, 0);
  ck_assert_int_eq(t.counter.tv_nsec, 0);

  ck_assert(!timer_update(&t));
}
END_TEST

START_TEST(test_reenable_starts_from_now) {
  timer t;
  timer_init(&t, 100, TIMER_DISABLED);
  t.last_update = _now_minus(500);

  timer_set_mode(&t, TIMER_ENABLED);
  ck_assert(!timer_update(&t));
  ck_assert(t.counter.tv_sec == 0);
  ck_assert(t.counter.tv_nsec < 100000000);
}
END_TEST

Suite *suite() {
  Suite *s = suite_create("timer");
  TCase *tc = tcase_create("timer");

  tcase_add_test(tc, test_init);
  tcase_add_test(tc, test_setters_and_reset);
  tcase_add_test(tc, test_disabled_is_noop);
  tcase_add_test(tc, test_enabled_triggers_and_subtracts);
  tcase_add_test(tc, test_once_disables_and_resets);
  tcase_add_test(tc, test_reenable_starts_from_now);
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
