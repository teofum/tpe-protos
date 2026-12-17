#include <check.h>
#include <stddef.h>

#include <shared/types.h>

#include <shared/dyn_array.h>

#include "config_test_utils.h"

#define N(x) (sizeof(x) / sizeof((x)[0]))

static i32 _compare_int(const int *element, const int *key) {
  return (*element > *key) - (*element < *key);
}

static i32 _compare_int_ptr(const int **element, const int *key) {
  return (**element > *key) - (**element < *key);
}

START_TEST(test_bsearch_empty_array) {
  dyn_array(int) array;
  da_init(&array);

  int key = 42;
  ck_assert_uint_eq(da_bsearch(&array, &key, _compare_int), 0);

  da_free(&array);
}
END_TEST

START_TEST(test_bsearch_lower_bound) {
  dyn_array(int) array;
  da_init(&array);
  int values[] = {1, 3, 5, 7};
  for (usize i = 0; i < N(values); i++) { da_push(&array, &values[i]); }

  int below = 0;
  int first = 1;
  int between = 2;
  int middle = 3;
  int last = 7;
  int above = 8;
  ck_assert_uint_eq(da_bsearch(&array, &below, _compare_int), 0);
  ck_assert_uint_eq(da_bsearch(&array, &first, _compare_int), 0);
  ck_assert_uint_eq(da_bsearch(&array, &between, _compare_int), 1);
  ck_assert_uint_eq(da_bsearch(&array, &middle, _compare_int), 1);
  ck_assert_uint_eq(da_bsearch(&array, &last, _compare_int), 3);
  ck_assert_uint_eq(da_bsearch(&array, &above, _compare_int), 4);

  da_free(&array);
}
END_TEST

START_TEST(test_bsearch_returns_first_duplicate) {
  dyn_array(int) array;
  da_init(&array);
  int values[] = {1, 2, 2, 2, 4};
  for (usize i = 0; i < N(values); i++) { da_push(&array, &values[i]); }

  int key = 2;
  ck_assert_uint_eq(da_bsearch(&array, &key, _compare_int), 1);
  key = 3;
  ck_assert_uint_eq(da_bsearch(&array, &key, _compare_int), 4);

  da_free(&array);
}
END_TEST

START_TEST(test_bsearch_pointer_elements) {
  dyn_array(int *) array;
  da_init(&array);
  int values[] = {10, 20, 30};
  for (usize i = 0; i < N(values); i++) {
    int *ptr = &values[i];
    da_push(&array, &ptr);
  }

  int key = 20;
  usize index = da_bsearch(&array, &key, _compare_int_ptr);
  ck_assert_uint_eq(index, 1);
  ck_assert_ptr_eq(*da_get(&array, index), &values[1]);

  key = 25;
  ck_assert_uint_eq(da_bsearch(&array, &key, _compare_int_ptr), 2);

  da_free(&array);
}
END_TEST

START_TEST(test_remove_preserves_order) {
  dyn_array(int) array;
  da_init(&array);
  int values[] = {1, 2, 3, 4};
  for (usize i = 0; i < N(values); i++) { da_push(&array, &values[i]); }

  da_remove(&array, 1);
  ck_assert_uint_eq(da_size(&array), 3);
  ck_assert_int_eq(*da_get(&array, 0), 1);
  ck_assert_int_eq(*da_get(&array, 1), 3);
  ck_assert_int_eq(*da_get(&array, 2), 4);

  da_remove(&array, 0);
  ck_assert_uint_eq(da_size(&array), 2);
  ck_assert_int_eq(*da_get(&array, 0), 3);
  ck_assert_int_eq(*da_get(&array, 1), 4);

  da_free(&array);
}
END_TEST

START_TEST(test_pop_peek_and_idempotent_free) {
  dyn_array(int) array;
  da_init(&array);
  int values[] = {1, 2, 3};
  for (usize i = 0; i < N(values); i++) { da_push(&array, &values[i]); }

  ck_assert_int_eq(*da_peek(&array), 3);
  da_pop(&array);
  ck_assert_uint_eq(da_size(&array), 2);
  ck_assert_int_eq(*da_peek(&array), 2);

  da_free(&array);
  da_free(&array);
  ck_assert_uint_eq(da_size(&array), 0);
  ck_assert_ptr_null(da_get(&array, 0));
}
END_TEST

static Suite *_dyn_array_suite() {
  Suite *s = suite_create("dyn_array");
  TCase *tc = tcase_create("bsearch");
  tcase_add_test(tc, test_bsearch_empty_array);
  tcase_add_test(tc, test_bsearch_lower_bound);
  tcase_add_test(tc, test_bsearch_returns_first_duplicate);
  tcase_add_test(tc, test_bsearch_pointer_elements);
  tcase_add_test(tc, test_remove_preserves_order);
  tcase_add_test(tc, test_pop_peek_and_idempotent_free);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  return _run_tests(_dyn_array_suite());
}
