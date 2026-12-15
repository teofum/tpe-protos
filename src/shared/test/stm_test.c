#include <check.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <stdbool.h>
#include <stdlib.h>

enum test_states {
  A,
  B,
  C,
};

struct data {
  bool arrived[3];
  bool departed[3];
  unsigned i;
};

static void on_arrival(const unsigned state, struct selector_key *key) {
  struct data *d = (struct data *) key->data;
  d->arrived[state] = true;
}

static void on_departure(const unsigned state, struct selector_key *key) {
  struct data *d = (struct data *) key->data;
  d->departed[state] = true;
}

static unsigned on_read_ready(struct selector_key *key) {
  struct data *d = (struct data *) key->data;
  unsigned ret;

  if (d->i < C) {
    ret = ++d->i;
  } else {
    ret = C;
  }
  return ret;
}

static unsigned on_write_ready(struct selector_key *key) {
  return on_read_ready(key);
}

static unsigned on_timeout_to_c(struct selector_key *key) {
  return C;
}


static const struct state_def statbl[] = {
  {
    .state = A,
    .on_arrival = on_arrival,
    .on_departure = on_departure,
    .on_read_ready = on_read_ready,
    .on_write_ready = on_write_ready,
  },
  {
    .state = B,
    .on_arrival = on_arrival,
    .on_departure = on_departure,
    .on_read_ready = on_read_ready,
    .on_write_ready = on_write_ready,
  },
  {
    .state = C,
    .on_arrival = on_arrival,
    .on_departure = on_departure,
    .on_read_ready = on_read_ready,
    .on_write_ready = on_write_ready,
  }
};

static const struct state_def timeout_statbl[] = {
  {
    .state = A,
    .on_arrival = on_arrival,
    .on_departure = on_departure,
    .on_read_ready = on_read_ready,
  },
  {
    .state = B,
    .on_arrival = on_arrival,
    .on_departure = on_departure,
    .on_read_ready = on_read_ready,
    .on_timeout = on_timeout_to_c,
  },
  {
    .state = C,
    .on_arrival = on_arrival,
    .on_departure = on_departure,
  },
};

// static bool init = false;

START_TEST(test_buffer_misc) {
  struct state_machine stm = {
    .initial = A,
    .max_state = C,
    .states = statbl,
  };
  struct data data = {
    .i = 0,
  };
  struct selector_key key = {
    .data = &data,
  };
  stm_init(&stm);
  ck_assert_uint_eq(A, stm_state(&stm));
  ck_assert_uint_eq(false, data.arrived[A]);
  ck_assert_uint_eq(false, data.arrived[B]);
  ck_assert_uint_eq(false, data.arrived[C]);
  ck_assert_ptr_null(stm.current);

  stm_handler_read(&stm, &key);
  ck_assert_uint_eq(B, stm_state(&stm));
  ck_assert_uint_eq(true, data.arrived[A]);
  ck_assert_uint_eq(true, data.arrived[B]);
  ck_assert_uint_eq(false, data.arrived[C]);
  ck_assert_uint_eq(true, data.departed[A]);
  ck_assert_uint_eq(false, data.departed[B]);
  ck_assert_uint_eq(false, data.departed[C]);

  stm_handler_write(&stm, &key);
  ck_assert_uint_eq(C, stm_state(&stm));
  ck_assert_uint_eq(true, data.arrived[A]);
  ck_assert_uint_eq(true, data.arrived[B]);
  ck_assert_uint_eq(true, data.arrived[C]);
  ck_assert_uint_eq(true, data.departed[A]);
  ck_assert_uint_eq(true, data.departed[B]);
  ck_assert_uint_eq(false, data.departed[C]);

  stm_handler_read(&stm, &key);
  ck_assert_uint_eq(C, stm_state(&stm));
  ck_assert_uint_eq(true, data.arrived[A]);
  ck_assert_uint_eq(true, data.arrived[B]);
  ck_assert_uint_eq(true, data.arrived[C]);
  ck_assert_uint_eq(true, data.departed[A]);
  ck_assert_uint_eq(true, data.departed[B]);
  ck_assert_uint_eq(false, data.departed[C]);

  stm_handler_close(&stm, &key);
}
END_TEST


START_TEST(test_timeout_before_start) {
  struct state_machine stm = {
    .initial = A,
    .max_state = C,
    .states = timeout_statbl,
  };
  struct data data = {0};
  struct selector_key key = {.data = &data};
  stm_init(&stm);

  // Sin eventos previos: no se ejecuta on_arrival/on_departure de A
  ck_assert_uint_eq(C, stm_handler_timeout(&stm, &key, C));
  ck_assert_uint_eq(C, stm_state(&stm));
  ck_assert(!data.arrived[A]);
  ck_assert(!data.departed[A]);
  ck_assert(data.arrived[C]);
}
END_TEST

START_TEST(test_timeout_fallback_and_handler) {
  struct state_machine stm = {
    .initial = A,
    .max_state = C,
    .states = timeout_statbl,
  };
  struct data data = {0};
  struct selector_key key = {.data = &data};
  stm_init(&stm);

  stm_handler_read(&stm, &key); // A -> B
  ck_assert_uint_eq(B, stm_state(&stm));

  // B define on_timeout: ignora el fallback (A) y va a C
  ck_assert_uint_eq(C, stm_handler_timeout(&stm, &key, A));
  ck_assert_uint_eq(C, stm_state(&stm));
  ck_assert(data.departed[B]);
  ck_assert(data.arrived[C]);

  // C no define on_timeout: va al fallback (A) y corre on_departure de C
  data.arrived[A] = false;
  ck_assert_uint_eq(A, stm_handler_timeout(&stm, &key, A));
  ck_assert_uint_eq(A, stm_state(&stm));
  ck_assert(data.departed[C]);
  ck_assert(data.arrived[A]);
}
END_TEST

Suite *suite() {
  Suite *s = suite_create("nio_stm");
  TCase *tc = tcase_create("nio_stm");

  tcase_add_test(tc, test_buffer_misc);
  tcase_add_test(tc, test_timeout_before_start);
  tcase_add_test(tc, test_timeout_fallback_and_handler);
  suite_add_tcase(s, tc);

  return s;
}

int main() {
  SRunner *sr = srunner_create(suite());
  int number_failed;

  srunner_run_all(sr, CK_NORMAL);
  number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
