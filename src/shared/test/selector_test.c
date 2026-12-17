#include <assert.h>
#include <check.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define INITIAL_SIZE ((size_t) 1024)

// para poder testear las funciones estaticas
#include "../selector.c"

START_TEST(test_selector_error) {
  const selector_status data[] = {
    SELECTOR_SUCCESS,
    SELECTOR_ENOMEM,
    SELECTOR_MAXFD,
    SELECTOR_IARGS,
    SELECTOR_IO,
  };
  // verifica que `selector_error' tiene mensajes especificos
  for (unsigned i = 0; i < N(data); i++) {
    ck_assert_str_ne(ERROR_DEFAULT_MSG, selector_error(data[i]));
  }
}
END_TEST

START_TEST(test_next_capacity) {
  const size_t data[] = {
    0,
    1,
    1,
    2,
    2,
    4,
    3,
    4,
    4,
    8,
    7,
    8,
    8,
    16,
    15,
    16,
    31,
    32,
    16,
    32,
    ITEMS_MAX_SIZE,
    ITEMS_MAX_SIZE,
    ITEMS_MAX_SIZE + 1,
    ITEMS_MAX_SIZE,
  };
  for (unsigned i = 0; i < N(data) / 2; i++) {
    ck_assert_uint_eq(data[i * 2 + 1] + 1, next_capacity(data[i * 2]));
  }
}
END_TEST

START_TEST(test_ensure_capacity) {
  fd_selector s = selector_new(0);
  assert(s != NULL);

  for (size_t i = 0; i < s->fd_size; i++) {
    ck_assert_int_eq(FD_UNUSED, s->fds[i].fd);
  }

  size_t n = 1;
  ck_assert_int_eq(SELECTOR_SUCCESS, ensure_capacity(s, n));
  ck_assert_uint_ge(s->fd_size, n);

  n = 10;
  ck_assert_int_eq(SELECTOR_SUCCESS, ensure_capacity(s, n));
  ck_assert_uint_ge(s->fd_size, n);

  const size_t last_size = s->fd_size;
  n = ITEMS_MAX_SIZE + 1;
  ck_assert_int_eq(SELECTOR_MAXFD, ensure_capacity(s, n));
  ck_assert_uint_eq(last_size, s->fd_size);

  for (size_t i = 0; i < s->fd_size; i++) {
    ck_assert_int_eq(FD_UNUSED, s->fds[i].fd);
  }

  selector_destroy(s);

  ck_assert_ptr_null(selector_new(ITEMS_MAX_SIZE + 1));
}
END_TEST

// callbacks de prueba
static void *data_mark = (void *) 0x0FF1CE;

static int open_high_fd(void) {
  struct rlimit rl;
  ck_assert_int_eq(getrlimit(RLIMIT_NOFILE, &rl), 0);
  if (rl.rlim_cur <= 1024 && rl.rlim_max > 1024) {
    rl.rlim_cur = rl.rlim_max < 4096 ? rl.rlim_max : 4096;
    ck_assert_int_eq(setrlimit(RLIMIT_NOFILE, &rl), 0);
  }

  int p[2];
  ck_assert_int_eq(pipe(p), 0);
  int fd = fcntl(p[0], F_DUPFD, 1024);
  ck_assert_int_ge(fd, 1024);
  close(p[0]);
  close(p[1]);
  return fd;
}
static unsigned destroy_count = 0;
static void destroy_callback(struct selector_key *key) {
  ck_assert_ptr_nonnull(key->s);
  ck_assert_int_ge(key->fd, 0);
  ck_assert_int_lt(key->fd, ITEMS_MAX_SIZE);

  ck_assert_ptr_eq(data_mark, key->data);
  destroy_count++;
}

START_TEST(test_selector_register_fd) {
  destroy_count = 0;
  fd_selector s = selector_new(INITIAL_SIZE);
  assert(s != NULL);

  ck_assert_uint_eq(SELECTOR_IARGS, selector_register(0, -1, 0, 0, data_mark));

  const struct fd_handler h = {
    .handle_read = NULL,
    .handle_write = NULL,
    .handle_close = destroy_callback,
  };
  // Un fd por encima de FD_SETSIZE verifica que ya no hay límite de select.
  int fd = open_high_fd();
  ck_assert_uint_eq(
    SELECTOR_SUCCESS,
    selector_register(s, fd, &h, 0, data_mark)
  );
  const struct item *item = s->fds + fd;
  ck_assert_int_eq(fd, s->max_fd);
  ck_assert_int_eq(fd, item->fd);
  ck_assert_ptr_eq(&h, item->handler);
  ck_assert_uint_eq(0, item->interest);
  ck_assert_ptr_eq(data_mark, item->data);

  selector_destroy(s);
  close(fd);
  // destroy desregistró?
  ck_assert_uint_eq(1, destroy_count);
}
END_TEST

START_TEST(test_selector_register_unregister_register) {
  destroy_count = 0;
  fd_selector s = selector_new(INITIAL_SIZE);
  assert(s != NULL);

  const struct fd_handler h = {
    .handle_read = NULL,
    .handle_write = NULL,
    .handle_close = destroy_callback,
  };
  int fd = open_high_fd();
  ck_assert_uint_eq(
    SELECTOR_SUCCESS,
    selector_register(s, fd, &h, 0, data_mark)
  );
  ck_assert_uint_eq(SELECTOR_SUCCESS, selector_unregister_fd(s, fd));

  const struct item *item = s->fds + fd;
  ck_assert_int_eq(0, s->max_fd);
  ck_assert_int_eq(FD_UNUSED, item->fd);
  ck_assert_ptr_eq(0x00, item->handler);
  ck_assert_uint_eq(0, item->interest);
  ck_assert_ptr_eq(0x00, item->data);

  ck_assert_uint_eq(
    SELECTOR_SUCCESS,
    selector_register(s, fd, &h, 0, data_mark)
  );
  item = s->fds + fd;
  ck_assert_int_eq(fd, s->max_fd);
  ck_assert_int_eq(fd, item->fd);
  ck_assert_ptr_eq(&h, item->handler);
  ck_assert_uint_eq(0, item->interest);
  ck_assert_ptr_eq(data_mark, item->data);

  selector_destroy(s);
  close(fd);
  ck_assert_uint_eq(2, destroy_count);
}
END_TEST

START_TEST(test_selector_register_at_capacity_boundary) {
  destroy_count = 0;
  fd_selector s = selector_new(4);
  ck_assert_ptr_nonnull(s);
  const size_t old_size = s->fd_size;

  int p[2];
  ck_assert_int_eq(pipe(p), 0);
  int fd = fcntl(p[0], F_DUPFD, (int) old_size);
  ck_assert_int_eq(fd, (int) old_size);
  close(p[0]);
  close(p[1]);

  const struct fd_handler h = {
    .handle_read = NULL,
    .handle_write = NULL,
    .handle_close = destroy_callback,
  };
  ck_assert_uint_eq(
    SELECTOR_SUCCESS,
    selector_register(s, fd, &h, 0, data_mark)
  );
  ck_assert_uint_gt(s->fd_size, old_size);
  const struct item *item = s->fds + fd;
  ck_assert_int_eq(fd, item->fd);
  ck_assert_ptr_eq(&h, item->handler);
  ck_assert_ptr_eq(data_mark, item->data);

  selector_destroy(s);
  close(fd);
  ck_assert_uint_eq(1, destroy_count);
}
END_TEST

static int read_calls = 0;
static void read_count_callback(struct selector_key *key) {
  (void) key;
  read_calls++;
}

START_TEST(test_selector_noop_removed_from_epoll) {
  destroy_count = 0;
  read_calls = 0;
  fd_selector s = selector_new(16);
  ck_assert_ptr_nonnull(s);
  s->master_t.tv_sec = 0;
  s->master_t.tv_nsec = 100000000L;

  int sv[2];
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
  const struct fd_handler h = {
    .handle_read = read_count_callback,
    .handle_write = NULL,
    .handle_close = destroy_callback,
  };
  ck_assert_uint_eq(
    SELECTOR_SUCCESS,
    selector_register(s, sv[0], &h, OP_NOOP, data_mark)
  );
  ck_assert(!s->fds[sv[0]].in_epoll);

  // Cerrar el peer con el fd en OP_NOOP no debe despertar el selector.
  close(sv[1]);
  struct timespec t0, t1;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  ck_assert_uint_eq(SELECTOR_SUCCESS, selector_select(s));
  clock_gettime(CLOCK_MONOTONIC, &t1);
  long long elapsed_ns =
    (t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec);
  ck_assert(elapsed_ns >= 50000000LL);
  ck_assert_int_eq(read_calls, 0);

  // Al recuperar interés, el HUP pendiente se despacha como lectura.
  ck_assert_uint_eq(
    SELECTOR_SUCCESS,
    selector_set_interest(s, sv[0], OP_READ)
  );
  ck_assert(s->fds[sv[0]].in_epoll);
  s->master_t.tv_nsec = 0;
  ck_assert_uint_eq(SELECTOR_SUCCESS, selector_select(s));
  ck_assert_int_eq(read_calls, 1);

  // Volver a OP_NOOP lo saca de epoll para no repetir el HUP indefinidamente.
  ck_assert_uint_eq(
    SELECTOR_SUCCESS,
    selector_set_interest(s, sv[0], OP_NOOP)
  );
  ck_assert(!s->fds[sv[0]].in_epoll);

  selector_destroy(s);
  close(sv[0]);
  ck_assert_uint_eq(1, destroy_count);
}
END_TEST

Suite *suite() {
  Suite *s = suite_create("nio");
  TCase *tc = tcase_create("nio");

  tcase_add_test(tc, test_next_capacity);
  tcase_add_test(tc, test_selector_error);
  tcase_add_test(tc, test_ensure_capacity);
  tcase_add_test(tc, test_selector_register_fd);
  tcase_add_test(tc, test_selector_register_at_capacity_boundary);
  tcase_add_test(tc, test_selector_noop_removed_from_epoll);
  tcase_add_test(tc, test_selector_register_unregister_register);
  suite_add_tcase(s, tc);

  return s;
}

int main() {
  int number_failed;
  SRunner *sr = srunner_create(suite());

  srunner_run_all(sr, CK_NORMAL);
  number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
