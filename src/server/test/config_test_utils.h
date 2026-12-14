#ifndef CONFIG_TEST_UTILS_H
#define CONFIG_TEST_UTILS_H

#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <server/config_startup.h>

static inline void
_assert_config_eq(const server_config *a, const server_config *b) {
  ck_assert_str_eq(a->socks_address, b->socks_address);
  ck_assert_str_eq(a->admin_address, b->admin_address);
  ck_assert_uint_eq(a->socks_port, b->socks_port);
  ck_assert_uint_eq(a->admin_port, b->admin_port);
  ck_assert_uint_eq(a->handshake_buffer_size, b->handshake_buffer_size);
  ck_assert_uint_eq(a->relay_buffer_size, b->relay_buffer_size);
  ck_assert_uint_eq(a->handshake_timeout_seconds, b->handshake_timeout_seconds);
  ck_assert_uint_eq(a->connect_timeout_seconds, b->connect_timeout_seconds);
  ck_assert_uint_eq(a->relay_timeout_seconds, b->relay_timeout_seconds);
  ck_assert_int_eq(a->log_enabled, b->log_enabled);
  ck_assert_str_eq(a->log_path, b->log_path);
}

static inline void
_assert_data_eq(const config_file_data *a, const config_file_data *b) {
  _assert_config_eq(&a->settings, &b->settings);
  ck_assert_uint_eq(a->users.count, b->users.count);
  for (usize i = 0; i < a->users.count; i++) {
    ck_assert_str_eq(a->users.users[i].username, b->users.users[i].username);
    ck_assert_str_eq(
      a->users.users[i].data.password,
      b->users.users[i].data.password
    );
    ck_assert_int_eq(a->users.users[i].data.role, b->users.users[i].data.role);
  }
}

static inline void
_create_temp_file(char *path, usize capacity, const char *name) {
  const char *directory = getenv("TEMP");
  if (!directory) directory = "/tmp";
  int n = snprintf(path, capacity, "%s/%s-XXXXXX", directory, name);
  ck_assert_int_gt(n, 0);
  ck_assert_uint_lt((usize) n, capacity);
  int fd = mkstemp(path);
  ck_assert_int_ge(fd, 0);
  ck_assert_int_eq(close(fd), 0);
}

static inline void _assert_build_ok(
  const config_startup_options *options,
  config_file_data *out,
  config_startup_error *error
) {
  ck_assert_int_eq(
    config_startup_build(options, out, error),
    CONFIG_STARTUP_SUCCESS
  );
}

static inline void _assert_save_ok(
  const char *path,
  const config_file_data *data,
  config_file_error *error
) {
  ck_assert_int_eq(config_save_file(path, data, error), CONFIG_FILE_SUCCESS);
}

static inline void _assert_load_ok(
  const char *path,
  const server_config *base,
  config_file_data *out,
  config_file_error *error
) {
  ck_assert_int_eq(
    config_load_file(path, base, out, error),
    CONFIG_FILE_SUCCESS
  );
}

static inline int _run_tests(Suite *suite) {
  SRunner *runner = srunner_create(suite);
  srunner_run_all(runner, CK_NORMAL);
  int failed = srunner_ntests_failed(runner);
  srunner_free(runner);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

#endif
