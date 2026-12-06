#include <check.h>
#include <stdlib.h>
#include <string.h>

#include <server/config.h>

static void fixture_init(void) {
  config_init();
}

static void assert_config_eq(const server_config *a, const server_config *b) {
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

static void assert_rejected(server_config candidate, config_status status) {
  server_config before = config_get();
  ck_assert_int_eq(config_validate(&candidate), status);
  ck_assert_int_eq(config_update(&candidate), status);
  server_config after = config_get();
  assert_config_eq(&before, &after);
}

START_TEST(test_defaults) {
  server_config config = config_get();

  ck_assert_str_eq(config.socks_address, CONFIG_DEFAULT_SOCKS_ADDRESS);
  ck_assert_str_eq(config.admin_address, CONFIG_DEFAULT_ADMIN_ADDRESS);
  ck_assert_uint_eq(config.socks_port, CONFIG_DEFAULT_SOCKS_PORT);
  ck_assert_uint_eq(config.admin_port, CONFIG_DEFAULT_ADMIN_PORT);
  ck_assert_uint_eq(
    config.handshake_buffer_size,
    CONFIG_DEFAULT_HANDSHAKE_BUFFER_SIZE
  );
  ck_assert_uint_eq(config.relay_buffer_size, CONFIG_DEFAULT_RELAY_BUFFER_SIZE);
  ck_assert_uint_eq(
    config.handshake_timeout_seconds,
    CONFIG_DEFAULT_HANDSHAKE_TIMEOUT_SECONDS
  );
  ck_assert_uint_eq(
    config.connect_timeout_seconds,
    CONFIG_DEFAULT_CONNECT_TIMEOUT_SECONDS
  );
  ck_assert_uint_eq(
    config.relay_timeout_seconds,
    CONFIG_DEFAULT_RELAY_TIMEOUT_SECONDS
  );
  ck_assert_int_eq(config.log_enabled, CONFIG_DEFAULT_LOG_ENABLED);
  ck_assert_str_eq(config.log_path, CONFIG_DEFAULT_LOG_PATH);
  ck_assert_int_eq(config_validate(&config), CONFIG_SUCCESS);
}
END_TEST

START_TEST(test_startup_update) {
  server_config candidate = config_get();
  strcpy(candidate.socks_address, "::1");
  strcpy(candidate.admin_address, "0.0.0.0");
  candidate.socks_port = 1081;
  candidate.admin_port = 8081;
  candidate.handshake_buffer_size = 1024;
  candidate.relay_buffer_size = 16384;
  candidate.handshake_timeout_seconds = 45;
  candidate.connect_timeout_seconds = 15;
  candidate.relay_timeout_seconds = 300;
  candidate.log_enabled = false;
  strcpy(candidate.log_path, "/no/such/directory/access.log");

  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config actual = config_get();
  assert_config_eq(&candidate, &actual);
}
END_TEST

START_TEST(test_reading_defaults_preserves_live_state_and_startup_lock) {
  server_config original = config_get();
  server_config changed = original;
  changed.socks_port++;
  changed.relay_timeout_seconds++;
  ck_assert_int_eq(config_update(&changed), CONFIG_SUCCESS);
  config_finish_startup();

  server_config defaults = config_defaults();
  assert_config_eq(&original, &defaults);
  server_config actual = config_get();
  assert_config_eq(&changed, &actual);
  defaults.socks_address[0] = 'x';
  defaults.log_path[0] = 'x';
  server_config fresh = config_defaults();
  assert_config_eq(&original, &fresh);
  changed.socks_port++;
  ck_assert_int_eq(config_update(&changed), CONFIG_STARTUP_ONLY);
}
END_TEST

START_TEST(test_snapshots_are_owned) {
  server_config original = config_get();
  server_config candidate = config_get();
  strcpy(candidate.socks_address, "192.0.2.10");
  strcpy(candidate.log_path, "other.log");

  server_config actual = config_get();
  assert_config_eq(&original, &actual);
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config saved = candidate;

  strcpy(candidate.socks_address, "192.0.2.20");
  strcpy(candidate.log_path, "changed.log");
  candidate.relay_buffer_size *= 2;
  actual = config_get();
  assert_config_eq(&saved, &actual);
}
END_TEST

START_TEST(test_validation_does_not_change_store) {
  server_config before = config_get();
  server_config candidate = before;
  candidate.socks_port++;
  candidate.relay_timeout_seconds++;

  ck_assert_int_eq(config_validate(&candidate), CONFIG_SUCCESS);
  server_config after = config_get();
  assert_config_eq(&before, &after);
}
END_TEST

START_TEST(test_null_candidate) {
  server_config before = config_get();
  ck_assert_int_eq(config_validate(NULL), CONFIG_INVALID_ARGUMENT);
  ck_assert_int_eq(config_update(NULL), CONFIG_INVALID_ARGUMENT);
  server_config after = config_get();
  assert_config_eq(&before, &after);
}
END_TEST

START_TEST(test_numeric_addresses) {
  static const char *addresses[] = {
    "0.0.0.0",
    "255.255.255.255",
    "::",
    "2001:db8::1",
    "::ffff:192.0.2.1",
    "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
  };
  server_config candidate = config_get();
  strcpy(candidate.socks_address, addresses[_i]);
  strcpy(candidate.admin_address, addresses[_i]);

  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config actual = config_get();
  assert_config_eq(&candidate, &actual);
}
END_TEST

START_TEST(test_invalid_addresses) {
  static const char *addresses[] = {
    "",
    "localhost",
    "256.1.2.3",
    "127.0.0.1:1080",
    "2001:db8:::1",
    "[::1]",
  };
  server_config candidate = config_get();
  strcpy(candidate.socks_address, addresses[_i]);
  assert_rejected(candidate, CONFIG_INVALID_ADDRESS);

  candidate = config_get();
  strcpy(candidate.admin_address, addresses[_i]);
  assert_rejected(candidate, CONFIG_INVALID_ADDRESS);
}
END_TEST

START_TEST(test_unterminated_addresses) {
  server_config candidate = config_get();
  memset(candidate.socks_address, '1', sizeof(candidate.socks_address));
  assert_rejected(candidate, CONFIG_INVALID_ADDRESS);

  candidate = config_get();
  memset(candidate.admin_address, '1', sizeof(candidate.admin_address));
  assert_rejected(candidate, CONFIG_INVALID_ADDRESS);
}
END_TEST

START_TEST(test_port_limits) {
  server_config candidate = config_get();
  candidate.socks_port = CONFIG_MIN_PORT;
  candidate.admin_port = CONFIG_MAX_PORT;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);

  candidate.socks_port = CONFIG_MAX_PORT;
  candidate.admin_port = CONFIG_MIN_PORT;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config actual = config_get();
  assert_config_eq(&candidate, &actual);
}
END_TEST

START_TEST(test_invalid_ports) {
  static const u32 ports[] = {0, CONFIG_MAX_PORT + 1u, UINT32_MAX};
  server_config candidate = config_get();
  candidate.socks_port = ports[_i];
  assert_rejected(candidate, CONFIG_INVALID_PORT);

  candidate = config_get();
  candidate.admin_port = ports[_i];
  assert_rejected(candidate, CONFIG_INVALID_PORT);
}
END_TEST

START_TEST(test_buffer_limits) {
  server_config candidate = config_get();
  candidate.handshake_buffer_size = CONFIG_MIN_BUFFER_SIZE;
  candidate.relay_buffer_size = CONFIG_MAX_BUFFER_SIZE;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);

  candidate.handshake_buffer_size = CONFIG_MAX_BUFFER_SIZE;
  candidate.relay_buffer_size = CONFIG_MIN_BUFFER_SIZE;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config actual = config_get();
  assert_config_eq(&candidate, &actual);
}
END_TEST

START_TEST(test_invalid_buffer_sizes) {
  static const usize sizes[] = {
    0,
    CONFIG_MIN_BUFFER_SIZE - 1u,
    CONFIG_MAX_BUFFER_SIZE + 1u,
    SIZE_MAX,
  };
  server_config candidate = config_get();
  candidate.handshake_buffer_size = sizes[_i];
  assert_rejected(candidate, CONFIG_INVALID_BUFFER_SIZE);

  candidate = config_get();
  candidate.relay_buffer_size = sizes[_i];
  assert_rejected(candidate, CONFIG_INVALID_BUFFER_SIZE);
}
END_TEST

START_TEST(test_timeout_limits) {
  server_config candidate = config_get();
  candidate.handshake_timeout_seconds = CONFIG_MIN_TIMEOUT_SECONDS;
  candidate.connect_timeout_seconds = CONFIG_MAX_TIMEOUT_SECONDS;
  candidate.relay_timeout_seconds = CONFIG_MIN_TIMEOUT_SECONDS;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);

  candidate.handshake_timeout_seconds = CONFIG_MAX_TIMEOUT_SECONDS;
  candidate.connect_timeout_seconds = CONFIG_MIN_TIMEOUT_SECONDS;
  candidate.relay_timeout_seconds = CONFIG_MAX_TIMEOUT_SECONDS;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config actual = config_get();
  assert_config_eq(&candidate, &actual);
}
END_TEST

START_TEST(test_invalid_timeouts) {
  static const u32 seconds[] = {0, CONFIG_MAX_TIMEOUT_SECONDS + 1u, UINT32_MAX};
  server_config candidate = config_get();
  candidate.handshake_timeout_seconds = seconds[_i];
  assert_rejected(candidate, CONFIG_INVALID_TIMEOUT);

  candidate = config_get();
  candidate.connect_timeout_seconds = seconds[_i];
  assert_rejected(candidate, CONFIG_INVALID_TIMEOUT);

  candidate = config_get();
  candidate.relay_timeout_seconds = seconds[_i];
  assert_rejected(candidate, CONFIG_INVALID_TIMEOUT);
}
END_TEST

START_TEST(test_log_path_limits) {
  server_config candidate = config_get();
  memset(candidate.log_path, 'a', sizeof(candidate.log_path) - 1);
  candidate.log_path[sizeof(candidate.log_path) - 1] = '\0';
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);

  // Spaces and configuration delimiters are valid filename characters.
  strcpy(candidate.log_path, "logs/access #1=latest.log");
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config actual = config_get();
  assert_config_eq(&candidate, &actual);
}
END_TEST

START_TEST(test_invalid_log_paths) {
  server_config candidate = config_get();
  candidate.log_path[0] = '\0';
  assert_rejected(candidate, CONFIG_INVALID_LOG_PATH);

  candidate.log_enabled = false;
  assert_rejected(candidate, CONFIG_INVALID_LOG_PATH);

  memset(candidate.log_path, 'a', sizeof(candidate.log_path));
  assert_rejected(candidate, CONFIG_INVALID_LOG_PATH);
}
END_TEST

START_TEST(test_runtime_update) {
  config_finish_startup();
  server_config candidate = config_get();
  candidate.handshake_buffer_size *= 2;
  candidate.relay_buffer_size *= 2;
  candidate.handshake_timeout_seconds++;
  candidate.connect_timeout_seconds++;
  candidate.relay_timeout_seconds++;
  candidate.log_enabled = false;
  strcpy(candidate.log_path, "runtime.log");

  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  server_config actual = config_get();
  assert_config_eq(&candidate, &actual);

  candidate.log_enabled = true;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
}
END_TEST

START_TEST(test_runtime_endpoint_changes_are_atomic) {
  server_config before = config_get();
  server_config candidate = before;
  switch (_i) {
  case 0:
    strcpy(candidate.socks_address, "::1");
    break;
  case 1:
    strcpy(candidate.admin_address, "::1");
    break;
  case 2:
    candidate.socks_port++;
    break;
  case 3:
    candidate.admin_port++;
    break;
  }
  candidate.log_enabled = false;
  candidate.relay_buffer_size *= 2;

  // These values are valid before startup is finished, but cannot be applied
  // during runtime. The accompanying runtime settings must also stay unchanged.
  ck_assert_int_eq(config_validate(&candidate), CONFIG_SUCCESS);
  config_finish_startup();
  ck_assert_int_eq(config_update(&candidate), CONFIG_STARTUP_ONLY);
  server_config after = config_get();
  assert_config_eq(&before, &after);
}
END_TEST

START_TEST(test_invalid_runtime_update_is_atomic) {
  config_finish_startup();
  server_config candidate = config_get();
  candidate.log_enabled = false;
  candidate.handshake_timeout_seconds++;
  candidate.relay_buffer_size = 0;
  assert_rejected(candidate, CONFIG_INVALID_BUFFER_SIZE);
}
END_TEST

START_TEST(test_finish_startup_is_idempotent) {
  config_finish_startup();
  config_finish_startup();
  server_config candidate = config_get();
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);

  candidate.socks_port++;
  ck_assert_int_eq(config_update(&candidate), CONFIG_STARTUP_ONLY);
}
END_TEST

START_TEST(test_init_resets_store_and_startup_phase) {
  server_config defaults = config_get();
  server_config candidate = defaults;
  candidate.relay_timeout_seconds++;
  candidate.socks_port++;
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
  config_finish_startup();

  config_init();
  server_config actual = config_get();
  assert_config_eq(&defaults, &actual);
  ck_assert_int_eq(config_update(&candidate), CONFIG_SUCCESS);
}
END_TEST

static Suite *config_suite(void) {
  Suite *s = suite_create("server_config");
  TCase *tc = tcase_create("config");
  tcase_add_checked_fixture(tc, fixture_init, NULL);

  tcase_add_test(tc, test_defaults);
  tcase_add_test(tc, test_startup_update);
  tcase_add_test(
    tc,
    test_reading_defaults_preserves_live_state_and_startup_lock
  );
  tcase_add_test(tc, test_snapshots_are_owned);
  tcase_add_test(tc, test_validation_does_not_change_store);
  tcase_add_test(tc, test_null_candidate);
  tcase_add_loop_test(tc, test_numeric_addresses, 0, 6);
  tcase_add_loop_test(tc, test_invalid_addresses, 0, 6);
  tcase_add_test(tc, test_unterminated_addresses);
  tcase_add_test(tc, test_port_limits);
  tcase_add_loop_test(tc, test_invalid_ports, 0, 3);
  tcase_add_test(tc, test_buffer_limits);
  tcase_add_loop_test(tc, test_invalid_buffer_sizes, 0, 4);
  tcase_add_test(tc, test_timeout_limits);
  tcase_add_loop_test(tc, test_invalid_timeouts, 0, 3);
  tcase_add_test(tc, test_log_path_limits);
  tcase_add_test(tc, test_invalid_log_paths);
  tcase_add_test(tc, test_runtime_update);
  tcase_add_loop_test(tc, test_runtime_endpoint_changes_are_atomic, 0, 4);
  tcase_add_test(tc, test_invalid_runtime_update_is_atomic);
  tcase_add_test(tc, test_finish_startup_is_idempotent);
  tcase_add_test(tc, test_init_resets_store_and_startup_phase);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(config_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
