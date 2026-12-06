#include <check.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <server/config_startup.h>

#define N(x) (sizeof(x) / sizeof((x)[0]))

static char test_path[4096];

static const char file_settings[] = "socks_address=::1\n"
                                    "admin_address=192.0.2.10\n"
                                    "socks_port=1085\n"
                                    "admin_port=8090\n"
                                    "handshake_buffer_size=2048\n"
                                    "relay_buffer_size=32768\n"
                                    "handshake_timeout_seconds=45\n"
                                    "connect_timeout_seconds=60\n"
                                    "relay_timeout_seconds=600\n"
                                    "log_enabled=false\n"
                                    "log_path=file.log\n";

static const u32 override_fields[] = {
  CONFIG_OVERRIDE_SOCKS_ADDRESS,
  CONFIG_OVERRIDE_ADMIN_ADDRESS,
  CONFIG_OVERRIDE_SOCKS_PORT,
  CONFIG_OVERRIDE_ADMIN_PORT,
  CONFIG_OVERRIDE_HANDSHAKE_BUFFER_SIZE,
  CONFIG_OVERRIDE_RELAY_BUFFER_SIZE,
  CONFIG_OVERRIDE_HANDSHAKE_TIMEOUT_SECONDS,
  CONFIG_OVERRIDE_CONNECT_TIMEOUT_SECONDS,
  CONFIG_OVERRIDE_RELAY_TIMEOUT_SECONDS,
  CONFIG_OVERRIDE_LOG_ENABLED,
  CONFIG_OVERRIDE_LOG_PATH,
};

static void fixture_init(void) {
  auth_init();
  config_init();
  const char *directory = getenv("TEMP");
  if (!directory) directory = "/tmp";
  int n = snprintf(
    test_path,
    sizeof(test_path),
    "%s/config-startup-XXXXXX",
    directory
  );
  ck_assert_int_gt(n, 0);
  ck_assert_uint_lt((usize) n, sizeof(test_path));
  int fd = mkstemp(test_path);
  ck_assert_int_ge(fd, 0);
  ck_assert_int_eq(close(fd), 0);
}

static void fixture_destroy(void) {
  unlink(test_path);
  auth_shutdown();
}

static void write_text(const char *text) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_uint_eq(fwrite(text, 1, strlen(text), file), strlen(text));
  ck_assert_int_eq(fclose(file), 0);
}

static server_config expected_file_settings(void) {
  server_config settings = config_defaults();
  strcpy(settings.socks_address, "::1");
  strcpy(settings.admin_address, "192.0.2.10");
  settings.socks_port = 1085;
  settings.admin_port = 8090;
  settings.handshake_buffer_size = 2048;
  settings.relay_buffer_size = 32768;
  settings.handshake_timeout_seconds = 45;
  settings.connect_timeout_seconds = 60;
  settings.relay_timeout_seconds = 600;
  settings.log_enabled = false;
  strcpy(settings.log_path, "file.log");
  return settings;
}

static void assert_settings_eq(const server_config *a, const server_config *b) {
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

static void
assert_data_eq(const config_file_data *a, const config_file_data *b) {
  assert_settings_eq(&a->settings, &b->settings);
  ck_assert_uint_eq(a->users.count, b->users.count);
  for (usize i = 0; i < a->users.count; i++) {
    ck_assert_str_eq(a->users.users[i].username, b->users.users[i].username);
    ck_assert_str_eq(a->users.users[i].password, b->users.users[i].password);
  }
}

static config_file_data existing_output(void) {
  auth_user user = {.username = "saved", .password = "original"};
  config_startup_options options = {
    .overrides = {
      .fields = CONFIG_OVERRIDE_SOCKS_PORT,
      .values.socks_port = 1090,
      .users = &user,
      .user_count = 1,
    },
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  return out;
}

static void
assert_existing_output(const config_file_data *out, const auth_user *users) {
  ck_assert_uint_eq(out->settings.socks_port, 1090);
  ck_assert_ptr_eq(out->users.users, users);
  ck_assert_uint_eq(out->users.count, 1);
  ck_assert_str_eq(out->users.users[0].username, "saved");
  ck_assert_str_eq(out->users.users[0].password, "original");
}

START_TEST(test_defaults_without_initializing_auth) {
  auth_shutdown();
  config_startup_options options = {0};
  config_file_data out = {0};
  config_startup_error error = {
    .file_status = CONFIG_FILE_IO_ERROR,
    .file_error = {.line = 99, .key = "stale", .system_errno = EIO},
    .override_status = CONFIG_INVALID_PORT,
    .user_index = 10,
  };
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_SUCCESS
  );
  server_config defaults = config_defaults();
  assert_settings_eq(&defaults, &out.settings);
  ck_assert_uint_eq(out.users.count, 0);
  ck_assert_ptr_null(out.users.users);
  ck_assert_int_eq(error.file_status, CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(error.file_error.line, 0);
  ck_assert_str_eq(error.file_error.key, "");
  ck_assert_int_eq(error.file_error.system_errno, 0);
  ck_assert_int_eq(error.override_status, CONFIG_SUCCESS);
  ck_assert_uint_eq(error.user_index, 0);
  config_file_free(&out);
  auth_init();
}
END_TEST

START_TEST(test_file_and_ignored_parser_defaults) {
  write_text(file_settings);
  config_startup_options options = {.file_path = test_path};
  options.overrides.values = config_defaults();
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  server_config expected = expected_file_settings();
  assert_settings_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_only_explicit_fields_override_file) {
  write_text(file_settings);
  config_startup_options options = {.file_path = test_path};
  options.overrides.fields = override_fields[_i];
  options.overrides.values = config_defaults();
  server_config expected = expected_file_settings();
  server_config defaults = config_defaults();
  switch (_i) {
  case 0:
    strcpy(expected.socks_address, defaults.socks_address);
    break;
  case 1:
    strcpy(expected.admin_address, defaults.admin_address);
    break;
  case 2:
    expected.socks_port = defaults.socks_port;
    break;
  case 3:
    expected.admin_port = defaults.admin_port;
    break;
  case 4:
    expected.handshake_buffer_size = defaults.handshake_buffer_size;
    break;
  case 5:
    expected.relay_buffer_size = defaults.relay_buffer_size;
    break;
  case 6:
    expected.handshake_timeout_seconds = defaults.handshake_timeout_seconds;
    break;
  case 7:
    expected.connect_timeout_seconds = defaults.connect_timeout_seconds;
    break;
  case 8:
    expected.relay_timeout_seconds = defaults.relay_timeout_seconds;
    break;
  case 9:
    expected.log_enabled = defaults.log_enabled;
    break;
  case 10:
    strcpy(expected.log_path, defaults.log_path);
    break;
  }
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  assert_settings_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_explicit_false_and_unmarked_invalid_values) {
  write_text("log_enabled=true\nsocks_port=1085\n");
  config_startup_options options = {.file_path = test_path};
  options.overrides.fields = _i == 0 ? 0 : CONFIG_OVERRIDE_LOG_ENABLED;
  options.overrides.values.log_enabled = false;
  options.overrides.values.socks_port = 0;
  memset(
    options.overrides.values.socks_address,
    'a',
    sizeof(options.overrides.values.socks_address)
  );
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_int_eq(out.settings.log_enabled, _i == 0);
  ck_assert_uint_eq(out.settings.socks_port, 1085);
  config_file_free(&out);
}
END_TEST

START_TEST(test_all_fields_override_file) {
  write_text(file_settings);
  config_startup_options options = {.file_path = test_path};
  options.overrides.fields = CONFIG_OVERRIDE_ALL;
  options.overrides.values = config_defaults();
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  server_config expected = config_defaults();
  assert_settings_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_partial_file_retains_defaults) {
  write_text("socks_port=1085\n");
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {
      .fields = CONFIG_OVERRIDE_RELAY_BUFFER_SIZE,
      .values.relay_buffer_size = 16384
    },
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  server_config expected = config_defaults();
  expected.socks_port = 1085;
  expected.relay_buffer_size = 16384;
  assert_settings_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_invalid_overrides_preserve_previous_output) {
  config_startup_options options = {0};
  options.overrides.values = config_defaults();
  config_status expected;
  switch (_i) {
  case 0:
    options.overrides.fields = CONFIG_OVERRIDE_SOCKS_ADDRESS;
    memset(
      options.overrides.values.socks_address,
      'a',
      sizeof(options.overrides.values.socks_address)
    );
    expected = CONFIG_INVALID_ADDRESS;
    break;
  case 1:
    options.overrides.fields = CONFIG_OVERRIDE_ADMIN_ADDRESS;
    strcpy(options.overrides.values.admin_address, "bad");
    expected = CONFIG_INVALID_ADDRESS;
    break;
  case 2:
    options.overrides.fields = CONFIG_OVERRIDE_SOCKS_PORT;
    options.overrides.values.socks_port = 0;
    expected = CONFIG_INVALID_PORT;
    break;
  case 3:
    options.overrides.fields = CONFIG_OVERRIDE_ADMIN_PORT;
    options.overrides.values.admin_port = UINT32_MAX;
    expected = CONFIG_INVALID_PORT;
    break;
  case 4:
    options.overrides.fields = CONFIG_OVERRIDE_HANDSHAKE_BUFFER_SIZE;
    options.overrides.values.handshake_buffer_size = 0;
    expected = CONFIG_INVALID_BUFFER_SIZE;
    break;
  case 5:
    options.overrides.fields = CONFIG_OVERRIDE_RELAY_BUFFER_SIZE;
    options.overrides.values.relay_buffer_size = SIZE_MAX;
    expected = CONFIG_INVALID_BUFFER_SIZE;
    break;
  case 6:
    options.overrides.fields = CONFIG_OVERRIDE_HANDSHAKE_TIMEOUT_SECONDS;
    options.overrides.values.handshake_timeout_seconds = 0;
    expected = CONFIG_INVALID_TIMEOUT;
    break;
  case 7:
    options.overrides.fields = CONFIG_OVERRIDE_CONNECT_TIMEOUT_SECONDS;
    options.overrides.values.connect_timeout_seconds = 3601;
    expected = CONFIG_INVALID_TIMEOUT;
    break;
  case 8:
    options.overrides.fields = CONFIG_OVERRIDE_RELAY_TIMEOUT_SECONDS;
    options.overrides.values.relay_timeout_seconds = UINT32_MAX;
    expected = CONFIG_INVALID_TIMEOUT;
    break;
  default:
    options.overrides.fields = CONFIG_OVERRIDE_LOG_PATH;
    memset(
      options.overrides.values.log_path,
      'a',
      sizeof(options.overrides.values.log_path)
    );
    expected = CONFIG_INVALID_LOG_PATH;
    break;
  }
  config_file_data out = existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_INVALID_OVERRIDE
  );
  ck_assert_int_eq(error.override_status, expected);
  ck_assert_uint_eq(error.user_index, 0);
  assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_invalid_file_cannot_be_masked_by_override) {
  write_text("# heading\nuser=pending:secret\nsocks_port=0\n");
  config_startup_options options = {
    .file_path = test_path,
    .overrides =
      {.fields = CONFIG_OVERRIDE_SOCKS_PORT, .values.socks_port = 1080},
  };
  config_file_data out = existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_FILE_ERROR
  );
  ck_assert_int_eq(error.file_status, CONFIG_FILE_INVALID_VALUE);
  ck_assert_uint_eq(error.file_error.line, 3);
  ck_assert_str_eq(error.file_error.key, "socks_port");
  assert_existing_output(&out, users);
  ck_assert_int_eq(auth_authenticate("pending", "secret"), AUTH_USER_NOT_FOUND);
  config_file_free(&out);
}
END_TEST

START_TEST(test_requested_missing_or_empty_path_is_an_error) {
  ck_assert_int_eq(unlink(test_path), 0);
  config_startup_options options = {.file_path = test_path};
  config_file_data out = existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_FILE_ERROR
  );
  ck_assert_int_eq(error.file_status, CONFIG_FILE_IO_ERROR);
  ck_assert_int_eq(error.file_error.system_errno, ENOENT);
  ck_assert_uint_eq(error.file_error.line, 0);
  assert_existing_output(&out, users);
  options.file_path = "";
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_FILE_ERROR
  );
  ck_assert_int_eq(error.file_status, CONFIG_FILE_INVALID_ARGUMENT);
  assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_merge_users_and_override_matching_file_passwords) {
  write_text("user=alice:file-pass\nuser=charlie:file-c\n");
  auth_user cli[] = {
    {.username = "delta", .password = "cli-d"},
    {.username = "alice", .password = "cli-a"},
    {.username = "bob", .password = "cli-b"},
  };
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = cli, .user_count = N(cli)},
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_uint_eq(out.users.count, 4);
  ck_assert_str_eq(out.users.users[0].username, "alice");
  ck_assert_str_eq(out.users.users[0].password, "cli-a");
  ck_assert_str_eq(out.users.users[1].username, "bob");
  ck_assert_str_eq(out.users.users[1].password, "cli-b");
  ck_assert_str_eq(out.users.users[2].username, "charlie");
  ck_assert_str_eq(out.users.users[2].password, "file-c");
  ck_assert_str_eq(out.users.users[3].username, "delta");
  ck_assert_str_eq(out.users.users[3].password, "cli-d");
  ck_assert_str_eq(cli[0].username, "delta");
  config_file_free(&out);
}
END_TEST

START_TEST(test_empty_cli_user_list_preserves_file_users) {
  write_text("user=alice:file-pass\n");
  config_startup_options options = {.file_path = test_path};
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].password, "file-pass");
  config_file_free(&out);
}
END_TEST

START_TEST(test_duplicate_cli_users_report_first_repeated_input_index) {
  auth_user cli[] = {
    {.username = "charlie", .password = "c"},
    {.username = "alice", .password = "a"},
    {.username = "zed", .password = "z"},
    {.username = "zed", .password = "again-z"},
    {.username = "alice", .password = "again-a"},
  };
  config_startup_options options = {
    .overrides = {.users = cli, .user_count = N(cli)}
  };
  config_file_data out = existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_DUPLICATE_USER
  );
  ck_assert_uint_eq(error.user_index, 4);
  assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_duplicate_cli_users_fail_even_when_matching_file) {
  write_text("user=alice:file-pass\n");
  auth_user cli[] = {
    {.username = "alice", .password = "same"},
    {.username = "alice", .password = "same"},
  };
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = cli, .user_count = N(cli)},
  };
  config_file_data out = {0};
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_DUPLICATE_USER
  );
  ck_assert_uint_eq(error.user_index, 2);
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_invalid_cli_users_preserve_output) {
  auth_user cli[] = {
    {.username = "valid", .password = "secret"},
    {.username = "bad", .password = "other"},
  };
  switch (_i) {
  case 0:
    cli[1].username[0] = '\0';
    break;
  case 1:
    cli[1].password[0] = '\0';
    break;
  case 2:
    memset(cli[1].username, 'a', sizeof(cli[1].username));
    break;
  case 3:
    memset(cli[1].password, 'a', sizeof(cli[1].password));
    break;
  }
  config_startup_options options = {
    .overrides = {.users = cli, .user_count = N(cli)}
  };
  config_file_data out = existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_build(&options, &out, &error),
    CONFIG_STARTUP_INVALID_USER
  );
  ck_assert_uint_eq(error.user_index, 2);
  assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_result_owns_override_settings_and_users) {
  auth_user user = {.username = " alice:one ", .password = " pass#=\\\r\n\t "};
  config_startup_options options = {
    .overrides = {
      .fields = CONFIG_OVERRIDE_SOCKS_ADDRESS | CONFIG_OVERRIDE_LOG_PATH,
      .values = {.socks_address = "::1", .log_path = "cli.log"},
      .users = &user,
      .user_count = 1,
    },
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  strcpy(options.overrides.values.socks_address, "bad");
  strcpy(options.overrides.values.log_path, "changed");
  strcpy(user.username, "changed");
  strcpy(user.password, "changed");
  ck_assert_str_eq(out.settings.socks_address, "::1");
  ck_assert_str_eq(out.settings.log_path, "cli.log");
  ck_assert_str_eq(out.users.users[0].username, " alice:one ");
  ck_assert_str_eq(out.users.users[0].password, " pass#=\\\r\n\t ");
  config_file_free(&out);
}
END_TEST

START_TEST(test_cli_credential_length_limits) {
  auth_user cli[] = {{.username = "a", .password = "p"}, {0}};
  memset(cli[1].username, 'u', AUTH_MAX_CREDENTIAL_LENGTH);
  memset(cli[1].password, 'p', AUTH_MAX_CREDENTIAL_LENGTH);
  config_startup_options options = {
    .overrides = {.users = cli, .user_count = N(cli)}
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_uint_eq(out.users.count, 2);
  ck_assert_str_eq(out.users.users[0].username, "a");
  ck_assert_uint_eq(
    strlen(out.users.users[1].username),
    AUTH_MAX_CREDENTIAL_LENGTH
  );
  ck_assert_uint_eq(
    strlen(out.users.users[1].password),
    AUTH_MAX_CREDENTIAL_LENGTH
  );
  config_file_free(&out);
}
END_TEST

START_TEST(test_build_preserves_live_settings_users_and_startup_lock) {
  server_config settings = config_get();
  settings.socks_port = 1099;
  settings.relay_timeout_seconds = 500;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  ck_assert_int_eq(config_add_user("live", "unchanged"), AUTH_SUCCESS);
  config_finish_startup();
  config_file_data before = config_file_capture();
  write_text("socks_port=1085\nuser=alice:file\n");
  auth_user user = {.username = "bob", .password = "cli"};
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = &user, .user_count = 1},
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_uint_eq(
    out.settings.relay_timeout_seconds,
    CONFIG_DEFAULT_RELAY_TIMEOUT_SECONDS
  );
  ck_assert_uint_eq(out.users.count, 2);
  config_file_data after = config_file_capture();
  assert_data_eq(&before, &after);
  ck_assert_int_eq(auth_authenticate("alice", "file"), AUTH_USER_NOT_FOUND);
  ck_assert_int_eq(auth_authenticate("bob", "cli"), AUTH_USER_NOT_FOUND);
  settings.socks_port++;
  ck_assert_int_eq(config_update(&settings), CONFIG_STARTUP_ONLY);

  user.password[0] = '\0';
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_INVALID_USER
  );
  config_file_free(&after);
  after = config_file_capture();
  assert_data_eq(&before, &after);
  config_file_free(&after);
  config_file_free(&before);
  config_file_free(&out);
}
END_TEST

START_TEST(test_invalid_arguments_preserve_output) {
  config_startup_options options = {0};
  config_file_data out = existing_output();
  auth_user *users = out.users.users;
  config_startup_error error = {.user_index = 99};
  ck_assert_int_eq(
    config_startup_build(NULL, &out, &error),
    CONFIG_STARTUP_INVALID_ARGUMENT
  );
  ck_assert_uint_eq(error.user_index, 0);
  ck_assert_int_eq(
    config_startup_build(&options, NULL, NULL),
    CONFIG_STARTUP_INVALID_ARGUMENT
  );
  options.overrides.fields = UINT32_MAX;
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_INVALID_ARGUMENT
  );
  options.overrides.fields = 0;
  options.overrides.user_count = 1;
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_INVALID_ARGUMENT
  );
  options.overrides.users = users;
  options.overrides.user_count = SIZE_MAX;
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_INVALID_ARGUMENT
  );
  assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_repeated_build_replaces_old_output_with_fresh_defaults) {
  config_file_data out = existing_output();
  config_startup_options options = {
    .overrides = {.users = out.users.users, .user_count = out.users.count}
  };
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].username, "saved");
  ck_assert_uint_eq(out.settings.socks_port, CONFIG_DEFAULT_SOCKS_PORT);
  options.overrides = (config_startup_overrides){0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  server_config defaults = config_defaults();
  assert_settings_eq(&defaults, &out.settings);
  ck_assert_uint_eq(out.users.count, 0);
  ck_assert_ptr_null(out.users.users);
  config_file_free(&out);
}
END_TEST

START_TEST(
  test_large_user_merge_is_sorted_and_preserves_cli_password_precedence
) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  for (unsigned i = 0; i < 200; i++) {
    ck_assert_int_gt(fprintf(file, "user=user-%03u:file-pass\n", i), 0);
  }
  ck_assert_int_eq(fclose(file), 0);
  auth_user *cli = calloc(200, sizeof(*cli));
  ck_assert_ptr_nonnull(cli);
  for (unsigned i = 0; i < 200; i++) {
    snprintf(cli[i].username, sizeof(cli[i].username), "user-%03u", 299 - i);
    strcpy(cli[i].password, "cli-pass");
  }
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = cli, .user_count = 200},
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_uint_eq(out.users.count, 300);
  for (unsigned i = 0; i < 300; i++) {
    char expected[32];
    snprintf(expected, sizeof(expected), "user-%03u", i);
    ck_assert_str_eq(out.users.users[i].username, expected);
    ck_assert_str_eq(
      out.users.users[i].password,
      i < 100 ? "file-pass" : "cli-pass"
    );
  }
  free(cli);
  config_file_free(&out);
}
END_TEST

START_TEST(test_effective_startup_configuration_can_be_saved_and_loaded) {
  write_text("relay_buffer_size=16384\nuser=alice:file-pass\n");
  auth_user cli[] = {
    {.username = "alice", .password = "cli-pass"},
    {.username = "bob", .password = "cli-b"},
  };
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {
      .fields = CONFIG_OVERRIDE_SOCKS_PORT,
      .values.socks_port = 1085,
      .users = cli,
      .user_count = N(cli),
    },
  };
  config_file_data out = {0};
  ck_assert_int_eq(
    config_startup_build(&options, &out, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_int_eq(
    config_save_file(test_path, &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  server_config defaults = config_defaults();
  config_file_data loaded = {0};
  ck_assert_int_eq(
    config_load_file(test_path, &defaults, &loaded, NULL),
    CONFIG_FILE_SUCCESS
  );
  assert_data_eq(&out, &loaded);
  config_file_free(&loaded);
  config_file_free(&out);
}
END_TEST

START_TEST(test_status_messages) {
  for (int status = CONFIG_STARTUP_SUCCESS;
       status <= CONFIG_STARTUP_DUPLICATE_USER;
       status++) {
    const char *message =
      config_startup_status_message((config_startup_status) status);
    ck_assert_ptr_nonnull(message);
    ck_assert_uint_gt(strlen(message), 0);
  }
  ck_assert_str_eq(
    config_startup_status_message((config_startup_status) -1),
    "unknown startup configuration error"
  );
}
END_TEST

static Suite *config_startup_suite(void) {
  Suite *s = suite_create("server_config_startup");
  TCase *tc = tcase_create("startup_sources");
  tcase_add_checked_fixture(tc, fixture_init, fixture_destroy);
  tcase_add_test(tc, test_defaults_without_initializing_auth);
  tcase_add_test(tc, test_file_and_ignored_parser_defaults);
  tcase_add_loop_test(
    tc,
    test_only_explicit_fields_override_file,
    0,
    N(override_fields)
  );
  tcase_add_loop_test(
    tc,
    test_explicit_false_and_unmarked_invalid_values,
    0,
    2
  );
  tcase_add_test(tc, test_all_fields_override_file);
  tcase_add_test(tc, test_partial_file_retains_defaults);
  tcase_add_loop_test(
    tc,
    test_invalid_overrides_preserve_previous_output,
    0,
    10
  );
  tcase_add_test(tc, test_invalid_file_cannot_be_masked_by_override);
  tcase_add_test(tc, test_requested_missing_or_empty_path_is_an_error);
  tcase_add_test(tc, test_merge_users_and_override_matching_file_passwords);
  tcase_add_test(tc, test_empty_cli_user_list_preserves_file_users);
  tcase_add_test(
    tc,
    test_duplicate_cli_users_report_first_repeated_input_index
  );
  tcase_add_test(tc, test_duplicate_cli_users_fail_even_when_matching_file);
  tcase_add_loop_test(tc, test_invalid_cli_users_preserve_output, 0, 4);
  tcase_add_test(tc, test_result_owns_override_settings_and_users);
  tcase_add_test(tc, test_cli_credential_length_limits);
  tcase_add_test(tc, test_build_preserves_live_settings_users_and_startup_lock);
  tcase_add_test(tc, test_invalid_arguments_preserve_output);
  tcase_add_test(
    tc,
    test_repeated_build_replaces_old_output_with_fresh_defaults
  );
  tcase_add_test(
    tc,
    test_large_user_merge_is_sorted_and_preserves_cli_password_precedence
  );
  tcase_add_test(
    tc,
    test_effective_startup_configuration_can_be_saved_and_loaded
  );
  tcase_add_test(tc, test_status_messages);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(config_startup_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
