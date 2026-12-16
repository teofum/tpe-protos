#include <check.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <server/auth_store.h>
#include <server/config_startup.h>

#include "config_test_utils.h"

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

static void _fixture_init() {
  config_init();
  auth_init();
  _create_temp_file(test_path, sizeof(test_path), "config-startup");
}

static void _fixture_destroy() {
  unlink(test_path);
  auth_shutdown();
}

static void _write_text(const char *text) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_uint_eq(fwrite(text, 1, strlen(text), file), strlen(text));
  ck_assert_int_eq(fclose(file), 0);
}

static server_config _expected_file_settings() {
  server_config settings = config_defaults();
  strlcpy(settings.socks_address, "::1", sizeof settings.socks_address);
  strlcpy(settings.admin_address, "192.0.2.10", sizeof settings.admin_address);
  settings.socks_port = 1085;
  settings.admin_port = 8090;
  settings.handshake_buffer_size = 2048;
  settings.relay_buffer_size = 32768;
  settings.handshake_timeout_seconds = 45;
  settings.connect_timeout_seconds = 60;
  settings.relay_timeout_seconds = 600;
  settings.log_enabled = false;
  strlcpy(settings.log_path, "file.log", sizeof settings.log_path);
  return settings;
}

static config_file_data _existing_output() {
  auth_user user = {
    .username = "saved",
    .data = {.password = "original", .role = ROLE_USER},
  };
  config_startup_options options = {
    .overrides = {
      .fields = CONFIG_OVERRIDE_SOCKS_PORT,
      .values.socks_port = 1090,
      .users = &user,
      .user_count = 1,
    },
  };
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  return out;
}

static void
_assert_existing_output(const config_file_data *out, const auth_user *users) {
  ck_assert_uint_eq(out->settings.socks_port, 1090);
  ck_assert_ptr_eq(out->users.users, users);
  ck_assert_uint_eq(out->users.count, 1);
  ck_assert_str_eq(out->users.users[0].username, "saved");
  ck_assert_str_eq(out->users.users[0].data.password, "original");
  ck_assert_int_eq(out->users.users[0].data.role, ROLE_USER);
}

START_TEST(test_build_without_auth_store) {
  auth_shutdown();
  config_startup_options options = {0};
  config_file_data out = {0};
  config_startup_error error = {
    .file = {
      .status = CONFIG_FILE_IO_ERROR,
      .details = {.line = 99, .key = "stale", .system_errno = EIO},
    },
  };
  _assert_build_ok(&options, &out, &error);
  server_config defaults = config_defaults();
  _assert_config_eq(&defaults, &out.settings);
  ck_assert_uint_eq(out.users.count, 0);
  ck_assert_ptr_null(out.users.users);
  config_file_free(&out);
  auth_init();
}
END_TEST

START_TEST(test_file_and_ignored_parser_defaults) {
  _write_text(file_settings);
  config_startup_options options = {.file_path = test_path};
  options.overrides.values = config_defaults();
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  server_config expected = _expected_file_settings();
  _assert_config_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_explicit_field_overrides_file) {
  _write_text(file_settings);
  config_startup_options options = {.file_path = test_path};
  options.overrides.fields = override_fields[_i];
  options.overrides.values = config_defaults();
  server_config expected = _expected_file_settings();
  server_config defaults = config_defaults();
  switch (_i) {
  case 0:
    strlcpy(
      expected.socks_address,
      defaults.socks_address,
      sizeof expected.socks_address
    );
    break;
  case 1:
    strlcpy(
      expected.admin_address,
      defaults.admin_address,
      sizeof expected.admin_address
    );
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
    strlcpy(expected.log_path, defaults.log_path, sizeof expected.log_path);
    break;
  }
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  _assert_config_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_explicit_false_and_unmarked_values) {
  _write_text("log_enabled=true\nsocks_port=1085\n");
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
  _assert_build_ok(&options, &out, NULL);
  ck_assert_int_eq(out.settings.log_enabled, _i == 0);
  ck_assert_uint_eq(out.settings.socks_port, 1085);
  config_file_free(&out);
}
END_TEST

START_TEST(test_all_fields_override_file) {
  _write_text(file_settings);
  config_startup_options options = {.file_path = test_path};
  options.overrides.fields = CONFIG_OVERRIDE_ALL;
  options.overrides.values = config_defaults();
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  server_config expected = config_defaults();
  _assert_config_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_partial_file_retains_defaults) {
  _write_text("socks_port=1085\n");
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {
      .fields = CONFIG_OVERRIDE_RELAY_BUFFER_SIZE,
      .values.relay_buffer_size = 16384
    },
  };
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  server_config expected = config_defaults();
  expected.socks_port = 1085;
  expected.relay_buffer_size = 16384;
  _assert_config_eq(&expected, &out.settings);
  config_file_free(&out);
}
END_TEST

START_TEST(test_invalid_override_is_atomic) {
  config_startup_options options = {0};
  options.overrides.values = config_defaults();
  config_status expected =
    _i == 0 ? CONFIG_INVALID_ADDRESS : CONFIG_INVALID_PORT;
  if (_i == 0) {
    options.overrides.fields = CONFIG_OVERRIDE_SOCKS_ADDRESS;
    memset(
      options.overrides.values.socks_address,
      'a',
      CONFIG_ADDRESS_CAPACITY
    );
  } else {
    options.overrides.fields = CONFIG_OVERRIDE_SOCKS_PORT;
    options.overrides.values.socks_port = 0;
  }
  config_file_data out = _existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  config_startup_status actual_status =
    config_startup_build(&options, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_OVERRIDE);
  ck_assert_int_eq(error.override_status, expected);
  _assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_invalid_file_precedes_override) {
  _write_text("# heading\nuser=pending:secret\nsocks_port=0\n");
  config_startup_options options = {
    .file_path = test_path,
    .overrides =
      {.fields = CONFIG_OVERRIDE_SOCKS_PORT, .values.socks_port = 1080},
  };
  config_file_data out = _existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  config_startup_status actual_status =
    config_startup_build(&options, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_FILE_ERROR);
  ck_assert_int_eq(error.file.status, CONFIG_FILE_INVALID_VALUE);
  ck_assert_uint_eq(error.file.details.line, 3);
  ck_assert_str_eq(error.file.details.key, "socks_port");
  _assert_existing_output(&out, users);
  ck_assert_int_eq(
    auth_authenticate("pending", "secret", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  config_file_free(&out);
}
END_TEST

START_TEST(test_requested_file_errors) {
  ck_assert_int_eq(unlink(test_path), 0);
  config_startup_options options = {.file_path = test_path};
  config_file_data out = _existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  config_startup_status actual_status =
    config_startup_build(&options, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_FILE_ERROR);
  ck_assert_int_eq(error.file.status, CONFIG_FILE_IO_ERROR);
  ck_assert_int_eq(error.file.details.system_errno, ENOENT);
  ck_assert_uint_eq(error.file.details.line, 0);
  _assert_existing_output(&out, users);
  options.file_path = "";
  actual_status = config_startup_build(&options, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_FILE_ERROR);
  ck_assert_int_eq(error.file.status, CONFIG_FILE_INVALID_ARGUMENT);
  _assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_merge_file_and_cli_users) {
  _write_text("user=alice:file-pass\nuser=charlie:file-c\n");
  auth_user cli[] = {
    {.username = "delta", .data = {.password = "cli-d", .role = ROLE_ADMIN}},
    {.username = "bob", .data = {.password = "cli-b", .role = ROLE_MONITOR}},
  };
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = cli, .user_count = N(cli)},
  };
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  ck_assert_uint_eq(out.users.count, 4);
  ck_assert_str_eq(out.users.users[0].username, "alice");
  ck_assert_str_eq(out.users.users[0].data.password, "file-pass");
  ck_assert_int_eq(out.users.users[0].data.role, ROLE_USER);
  ck_assert_str_eq(out.users.users[1].username, "bob");
  ck_assert_str_eq(out.users.users[1].data.password, "cli-b");
  ck_assert_int_eq(out.users.users[1].data.role, ROLE_MONITOR);
  ck_assert_str_eq(out.users.users[2].username, "charlie");
  ck_assert_str_eq(out.users.users[2].data.password, "file-c");
  ck_assert_int_eq(out.users.users[2].data.role, ROLE_USER);
  ck_assert_str_eq(out.users.users[3].username, "delta");
  ck_assert_str_eq(out.users.users[3].data.password, "cli-d");
  ck_assert_int_eq(out.users.users[3].data.role, ROLE_ADMIN);
  ck_assert_str_eq(cli[0].username, "delta");
  config_file_free(&out);
}
END_TEST

START_TEST(test_cli_user_matching_file_is_atomic) {
  _write_text(
    "socks_port=1085\nuser=aaron:file-a\n"
    "user=alice:file-pass\nuser=charlie:file-c\n"
  );
  ck_assert_int_eq(
    auth_add_user("alice", "live-pass", ROLE_USER),
    AUTH_SUCCESS
  );
  config_file_data before = config_file_capture();
  auth_user cli[] = {
    {.username = "delta", .data = {.password = "cli-d", .role = ROLE_USER}},
    {.username = "alice", .data = {.password = "cli-a", .role = ROLE_USER}},
    {.username = "bob", .data = {.password = "cli-b", .role = ROLE_USER}},
  };
  if (_i == 0)
    strlcpy(cli[1].data.password, "file-pass", sizeof cli[1].data.password);
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = cli, .user_count = N(cli)},
  };
  config_file_data out = _existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  config_startup_status status = config_startup_build(&options, &out, &error);
  ck_assert_int_eq(status, CONFIG_STARTUP_DUPLICATE_USER);
  ck_assert_uint_eq(error.user_index, 2);
  _assert_existing_output(&out, users);

  status = config_startup_initialize(&options, &error);
  ck_assert_int_eq(status, CONFIG_STARTUP_DUPLICATE_USER);
  ck_assert_uint_eq(error.user_index, 2);
  config_file_data after = config_file_capture();
  _assert_data_eq(&before, &after);
  ck_assert_int_eq(
    auth_authenticate("alice", "live-pass", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  config_file_free(&after);
  config_file_free(&before);
  config_file_free(&out);
}
END_TEST

START_TEST(test_empty_cli_preserves_file_users) {
  _write_text("user=alice:file-pass\n");
  config_startup_options options = {.file_path = test_path};
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].data.password, "file-pass");
  config_file_free(&out);
}
END_TEST

START_TEST(test_first_duplicate_user_index) {
  auth_user cli[] = {
    {.username = "charlie", .data = {.password = "c", .role = ROLE_USER}},
    {.username = "alice", .data = {.password = "a", .role = ROLE_USER}},
    {.username = "zed", .data = {.password = "z", .role = ROLE_USER}},
    {.username = "zed", .data = {.password = "again-z", .role = ROLE_USER}},
    {.username = "alice", .data = {.password = "again-a", .role = ROLE_USER}},
  };
  config_startup_options options = {
    .overrides = {.users = cli, .user_count = N(cli)}
  };
  config_file_data out = _existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  config_startup_status actual_status =
    config_startup_build(&options, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_DUPLICATE_USER);
  ck_assert_uint_eq(error.user_index, 4);
  _assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_duplicate_cli_matching_file) {
  _write_text("user=alice:file-pass\n");
  auth_user cli[] = {
    {.username = "alice", .data = {.password = "same", .role = ROLE_USER}},
    {.username = "alice", .data = {.password = "same", .role = ROLE_USER}},
  };
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = cli, .user_count = N(cli)},
  };
  config_file_data out = {0};
  config_startup_error error;
  config_startup_status actual_status =
    config_startup_build(&options, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_DUPLICATE_USER);
  ck_assert_uint_eq(error.user_index, 2);
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_invalid_cli_users_are_atomic) {
  auth_user cli[] = {
    {.username = "valid", .data = {.password = "secret", .role = ROLE_USER}},
    {.username = "bad", .data = {.password = "other", .role = ROLE_USER}},
  };
  switch (_i) {
  case 0:
    cli[1].username[0] = '\0';
    break;
  case 1:
    cli[1].data.password[0] = '\0';
    break;
  case 2:
    memset(cli[1].username, 'a', sizeof(cli[1].username));
    break;
  case 3:
    memset(cli[1].data.password, 'a', sizeof(cli[1].data.password));
    break;
  case 4:
    cli[1].data.role = (auth_role) 7;
    break;
  }
  config_startup_options options = {
    .overrides = {.users = cli, .user_count = N(cli)}
  };
  config_file_data out = _existing_output();
  auth_user *users = out.users.users;
  config_startup_error error;
  config_startup_status actual_status =
    config_startup_build(&options, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_USER);
  ck_assert_uint_eq(error.user_index, 2);
  _assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_build_owns_override_values) {
  auth_user user = {
    .username = " alice:one ",
    .data = {.password = " pass#=\\\r\n\t ", .role = ROLE_ADMIN},
  };
  config_startup_options options = {
    .overrides = {
      .fields = CONFIG_OVERRIDE_SOCKS_ADDRESS | CONFIG_OVERRIDE_LOG_PATH,
      .values = {.socks_address = "::1", .log_path = "cli.log"},
      .users = &user,
      .user_count = 1,
    },
  };
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  strlcpy(
    options.overrides.values.socks_address,
    "bad",
    sizeof options.overrides.values.socks_address
  );
  strlcpy(
    options.overrides.values.log_path,
    "changed",
    sizeof options.overrides.values.log_path
  );
  strlcpy(user.username, "changed", sizeof user.username);
  strlcpy(user.data.password, "changed", sizeof user.data.password);
  ck_assert_str_eq(out.settings.socks_address, "::1");
  ck_assert_str_eq(out.settings.log_path, "cli.log");
  ck_assert_str_eq(out.users.users[0].username, " alice:one ");
  ck_assert_str_eq(out.users.users[0].data.password, " pass#=\\\r\n\t ");
  ck_assert_int_eq(out.users.users[0].data.role, ROLE_ADMIN);
  config_file_free(&out);
}
END_TEST

START_TEST(test_cli_credential_length_limits) {
  auth_user cli[] = {
    {.username = "a", .data = {.password = "p", .role = ROLE_USER}},
    {0},
  };
  memset(cli[1].username, 'u', AUTH_MAX_CREDENTIAL_LENGTH);
  memset(cli[1].data.password, 'p', AUTH_MAX_CREDENTIAL_LENGTH);
  config_startup_options options = {
    .overrides = {.users = cli, .user_count = N(cli)}
  };
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  ck_assert_uint_eq(out.users.count, 2);
  ck_assert_str_eq(out.users.users[0].username, "a");
  ck_assert_uint_eq(
    strlen(out.users.users[1].username),
    AUTH_MAX_CREDENTIAL_LENGTH
  );
  ck_assert_uint_eq(
    strlen(out.users.users[1].data.password),
    AUTH_MAX_CREDENTIAL_LENGTH
  );
  config_file_free(&out);
}
END_TEST

START_TEST(test_build_preserves_live_state) {
  server_config settings = config_get();
  settings.socks_port = 1099;
  settings.relay_timeout_seconds = 500;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  ck_assert_int_eq(auth_add_user("live", "unchanged", ROLE_USER), AUTH_SUCCESS);
  config_finish_startup();
  config_file_data before = config_file_capture();
  _write_text("socks_port=1085\nuser=alice:file\n");
  auth_user user = {
    .username = "bob",
    .data = {.password = "cli", .role = ROLE_ADMIN},
  };
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = &user, .user_count = 1},
  };
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  ck_assert_uint_eq(
    out.settings.relay_timeout_seconds,
    CONFIG_DEFAULT_RELAY_TIMEOUT_SECONDS
  );
  ck_assert_uint_eq(out.users.count, 2);
  config_file_data after = config_file_capture();
  _assert_data_eq(&before, &after);
  ck_assert_int_eq(
    auth_authenticate("alice", "file", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  ck_assert_int_eq(
    auth_authenticate("bob", "cli", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  settings.socks_port++;
  ck_assert_int_eq(config_update(&settings), CONFIG_STARTUP_ONLY);

  user.data.password[0] = '\0';
  config_startup_status actual_status =
    config_startup_build(&options, &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_USER);
  config_file_free(&after);
  after = config_file_capture();
  _assert_data_eq(&before, &after);
  config_file_free(&after);
  config_file_free(&before);
  config_file_free(&out);
}
END_TEST

START_TEST(test_invalid_arguments_preserve_output) {
  config_startup_options options = {0};
  config_file_data out = _existing_output();
  auth_user *users = out.users.users;
  config_startup_error error = {.user_index = 99};
  config_startup_status actual_status =
    config_startup_build(NULL, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_ARGUMENT);
  actual_status = config_startup_build(&options, NULL, NULL);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_ARGUMENT);
  options.overrides.fields = UINT32_MAX;
  actual_status = config_startup_build(&options, &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_ARGUMENT);
  options.overrides.fields = 0;
  options.overrides.user_count = 1;
  actual_status = config_startup_build(&options, &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_ARGUMENT);
  options.overrides.users = users;
  options.overrides.user_count = SIZE_MAX;
  actual_status = config_startup_build(&options, &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_STARTUP_INVALID_ARGUMENT);
  _assert_existing_output(&out, users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_rebuild_replaces_output) {
  config_file_data out = _existing_output();
  config_startup_options options = {
    .overrides = {.users = out.users.users, .user_count = out.users.count}
  };
  _assert_build_ok(&options, &out, NULL);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].username, "saved");
  ck_assert_uint_eq(out.settings.socks_port, CONFIG_DEFAULT_SOCKS_PORT);
  options.overrides = (config_startup_overrides){0};
  _assert_build_ok(&options, &out, NULL);
  server_config defaults = config_defaults();
  _assert_config_eq(&defaults, &out.settings);
  ck_assert_uint_eq(out.users.count, 0);
  ck_assert_ptr_null(out.users.users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_large_user_merge) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  for (unsigned i = 0; i < 200; i++) {
    ck_assert_int_gt(fprintf(file, "user=user-%03u:file-pass\n", i), 0);
  }
  ck_assert_int_eq(fclose(file), 0);
  auth_user *cli = calloc(200, sizeof(*cli));
  ck_assert_ptr_nonnull(cli);
  for (unsigned i = 0; i < 200; i++) {
    snprintf(cli[i].username, sizeof(cli[i].username), "user-%03u", 399 - i);
    strlcpy(cli[i].data.password, "cli-pass", sizeof cli[i].data.password);
    cli[i].data.role = ROLE_ADMIN;
  }
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {.users = cli, .user_count = 200},
  };
  config_file_data out = {0};
  _assert_build_ok(&options, &out, NULL);
  ck_assert_uint_eq(out.users.count, 400);
  for (unsigned i = 0; i < 400; i++) {
    char expected[32];
    snprintf(expected, sizeof(expected), "user-%03u", i);
    ck_assert_str_eq(out.users.users[i].username, expected);
    ck_assert_str_eq(
      out.users.users[i].data.password,
      i < 200 ? "file-pass" : "cli-pass"
    );
    ck_assert_int_eq(
      out.users.users[i].data.role,
      i < 200 ? ROLE_USER : ROLE_ADMIN
    );
  }
  free(cli);
  config_file_free(&out);
}
END_TEST

START_TEST(test_save_startup_result) {
  _write_text("relay_buffer_size=16384\nuser=alice:file-pass\n");
  auth_user cli[] = {
    {.username = "bob", .data = {.password = "cli-b", .role = ROLE_MONITOR}},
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
  _assert_build_ok(&options, &out, NULL);
  _assert_save_ok(test_path, &out, NULL);
  server_config defaults = config_defaults();
  config_file_data loaded = {0};
  _assert_load_ok(test_path, &defaults, &loaded, NULL);
  _assert_data_eq(&out, &loaded);
  config_file_free(&loaded);
  config_file_free(&out);
}
END_TEST

static Suite *_config_startup_suite() {
  Suite *s = suite_create("server_config_startup");
  TCase *tc = tcase_create("startup_sources");
  tcase_add_checked_fixture(tc, _fixture_init, _fixture_destroy);
  tcase_add_test(tc, test_build_without_auth_store);
  tcase_add_test(tc, test_file_and_ignored_parser_defaults);
  tcase_add_loop_test(
    tc,
    test_explicit_field_overrides_file,
    0,
    N(override_fields)
  );
  tcase_add_loop_test(tc, test_explicit_false_and_unmarked_values, 0, 2);
  tcase_add_test(tc, test_all_fields_override_file);
  tcase_add_test(tc, test_partial_file_retains_defaults);
  tcase_add_loop_test(tc, test_invalid_override_is_atomic, 0, 2);
  tcase_add_test(tc, test_invalid_file_precedes_override);
  tcase_add_test(tc, test_requested_file_errors);
  tcase_add_test(tc, test_merge_file_and_cli_users);
  tcase_add_loop_test(tc, test_cli_user_matching_file_is_atomic, 0, 2);
  tcase_add_test(tc, test_empty_cli_preserves_file_users);
  tcase_add_test(tc, test_first_duplicate_user_index);
  tcase_add_test(tc, test_duplicate_cli_matching_file);
  tcase_add_loop_test(tc, test_invalid_cli_users_are_atomic, 0, 5);
  tcase_add_test(tc, test_build_owns_override_values);
  tcase_add_test(tc, test_cli_credential_length_limits);
  tcase_add_test(tc, test_build_preserves_live_state);
  tcase_add_test(tc, test_invalid_arguments_preserve_output);
  tcase_add_test(tc, test_rebuild_replaces_output);
  tcase_add_test(tc, test_large_user_merge);
  tcase_add_test(tc, test_save_startup_result);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  return _run_tests(_config_startup_suite());
}
