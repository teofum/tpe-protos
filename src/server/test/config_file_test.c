#include <check.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <server/config_file.h>

#define N(x) (sizeof(x) / sizeof((x)[0]))

static char test_path[4096];

static void fixture_init(void) {
  auth_init();
  config_init();
  const char *directory = getenv("TEMP");
  if (!directory) directory = "/tmp";
  int n =
    snprintf(test_path, sizeof(test_path), "%s/config-file-XXXXXX", directory);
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

static void write_bytes(const void *bytes, usize size) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_uint_eq(fwrite(bytes, 1, size, file), size);
  ck_assert_int_eq(fclose(file), 0);
}

static void write_text(const char *text) {
  write_bytes(text, strlen(text));
}

static config_file_status
load_text(const char *text, config_file_data *out, config_file_error *error) {
  write_text(text);
  server_config base = config_get();
  return config_load_file(test_path, &base, out, error);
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

START_TEST(test_all_settings_and_sorted_users) {
  server_config before = config_get();
  ck_assert_int_eq(config_add_user("live", "unchanged"), AUTH_SUCCESS);
  config_file_data out = {0};
  config_file_error error =
    {.line = 99, .system_errno = EINVAL, .key = "stale"};
  ck_assert_int_eq(
    load_text(
      "# Example configuration\n"
      "socks_address=::1\n"
      "admin_address=0.0.0.0\n"
      "socks_port=1081\n"
      "admin_port=8081\n"
      "handshake_buffer_size=1024\n"
      "relay_buffer_size=16384\n"
      "handshake_timeout_seconds=45\n"
      "connect_timeout_seconds=15\n"
      "relay_timeout_seconds=300\n"
      "log_enabled=false\n"
      "log_path=logs/custom.log\n"
      "user=bob:second\n"
      "user=alice:first\n",
      &out,
      &error
    ),
    CONFIG_FILE_SUCCESS
  );

  server_config expected = before;
  strcpy(expected.socks_address, "::1");
  strcpy(expected.admin_address, "0.0.0.0");
  expected.socks_port = 1081;
  expected.admin_port = 8081;
  expected.handshake_buffer_size = 1024;
  expected.relay_buffer_size = 16384;
  expected.handshake_timeout_seconds = 45;
  expected.connect_timeout_seconds = 15;
  expected.relay_timeout_seconds = 300;
  expected.log_enabled = false;
  strcpy(expected.log_path, "logs/custom.log");
  assert_settings_eq(&expected, &out.settings);
  ck_assert_uint_eq(out.users.count, 2);
  ck_assert_str_eq(out.users.users[0].username, "alice");
  ck_assert_str_eq(out.users.users[0].password, "first");
  ck_assert_str_eq(out.users.users[1].username, "bob");
  ck_assert_str_eq(out.users.users[1].password, "second");
  ck_assert_uint_eq(error.line, 0);
  ck_assert_int_eq(error.system_errno, 0);
  ck_assert_str_eq(error.key, "");

  server_config after = config_get();
  assert_settings_eq(&before, &after);
  ck_assert_int_eq(auth_authenticate("live", "unchanged"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "first"), AUTH_USER_NOT_FOUND);
  config_file_free(&out);
}
END_TEST

START_TEST(test_empty_files_preserve_base) {
  static const char *files[] = {"", "\n# comment\n", " \t\r\n\t# comment\r\n"};
  server_config base = config_get();
  base.socks_port = 1085;
  base.relay_timeout_seconds = 200;
  strcpy(base.log_path, "base.log");
  ck_assert_int_eq(config_add_user("live", "secret"), AUTH_SUCCESS);
  write_text(files[_i]);
  config_file_data out = {0};

  ck_assert_int_eq(
    config_load_file(test_path, &base, &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  assert_settings_eq(&base, &out.settings);
  ck_assert_uint_eq(out.users.count, 0);
  ck_assert_ptr_null(out.users.users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_partial_files_overlay_base) {
  server_config base = config_get();
  base.handshake_buffer_size = 2048;
  base.admin_port = 8090;
  write_text("socks_port=1082\nrelay_buffer_size=32768\n");
  config_file_data out = {0};
  ck_assert_int_eq(
    config_load_file(test_path, &base, &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  server_config expected = base;
  expected.socks_port = 1082;
  expected.relay_buffer_size = 32768;
  assert_settings_eq(&expected, &out.settings);
  ck_assert_uint_eq(base.socks_port, CONFIG_DEFAULT_SOCKS_PORT);
  config_file_free(&out);
}
END_TEST

START_TEST(test_line_endings_and_whitespace) {
  static const char *files[] = {
    " \tsocks_port \t= 001081 \t\nuser = alice : secret\n",
    " \tsocks_port \t= 001081 \t\r\nuser = alice : secret\r\n",
    " \tsocks_port \t= 001081 \t\nuser = alice : secret",
  };
  config_file_data out = {0};
  ck_assert_int_eq(load_text(files[_i], &out, NULL), CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(out.settings.socks_port, 1081);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].username, "alice");
  ck_assert_str_eq(out.users.users[0].password, "secret");
  config_file_free(&out);
}
END_TEST

START_TEST(test_escapes_and_literal_characters) {
  config_file_data out = {0};
  ck_assert_int_eq(
    load_text(
      "log_path=\\x20logs/\"quoted\" #1=latest\\\\file.log\\x20\n"
      "user=\\x20ali\\:ce\\x20:\\x20p\\\\a\\nss\\r\\t#=\"\\x20\n"
      "user=bob:p:a=s#word\n",
      &out,
      NULL
    ),
    CONFIG_FILE_SUCCESS
  );
  ck_assert_str_eq(
    out.settings.log_path,
    " logs/\"quoted\" #1=latest\\file.log "
  );
  ck_assert_uint_eq(out.users.count, 2);
  ck_assert_str_eq(out.users.users[0].username, " ali:ce ");
  ck_assert_str_eq(out.users.users[0].password, " p\\a\nss\r\t#=\" ");
  ck_assert_str_eq(out.users.users[1].password, "p:a=s#word");
  config_file_free(&out);
}
END_TEST

START_TEST(test_escaped_backslash_before_user_separator) {
  config_file_data out = {0};
  ck_assert_int_eq(
    load_text("user=alice\\\\:secret\n", &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  ck_assert_str_eq(out.users.users[0].username, "alice\\");
  ck_assert_str_eq(out.users.users[0].password, "secret");
  config_file_free(&out);
}
END_TEST

START_TEST(test_every_nonzero_credential_byte) {
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 1];
  usize n = (usize) snprintf(text, sizeof(text), "user=bytes:");
  unsigned char expected[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  for (unsigned i = 1; i <= AUTH_MAX_CREDENTIAL_LENGTH; i++) {
    n += (usize) snprintf(text + n, sizeof(text) - n, "\\x%02X", i);
    expected[i - 1] = (unsigned char) i;
  }
  expected[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  config_file_data out = {0};
  ck_assert_int_eq(load_text(text, &out, NULL), CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_mem_eq(out.users.users[0].password, expected, sizeof(expected));
  config_file_free(&out);
}
END_TEST

START_TEST(test_maximum_escaped_username_and_password) {
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 1] = "user=";
  usize n = strlen(text);
  for (usize i = 0; i < AUTH_MAX_CREDENTIAL_LENGTH; i++) {
    memcpy(text + n, "\\x75", 4);
    n += 4;
  }
  text[n++] = ':';
  for (usize i = 0; i < AUTH_MAX_CREDENTIAL_LENGTH; i++) {
    memcpy(text + n, "\\x70", 4);
    n += 4;
  }
  text[n] = '\0';
  config_file_data out = {0};
  ck_assert_int_eq(load_text(text, &out, NULL), CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(
    strlen(out.users.users[0].username),
    AUTH_MAX_CREDENTIAL_LENGTH
  );
  ck_assert_uint_eq(
    strlen(out.users.users[0].password),
    AUTH_MAX_CREDENTIAL_LENGTH
  );
  ck_assert_int_eq(
    out.users.users[0].username[AUTH_MAX_CREDENTIAL_LENGTH - 1],
    'u'
  );
  ck_assert_int_eq(
    out.users.users[0].password[AUTH_MAX_CREDENTIAL_LENGTH - 1],
    'p'
  );
  config_file_free(&out);
}
END_TEST

typedef struct {
  const char *text;
  const char *key;
  config_file_status status;
} invalid_record;

static const invalid_record invalid_records[] = {
  {"socks_port=0", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=65536", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=4294967296", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=-1", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=+1", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=1x", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=0x438", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=1.5", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=1 080", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"socks_port=", "socks_port", CONFIG_FILE_INVALID_VALUE},
  {"relay_buffer_size=9999999999999999999999999999999",
   "relay_buffer_size",
   CONFIG_FILE_INVALID_VALUE},
  {"relay_buffer_size=18446744073709551616",
   "relay_buffer_size",
   CONFIG_FILE_INVALID_VALUE},
  {"handshake_buffer_size=511",
   "handshake_buffer_size",
   CONFIG_FILE_INVALID_VALUE},
  {"relay_buffer_size=65537", "relay_buffer_size", CONFIG_FILE_INVALID_VALUE},
  {"connect_timeout_seconds=0",
   "connect_timeout_seconds",
   CONFIG_FILE_INVALID_VALUE},
  {"relay_timeout_seconds=3601",
   "relay_timeout_seconds",
   CONFIG_FILE_INVALID_VALUE},
  {"socks_address=localhost", "socks_address", CONFIG_FILE_INVALID_VALUE},
  {"admin_address=[::1]", "admin_address", CONFIG_FILE_INVALID_VALUE},
  {"log_enabled=1", "log_enabled", CONFIG_FILE_INVALID_VALUE},
  {"log_enabled=TRUE", "log_enabled", CONFIG_FILE_INVALID_VALUE},
  {"log_enabled=false # inline comments are not supported",
   "log_enabled",
   CONFIG_FILE_INVALID_VALUE},
  {"log_path=", "log_path", CONFIG_FILE_INVALID_VALUE},
  {"log_path=bad\\q", "log_path", CONFIG_FILE_INVALID_VALUE},
  {"log_path=bad\\", "log_path", CONFIG_FILE_INVALID_VALUE},
  {"log_path=\\x", "log_path", CONFIG_FILE_INVALID_VALUE},
  {"log_path=\\x0", "log_path", CONFIG_FILE_INVALID_VALUE},
  {"log_path=\\xG0", "log_path", CONFIG_FILE_INVALID_VALUE},
  {"log_path=\\x00", "log_path", CONFIG_FILE_INVALID_VALUE},
  {"user=alice", "user", CONFIG_FILE_SYNTAX_ERROR},
  {"user=alice\\:secret", "user", CONFIG_FILE_SYNTAX_ERROR},
  {"user=:secret", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret\\q", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret\\x00", "user", CONFIG_FILE_INVALID_VALUE},
  {"socks_port", "", CONFIG_FILE_SYNTAX_ERROR},
  {" =1081", "", CONFIG_FILE_SYNTAX_ERROR},
  {"unknown_setting=secret", "unknown_setting", CONFIG_FILE_UNKNOWN_KEY},
};

START_TEST(test_rejected_records_preserve_output_and_live_stores) {
  ck_assert_int_eq(config_add_user("live", "unchanged"), AUTH_SUCCESS);
  server_config before = config_get();
  config_file_data out = {0};
  ck_assert_int_eq(
    load_text("socks_port=1090\nuser=saved:original", &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  server_config saved_settings = out.settings;
  auth_user *saved_users = out.users.users;
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 1];
  snprintf(
    text,
    sizeof(text),
    "# heading\nadmin_port=8090\nuser=pending:secret\n%s\n",
    invalid_records[_i].text
  );
  config_file_error error;
  ck_assert_int_eq(load_text(text, &out, &error), invalid_records[_i].status);
  ck_assert_uint_eq(error.line, 4);
  ck_assert_str_eq(error.key, invalid_records[_i].key);
  ck_assert_int_eq(error.system_errno, 0);
  assert_settings_eq(&saved_settings, &out.settings);
  ck_assert_ptr_eq(out.users.users, saved_users);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].username, "saved");
  ck_assert_str_eq(out.users.users[0].password, "original");
  server_config after = config_get();
  assert_settings_eq(&before, &after);
  ck_assert_int_eq(auth_authenticate("live", "unchanged"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("pending", "secret"), AUTH_USER_NOT_FOUND);
  config_file_free(&out);
}
END_TEST

START_TEST(test_duplicate_scalar_keys) {
  static const char *files[] = {
    "socks_port=1081\n socks_port=1082\n",
    "log_enabled=true\nlog_enabled=false\n",
    "log_path=first\nlog_path=second\n",
  };
  static const char *keys[] = {"socks_port", "log_enabled", "log_path"};
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(
    load_text(files[_i], &out, &error),
    CONFIG_FILE_DUPLICATE_KEY
  );
  ck_assert_uint_eq(error.line, 2);
  ck_assert_str_eq(error.key, keys[_i]);
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_duplicate_usernames_after_decoding) {
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(
    load_text("user=alice:first\nuser=a\\x6Cice:second\n", &out, &error),
    CONFIG_FILE_DUPLICATE_USER
  );
  ck_assert_uint_eq(error.line, 2);
  ck_assert_str_eq(error.key, "user");
  ck_assert_ptr_null(
    strstr(config_file_status_message(CONFIG_FILE_DUPLICATE_USER), "second")
  );
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_oversized_decoded_values) {
  static const char *prefixes[] =
    {"log_path=", "socks_address=", "user=", "user=alice:"};
  static const char *keys[] = {"log_path", "socks_address", "user", "user"};
  usize capacity = _i == 0   ? CONFIG_LOG_PATH_CAPACITY
                   : _i == 1 ? CONFIG_ADDRESS_CAPACITY
                             : AUTH_MAX_CREDENTIAL_LENGTH + 1;
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 1];
  usize n = strlen(prefixes[_i]);
  memcpy(text, prefixes[_i], n);
  memset(text + n, 'a', capacity);
  n += capacity;
  if (_i == 2) {
    memcpy(text + n, ":secret", 7);
    n += 7;
  }
  text[n] = '\0';
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(load_text(text, &out, &error), CONFIG_FILE_INVALID_VALUE);
  ck_assert_str_eq(error.key, keys[_i]);
  ck_assert_uint_eq(error.line, 1);
}
END_TEST

START_TEST(test_maximum_log_path) {
  char text[CONFIG_LOG_PATH_CAPACITY + 16] = "log_path=";
  usize n = strlen(text);
  memset(text + n, 'a', CONFIG_LOG_PATH_CAPACITY - 1);
  text[n + CONFIG_LOG_PATH_CAPACITY - 1] = '\0';
  config_file_data out = {0};
  ck_assert_int_eq(load_text(text, &out, NULL), CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(
    strlen(out.settings.log_path),
    CONFIG_LOG_PATH_CAPACITY - 1
  );
  config_file_free(&out);
}
END_TEST

START_TEST(test_embedded_nul) {
  static const char text[] = "socks_port=1081\nuser=ali\0ce:secret\n";
  write_bytes(text, sizeof(text) - 1);
  server_config base = config_get();
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(
    config_load_file(test_path, &base, &out, &error),
    CONFIG_FILE_SYNTAX_ERROR
  );
  ck_assert_uint_eq(error.line, 2);
  ck_assert_str_eq(error.key, "");
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_maximum_physical_line) {
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 3];
  memset(text, 'a', CONFIG_FILE_MAX_LINE_LENGTH);
  text[0] = '#';
  usize n = CONFIG_FILE_MAX_LINE_LENGTH;
  if (_i == 0)
    text[n++] = '\n';
  else if (_i == 1) {
    text[n++] = '\r';
    text[n++] = '\n';
  }
  text[n] = '\0';
  config_file_data out = {0};
  ck_assert_int_eq(load_text(text, &out, NULL), CONFIG_FILE_SUCCESS);
  config_file_free(&out);
}
END_TEST

START_TEST(test_oversized_physical_line) {
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 4];
  memset(text, 'a', CONFIG_FILE_MAX_LINE_LENGTH + 1);
  text[0] = '#';
  usize n = CONFIG_FILE_MAX_LINE_LENGTH + 1;
  if (_i == 0)
    text[n++] = '\n';
  else if (_i == 1) {
    text[n++] = '\r';
    text[n++] = '\n';
  }
  text[n] = '\0';
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(load_text(text, &out, &error), CONFIG_FILE_LINE_TOO_LONG);
  ck_assert_uint_eq(error.line, 1);
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_unknown_key_is_bounded_in_diagnostics) {
  char text[150];
  memset(text, 'k', 100);
  strcpy(text + 100, "=secret");
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(load_text(text, &out, &error), CONFIG_FILE_UNKNOWN_KEY);
  ck_assert_uint_eq(strlen(error.key), CONFIG_FILE_KEY_CAPACITY - 1);
  ck_assert_ptr_null(strstr(error.key, "secret"));
}
END_TEST

START_TEST(test_missing_file_and_read_errors) {
  server_config base = config_get();
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(unlink(test_path), 0);
  ck_assert_int_eq(
    config_load_file(test_path, &base, &out, &error),
    CONFIG_FILE_IO_ERROR
  );
  ck_assert_uint_eq(error.line, 0);
  ck_assert_int_eq(error.system_errno, ENOENT);
  char directory[sizeof(test_path)];
  strcpy(directory, test_path);
  *strrchr(directory, '/') = '\0';
  ck_assert_int_eq(
    config_load_file(directory, &base, &out, &error),
    CONFIG_FILE_IO_ERROR
  );
  ck_assert_int_ne(error.system_errno, 0);
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_invalid_arguments) {
  server_config base = config_get();
  server_config invalid_base = base;
  invalid_base.socks_port = 0;
  config_file_data out = {0};
  config_file_error error = {.line = 99, .system_errno = EIO};
  ck_assert_int_eq(
    config_load_file(NULL, &base, &out, &error),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  ck_assert_uint_eq(error.line, 0);
  ck_assert_int_eq(error.system_errno, 0);
  ck_assert_int_eq(
    config_load_file("", &base, &out, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  ck_assert_int_eq(
    config_load_file(test_path, NULL, &out, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  ck_assert_int_eq(
    config_load_file(test_path, &invalid_base, &out, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  ck_assert_int_eq(
    config_load_file(test_path, &base, NULL, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_success_replaces_output_and_allows_aliased_base) {
  config_file_data out = {0};
  ck_assert_int_eq(
    load_text("socks_port=1090\nuser=alice:first", &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  write_text("log_path=second.log\nuser=bob:second\n");
  ck_assert_int_eq(
    config_load_file(test_path, &out.settings, &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  ck_assert_uint_eq(out.settings.socks_port, 1090);
  ck_assert_str_eq(out.settings.log_path, "second.log");
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].username, "bob");
  config_file_free(&out);
  ck_assert_ptr_null(out.users.users);
  ck_assert_uint_eq(out.users.count, 0);
  ck_assert_uint_eq(out.settings.socks_port, 0);
  config_file_free(&out);
  config_file_free(NULL);
}
END_TEST

START_TEST(test_loading_does_not_apply_runtime_changes) {
  config_finish_startup();
  config_file_data out = {0};
  ck_assert_int_eq(
    load_text("socks_port=1090\nuser=alice:secret", &out, NULL),
    CONFIG_FILE_SUCCESS
  );
  ck_assert_uint_eq(out.settings.socks_port, 1090);
  ck_assert_int_eq(config_update(&out.settings), CONFIG_STARTUP_ONLY);
  server_config actual = config_get();
  ck_assert_uint_eq(actual.socks_port, CONFIG_DEFAULT_SOCKS_PORT);
  ck_assert_int_eq(auth_authenticate("alice", "secret"), AUTH_USER_NOT_FOUND);
  config_file_free(&out);
}
END_TEST

START_TEST(test_status_messages) {
  for (int status = CONFIG_FILE_SUCCESS; status <= CONFIG_FILE_DUPLICATE_USER;
       status++) {
    const char *message =
      config_file_status_message((config_file_status) status);
    ck_assert_ptr_nonnull(message);
    ck_assert_uint_gt(strlen(message), 0);
  }
  ck_assert_str_eq(
    config_file_status_message((config_file_status) -1),
    "unknown configuration file error"
  );
}
END_TEST

static Suite *config_file_suite(void) {
  Suite *s = suite_create("server_config_file");
  TCase *tc = tcase_create("file_loading");
  tcase_add_checked_fixture(tc, fixture_init, fixture_destroy);
  tcase_add_test(tc, test_all_settings_and_sorted_users);
  tcase_add_loop_test(tc, test_empty_files_preserve_base, 0, 3);
  tcase_add_test(tc, test_partial_files_overlay_base);
  tcase_add_loop_test(tc, test_line_endings_and_whitespace, 0, 3);
  tcase_add_test(tc, test_escapes_and_literal_characters);
  tcase_add_test(tc, test_escaped_backslash_before_user_separator);
  tcase_add_test(tc, test_every_nonzero_credential_byte);
  tcase_add_test(tc, test_maximum_escaped_username_and_password);
  tcase_add_loop_test(
    tc,
    test_rejected_records_preserve_output_and_live_stores,
    0,
    N(invalid_records)
  );
  tcase_add_loop_test(tc, test_duplicate_scalar_keys, 0, 3);
  tcase_add_test(tc, test_duplicate_usernames_after_decoding);
  tcase_add_loop_test(tc, test_oversized_decoded_values, 0, 4);
  tcase_add_test(tc, test_maximum_log_path);
  tcase_add_test(tc, test_embedded_nul);
  tcase_add_loop_test(tc, test_maximum_physical_line, 0, 3);
  tcase_add_loop_test(tc, test_oversized_physical_line, 0, 3);
  tcase_add_test(tc, test_unknown_key_is_bounded_in_diagnostics);
  tcase_add_test(tc, test_missing_file_and_read_errors);
  tcase_add_test(tc, test_invalid_arguments);
  tcase_add_test(tc, test_success_replaces_output_and_allows_aliased_base);
  tcase_add_test(tc, test_loading_does_not_apply_runtime_changes);
  tcase_add_test(tc, test_status_messages);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(config_file_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
