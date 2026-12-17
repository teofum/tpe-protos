#include <check.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <server/auth_store.h>
#include <server/config_file.h>

#include "config_test_utils.h"

#define N(x) (sizeof(x) / sizeof((x)[0]))

static char test_path[4096];

static void _fixture_init() {
  auth_init();
  config_init();
  _create_temp_file(test_path, sizeof(test_path), "config-file");
}

static void _fixture_destroy() {
  unlink(test_path);
  auth_shutdown();
}

static void _write_bytes(const void *bytes, usize size) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_uint_eq(fwrite(bytes, 1, size, file), size);
  ck_assert_int_eq(fclose(file), 0);
}

static void _write_text(const char *text) {
  _write_bytes(text, strlen(text));
}

static config_file_status
_load_text(const char *text, config_file_data *out, config_file_error *error) {
  _write_text(text);
  server_config base = config_get();
  return config_load_file(test_path, &base, out, error);
}

START_TEST(test_all_settings_and_sorted_users) {
  server_config before = config_get();
  ck_assert_int_eq(auth_add_user("live", "unchanged", ROLE_USER), AUTH_SUCCESS);
  config_file_data out = {0};
  config_file_error error =
    {.line = 99, .system_errno = EINVAL, .key = "stale"};
  config_file_status actual_status = _load_text(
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
    "user=bob:second:ADMIN\n"
    "user=alice:first:MONITOR\n",
    &out,
    &error
  );
  ck_assert_int_eq(actual_status, CONFIG_FILE_SUCCESS);

  server_config expected = before;
  strlcpy(expected.socks_address, "::1", sizeof expected.socks_address);
  strlcpy(expected.admin_address, "0.0.0.0", sizeof expected.admin_address);
  expected.socks_port = 1081;
  expected.admin_port = 8081;
  expected.handshake_buffer_size = 1024;
  expected.relay_buffer_size = 16384;
  expected.handshake_timeout_seconds = 45;
  expected.connect_timeout_seconds = 15;
  expected.relay_timeout_seconds = 300;
  expected.log_enabled = false;
  strlcpy(expected.log_path, "logs/custom.log", sizeof expected.log_path);
  _assert_config_eq(&expected, &out.settings);
  ck_assert_uint_eq(out.users.count, 2);
  ck_assert_str_eq(out.users.users[0].username, "alice");
  ck_assert_str_eq(out.users.users[0].data.password, "first");
  ck_assert_int_eq(out.users.users[0].data.role, ROLE_MONITOR);
  ck_assert_str_eq(out.users.users[1].username, "bob");
  ck_assert_str_eq(out.users.users[1].data.password, "second");
  ck_assert_int_eq(out.users.users[1].data.role, ROLE_ADMIN);
  ck_assert_uint_eq(error.line, 0);
  ck_assert_int_eq(error.system_errno, 0);
  ck_assert_str_eq(error.key, "");

  server_config after = config_get();
  _assert_config_eq(&before, &after);
  ck_assert_int_eq(
    auth_authenticate("live", "unchanged", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "first", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  config_file_free(&out);
}
END_TEST

START_TEST(test_empty_files_preserve_base) {
  static const char *files[] = {"", "\n# comment\n", " \t\r\n\t# comment\r\n"};
  server_config base = config_get();
  base.socks_port = 1085;
  base.relay_timeout_seconds = 200;
  strlcpy(base.log_path, "base.log", sizeof base.log_path);
  ck_assert_int_eq(auth_add_user("live", "secret", ROLE_USER), AUTH_SUCCESS);
  _write_text(files[_i]);
  config_file_data out = {0};

  _assert_load_ok(test_path, &base, &out, NULL);
  _assert_config_eq(&base, &out.settings);
  ck_assert_uint_eq(out.users.count, 0);
  ck_assert_ptr_null(out.users.users);
  config_file_free(&out);
}
END_TEST

START_TEST(test_partial_files_overlay_base) {
  server_config base = config_get();
  base.handshake_buffer_size = 2048;
  base.admin_port = 8090;
  _write_text("socks_port=1082\nrelay_buffer_size=32768\n");
  config_file_data out = {0};
  _assert_load_ok(test_path, &base, &out, NULL);
  server_config expected = base;
  expected.socks_port = 1082;
  expected.relay_buffer_size = 32768;
  _assert_config_eq(&expected, &out.settings);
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
  ck_assert_int_eq(_load_text(files[_i], &out, NULL), CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(out.settings.socks_port, 1081);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].username, "alice");
  ck_assert_str_eq(out.users.users[0].data.password, "secret");
  ck_assert_int_eq(out.users.users[0].data.role, ROLE_USER);
  config_file_free(&out);
}
END_TEST

START_TEST(test_escapes_and_literal_characters) {
  config_file_data out = {0};
  config_file_status actual_status = _load_text(
    "log_path=\\x20logs/\"quoted\" #1=latest\\\\file.log\\x20\n"
    "user=\\x20ali\\:ce\\x20:\\x20p\\\\a\\nss\\r\\t#=\"\\x20:MONITOR\n"
    "user=bob:p\\:a=s#word\n",
    &out,
    NULL
  );
  ck_assert_int_eq(actual_status, CONFIG_FILE_SUCCESS);
  ck_assert_str_eq(
    out.settings.log_path,
    " logs/\"quoted\" #1=latest\\file.log "
  );
  ck_assert_uint_eq(out.users.count, 2);
  ck_assert_str_eq(out.users.users[0].username, " ali:ce ");
  ck_assert_str_eq(out.users.users[0].data.password, " p\\a\nss\r\t#=\" ");
  ck_assert_int_eq(out.users.users[0].data.role, ROLE_MONITOR);
  ck_assert_str_eq(out.users.users[1].data.password, "p:a=s#word");
  ck_assert_int_eq(out.users.users[1].data.role, ROLE_USER);
  config_file_free(&out);
}
END_TEST

START_TEST(test_user_roles) {
  config_file_data out = {0};
  config_file_status actual_status = _load_text(
    "user=alice:secret\n"
    "user=bob:secret:MONITOR\n"
    "user=carol:secret:\\x41DMIN\n"
    "user=dave:secret: ADMIN \n",
    &out,
    NULL
  );
  ck_assert_int_eq(actual_status, CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(out.users.count, 4);
  ck_assert_str_eq(out.users.users[0].username, "alice");
  ck_assert_int_eq(out.users.users[0].data.role, ROLE_USER);
  ck_assert_str_eq(out.users.users[1].username, "bob");
  ck_assert_int_eq(out.users.users[1].data.role, ROLE_MONITOR);
  ck_assert_str_eq(out.users.users[2].username, "carol");
  ck_assert_int_eq(out.users.users[2].data.role, ROLE_ADMIN);
  ck_assert_str_eq(out.users.users[3].username, "dave");
  ck_assert_int_eq(out.users.users[3].data.role, ROLE_ADMIN);
  config_file_free(&out);
}
END_TEST

START_TEST(test_escaped_backslash_before_user_separator) {
  config_file_data out = {0};
  config_file_status actual_status =
    _load_text("user=alice\\\\:secret\n", &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_SUCCESS);
  ck_assert_str_eq(out.users.users[0].username, "alice\\");
  ck_assert_str_eq(out.users.users[0].data.password, "secret");
  ck_assert_int_eq(out.users.users[0].data.role, ROLE_USER);
  config_file_free(&out);
}
END_TEST

START_TEST(test_all_credential_bytes) {
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 1] = "user=";
  usize n = strlen(text);
  auth_user expected = {0};
  expected.data.role = ROLE_USER;
  for (unsigned field = 0; field < 2; field++) {
    char *credential = field == 0 ? expected.username : expected.data.password;
    if (field) text[n++] = ':';
    for (unsigned i = 1; i <= AUTH_MAX_CREDENTIAL_LENGTH; i++) {
      n += (usize) snprintf(text + n, sizeof(text) - n, "\\x%02X", i);
      credential[i - 1] = (char) i;
    }
  }
  config_file_data out = {0};
  ck_assert_int_eq(_load_text(text, &out, NULL), CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_mem_eq(
    out.users.users[0].username,
    expected.username,
    sizeof(expected.username)
  );
  ck_assert_mem_eq(
    out.users.users[0].data.password,
    expected.data.password,
    sizeof(expected.data.password)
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
  {"user=alice:sec:ret:USER", "user", CONFIG_FILE_SYNTAX_ERROR},
  {"user=alice:secret:USER:ADMIN", "user", CONFIG_FILE_SYNTAX_ERROR},
  {"user=:secret", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret:", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret:admin", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret:SUPER", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret:\\x41DMIN! ", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret\\q", "user", CONFIG_FILE_INVALID_VALUE},
  {"user=alice:secret\\x00", "user", CONFIG_FILE_INVALID_VALUE},
  {"socks_port", "", CONFIG_FILE_SYNTAX_ERROR},
  {" =1081", "", CONFIG_FILE_SYNTAX_ERROR},
  {"unknown_setting=secret", "unknown_setting", CONFIG_FILE_UNKNOWN_KEY},
};

START_TEST(test_load_failure_is_atomic) {
  ck_assert_int_eq(auth_add_user("live", "unchanged", ROLE_USER), AUTH_SUCCESS);
  server_config before = config_get();
  config_file_data out = {0};
  config_file_status actual_status =
    _load_text("socks_port=1090\nuser=saved:original", &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_SUCCESS);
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
  ck_assert_int_eq(_load_text(text, &out, &error), invalid_records[_i].status);
  ck_assert_uint_eq(error.line, 4);
  ck_assert_str_eq(error.key, invalid_records[_i].key);
  ck_assert_int_eq(error.system_errno, 0);
  _assert_config_eq(&saved_settings, &out.settings);
  ck_assert_ptr_eq(out.users.users, saved_users);
  ck_assert_uint_eq(out.users.count, 1);
  ck_assert_str_eq(out.users.users[0].username, "saved");
  ck_assert_str_eq(out.users.users[0].data.password, "original");
  server_config after = config_get();
  _assert_config_eq(&before, &after);
  ck_assert_int_eq(
    auth_authenticate("live", "unchanged", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("pending", "secret", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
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
  config_file_status actual_status = _load_text(files[_i], &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_FILE_DUPLICATE_KEY);
  ck_assert_uint_eq(error.line, 2);
  ck_assert_str_eq(error.key, keys[_i]);
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_duplicate_usernames_after_decoding) {
  config_file_data out = {0};
  config_file_error error;
  config_file_status actual_status =
    _load_text("user=alice:first\nuser=a\\x6Cice:second\n", &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_FILE_DUPLICATE_USER);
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
  ck_assert_int_eq(_load_text(text, &out, &error), CONFIG_FILE_INVALID_VALUE);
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
  ck_assert_int_eq(_load_text(text, &out, NULL), CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(
    strlen(out.settings.log_path),
    CONFIG_LOG_PATH_CAPACITY - 1
  );
  config_file_free(&out);
}
END_TEST

START_TEST(test_embedded_nul) {
  static const char text[] = "socks_port=1081\nuser=ali\0ce:secret\n";
  _write_bytes(text, sizeof(text) - 1);
  server_config base = config_get();
  config_file_data out = {0};
  config_file_error error;
  config_file_status actual_status =
    config_load_file(test_path, &base, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_FILE_SYNTAX_ERROR);
  ck_assert_uint_eq(error.line, 2);
  ck_assert_str_eq(error.key, "");
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_physical_line_limits) {
  usize n = CONFIG_FILE_MAX_LINE_LENGTH + (_i >= 3);
  char text[CONFIG_FILE_MAX_LINE_LENGTH + 4];
  memset(text, 'a', n);
  text[0] = '#';
  const char *endings[] = {"\n", "\r\n", ""};
  strlcpy(text + n, endings[_i % 3], sizeof text - n);
  config_file_data out = {0};
  config_file_error error;
  config_file_status expected =
    _i < 3 ? CONFIG_FILE_SUCCESS : CONFIG_FILE_LINE_TOO_LONG;
  ck_assert_int_eq(_load_text(text, &out, &error), expected);
  if (_i >= 3) {
    ck_assert_uint_eq(error.line, 1);
    ck_assert_ptr_null(out.users.users);
  }
  config_file_free(&out);
}
END_TEST

START_TEST(test_unknown_key_is_bounded_in_diagnostics) {
  char text[150];
  memset(text, 'k', 100);
  strlcpy(text + 100, "=secret", sizeof text - 100);
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(_load_text(text, &out, &error), CONFIG_FILE_UNKNOWN_KEY);
  ck_assert_uint_eq(strlen(error.key), CONFIG_FILE_KEY_CAPACITY - 1);
  ck_assert_ptr_null(strstr(error.key, "secret"));
}
END_TEST

START_TEST(test_missing_file_and_read_errors) {
  server_config base = config_get();
  config_file_data out = {0};
  config_file_error error;
  ck_assert_int_eq(unlink(test_path), 0);
  config_file_status actual_status =
    config_load_file(test_path, &base, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_FILE_IO_ERROR);
  ck_assert_uint_eq(error.line, 0);
  ck_assert_int_eq(error.system_errno, ENOENT);
  char directory[sizeof(test_path)];
  strlcpy(directory, test_path, sizeof directory);
  *strrchr(directory, '/') = '\0';
  actual_status = config_load_file(directory, &base, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_FILE_IO_ERROR);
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
  config_file_status actual_status =
    config_load_file(NULL, &base, &out, &error);
  ck_assert_int_eq(actual_status, CONFIG_FILE_INVALID_ARGUMENT);
  ck_assert_uint_eq(error.line, 0);
  ck_assert_int_eq(error.system_errno, 0);
  actual_status = config_load_file("", &base, &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_INVALID_ARGUMENT);
  actual_status = config_load_file(test_path, NULL, &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_INVALID_ARGUMENT);
  actual_status = config_load_file(test_path, &invalid_base, &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_INVALID_ARGUMENT);
  actual_status = config_load_file(test_path, &base, NULL, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_INVALID_ARGUMENT);
  ck_assert_ptr_null(out.users.users);
}
END_TEST

START_TEST(test_replace_output_with_aliased_base) {
  config_file_data out = {0};
  config_file_status actual_status =
    _load_text("socks_port=1090\nuser=alice:first", &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_SUCCESS);
  _write_text("log_path=second.log\nuser=bob:second\n");
  _assert_load_ok(test_path, &out.settings, &out, NULL);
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

START_TEST(test_load_preserves_live_state) {
  config_finish_startup();
  config_file_data out = {0};
  config_file_status actual_status =
    _load_text("socks_port=1090\nuser=alice:secret", &out, NULL);
  ck_assert_int_eq(actual_status, CONFIG_FILE_SUCCESS);
  ck_assert_uint_eq(out.settings.socks_port, 1090);
  ck_assert_int_eq(config_update(&out.settings), CONFIG_STARTUP_ONLY);
  server_config actual = config_get();
  ck_assert_uint_eq(actual.socks_port, CONFIG_DEFAULT_SOCKS_PORT);
  ck_assert_int_eq(
    auth_authenticate("alice", "secret", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  config_file_free(&out);
}
END_TEST

static Suite *_config_file_suite() {
  Suite *s = suite_create("server_config_file");
  TCase *tc = tcase_create("file_loading");
  tcase_add_checked_fixture(tc, _fixture_init, _fixture_destroy);
  tcase_add_test(tc, test_all_settings_and_sorted_users);
  tcase_add_loop_test(tc, test_empty_files_preserve_base, 0, 3);
  tcase_add_test(tc, test_partial_files_overlay_base);
  tcase_add_loop_test(tc, test_line_endings_and_whitespace, 0, 3);
  tcase_add_test(tc, test_escapes_and_literal_characters);
  tcase_add_test(tc, test_user_roles);
  tcase_add_test(tc, test_escaped_backslash_before_user_separator);
  tcase_add_test(tc, test_all_credential_bytes);
  tcase_add_loop_test(tc, test_load_failure_is_atomic, 0, N(invalid_records));
  tcase_add_loop_test(tc, test_duplicate_scalar_keys, 0, 3);
  tcase_add_test(tc, test_duplicate_usernames_after_decoding);
  tcase_add_loop_test(tc, test_oversized_decoded_values, 0, 4);
  tcase_add_test(tc, test_maximum_log_path);
  tcase_add_test(tc, test_embedded_nul);
  tcase_add_loop_test(tc, test_physical_line_limits, 0, 6);
  tcase_add_test(tc, test_unknown_key_is_bounded_in_diagnostics);
  tcase_add_test(tc, test_missing_file_and_read_errors);
  tcase_add_test(tc, test_invalid_arguments);
  tcase_add_test(tc, test_replace_output_with_aliased_base);
  tcase_add_test(tc, test_load_preserves_live_state);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  return _run_tests(_config_file_suite());
}
