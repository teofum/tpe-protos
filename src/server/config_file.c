#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <shared/hash_map.h>

#include "config_file.h"

typedef enum {
  KEY_SOCKS_ADDRESS,
  KEY_ADMIN_ADDRESS,
  KEY_SOCKS_PORT,
  KEY_ADMIN_PORT,
  KEY_HANDSHAKE_BUFFER_SIZE,
  KEY_RELAY_BUFFER_SIZE,
  KEY_HANDSHAKE_TIMEOUT_SECONDS,
  KEY_CONNECT_TIMEOUT_SECONDS,
  KEY_RELAY_TIMEOUT_SECONDS,
  KEY_LOG_ENABLED,
  KEY_LOG_PATH,
  KEY_USER,
  KEY_COUNT,
} config_key;

static const char *const key_names[KEY_COUNT] = {
  [KEY_SOCKS_ADDRESS] = "socks_address",
  [KEY_ADMIN_ADDRESS] = "admin_address",
  [KEY_SOCKS_PORT] = "socks_port",
  [KEY_ADMIN_PORT] = "admin_port",
  [KEY_HANDSHAKE_BUFFER_SIZE] = "handshake_buffer_size",
  [KEY_RELAY_BUFFER_SIZE] = "relay_buffer_size",
  [KEY_HANDSHAKE_TIMEOUT_SECONDS] = "handshake_timeout_seconds",
  [KEY_CONNECT_TIMEOUT_SECONDS] = "connect_timeout_seconds",
  [KEY_RELAY_TIMEOUT_SECONDS] = "relay_timeout_seconds",
  [KEY_LOG_ENABLED] = "log_enabled",
  [KEY_LOG_PATH] = "log_path",
  [KEY_USER] = "user",
};

typedef struct {
  server_config settings;
  bool seen[KEY_COUNT];
  // Keys borrow the username field of each owned auth_user value.
  map(char, auth_user) users;
} config_reader;

static void _set_error(
  config_file_error *error,
  usize line,
  const char *key,
  int system_errno
) {
  if (!error) return;
  *error = (config_file_error){.line = line, .system_errno = system_errno};
  if (key) snprintf(error->key, sizeof(error->key), "%s", key);
}

static config_file_status _read_line(FILE *file, char *line, bool *present) {
  usize n = 0;
  int c;
  *present = false;
  errno = 0;
  while ((c = fgetc(file)) != EOF) {
    *present = true;
    if (c == '\n') break;
    if (c == '\0') return CONFIG_FILE_SYNTAX_ERROR;
    // One extra byte permits a CRLF terminator after a maximum-length line.
    if (n == CONFIG_FILE_MAX_LINE_LENGTH + 1) return CONFIG_FILE_LINE_TOO_LONG;
    line[n++] = (char) c;
  }
  if (ferror(file)) return CONFIG_FILE_IO_ERROR;
  if (n > 0 && line[n - 1] == '\r') n--;
  if (n > CONFIG_FILE_MAX_LINE_LENGTH) return CONFIG_FILE_LINE_TOO_LONG;
  line[n] = '\0';
  return CONFIG_FILE_SUCCESS;
}

// Trim in place and return the original buffer address.
static char *_trim(char *text) {
  char *start = text;
  while (*start == ' ' || *start == '\t') start++;
  usize n = strlen(start);
  while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\t')) n--;
  memmove(text, start, n);
  text[n] = '\0';
  return text;
}

static int _hex_digit(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool _decode(const char *text, char *out, usize capacity) {
  usize n = 0;
  const unsigned char *p = (const unsigned char *) text;
  while (*p) {
    unsigned char c = *p++;
    if (c == '\\') {
      switch (*p++) {
      case '\\':
        c = '\\';
        break;
      case ':':
        c = ':';
        break;
      case 'n':
        c = '\n';
        break;
      case 'r':
        c = '\r';
        break;
      case 't':
        c = '\t';
        break;
      case 'x': {
        int high = _hex_digit(*p);
        if (high < 0) return false;
        p++;
        int low = _hex_digit(*p);
        if (low < 0) return false;
        p++;
        c = (unsigned char) ((high << 4) | low);
        break;
      }
      default:
        return false;
      }
    }
    if (c == '\0' || n + 1 >= capacity) return false;
    out[n++] = (char) c;
  }
  out[n] = '\0';
  return true;
}

static bool
_parse_unsigned(const char *text, uintmax_t maximum, uintmax_t *out) {
  if (*text == '\0') return false;
  uintmax_t value = 0;
  for (; *text; text++) {
    if (*text < '0' || *text > '9') return false;
    unsigned digit = (unsigned) (*text - '0');
    if (value > maximum / 10 || (value == maximum / 10 && digit > maximum % 10))
      return false;
    value = value * 10 + digit;
  }
  *out = value;
  return true;
}

static bool _copy_value(char *out, usize capacity, const char *value) {
  usize n = strlen(value);
  if (n >= capacity) return false;
  memcpy(out, value, n + 1);
  return true;
}

static bool
_set_value(config_key key, const char *text, server_config *settings) {
  char value[CONFIG_FILE_MAX_LINE_LENGTH + 1];
  if (!_decode(text, value, sizeof(value))) return false;
  uintmax_t number;
  switch (key) {
  case KEY_SOCKS_ADDRESS:
    return _copy_value(
      settings->socks_address,
      sizeof(settings->socks_address),
      value
    );
  case KEY_ADMIN_ADDRESS:
    return _copy_value(
      settings->admin_address,
      sizeof(settings->admin_address),
      value
    );
  case KEY_SOCKS_PORT:
  case KEY_ADMIN_PORT:
  case KEY_HANDSHAKE_TIMEOUT_SECONDS:
  case KEY_CONNECT_TIMEOUT_SECONDS:
  case KEY_RELAY_TIMEOUT_SECONDS:
    if (!_parse_unsigned(value, UINT32_MAX, &number)) return false;
    switch (key) {
    case KEY_SOCKS_PORT:
      settings->socks_port = (u32) number;
      break;
    case KEY_ADMIN_PORT:
      settings->admin_port = (u32) number;
      break;
    case KEY_HANDSHAKE_TIMEOUT_SECONDS:
      settings->handshake_timeout_seconds = (u32) number;
      break;
    case KEY_CONNECT_TIMEOUT_SECONDS:
      settings->connect_timeout_seconds = (u32) number;
      break;
    case KEY_RELAY_TIMEOUT_SECONDS:
      settings->relay_timeout_seconds = (u32) number;
      break;
    default:
      return false;
    }
    return true;
  case KEY_HANDSHAKE_BUFFER_SIZE:
  case KEY_RELAY_BUFFER_SIZE:
    if (!_parse_unsigned(value, SIZE_MAX, &number)) return false;
    if (key == KEY_HANDSHAKE_BUFFER_SIZE)
      settings->handshake_buffer_size = (usize) number;
    else
      settings->relay_buffer_size = (usize) number;
    return true;
  case KEY_LOG_ENABLED:
    if (strcmp(value, "true") == 0)
      settings->log_enabled = true;
    else if (strcmp(value, "false") == 0)
      settings->log_enabled = false;
    else
      return false;
    return true;
  case KEY_LOG_PATH:
    return _copy_value(settings->log_path, sizeof(settings->log_path), value);
  default:
    return false;
  }
}

config_file_status config_user_parse(char *text, auth_user *out) {
  if (!text || !out) return CONFIG_FILE_INVALID_ARGUMENT;

  // A record has one or two unescaped colons: username:password[:role].
  // Colons inside credentials must be escaped. Parsing replaces the
  // separators with NUL bytes.
  char *separators[2] = {NULL, NULL};
  usize separator_count = 0;
  for (char *p = text; *p; p++) {
    if (*p == '\\' && p[1] != '\0')
      p++;
    else if (*p == ':') {
      if (separator_count == 2) return CONFIG_FILE_SYNTAX_ERROR;
      separators[separator_count++] = p;
    }
  }
  if (separator_count == 0) return CONFIG_FILE_SYNTAX_ERROR;

  *separators[0] = '\0';
  char *password_text = separators[0] + 1;
  char *role_text = NULL;
  if (separator_count == 2) {
    *separators[1] = '\0';
    role_text = separators[1] + 1;
  }

  auth_user user = {0};
  user.data.role = ROLE_USER;
  if (
    !_decode(_trim(text), user.username, sizeof(user.username)) ||
    !_decode(
      _trim(password_text),
      user.data.password,
      sizeof(user.data.password)
    ) ||
    user.username[0] == '\0' || user.data.password[0] == '\0'
  ) {
    return CONFIG_FILE_INVALID_VALUE;
  }
  if (role_text) {
    char name[CONFIG_FILE_ROLE_CAPACITY];
    if (
      !_decode(_trim(role_text), name, sizeof(name)) ||
      !auth_role_parse(name, &user.data.role)
    ) {
      return CONFIG_FILE_INVALID_VALUE;
    }
  }
  *out = user;
  return CONFIG_FILE_SUCCESS;
}

static config_file_status _read_user(char *text, config_reader *reader) {
  auth_user user;
  config_file_status status = config_user_parse(text, &user);
  if (status != CONFIG_FILE_SUCCESS) return status;
  if (map_get(&reader->users, user.username)) return CONFIG_FILE_DUPLICATE_USER;
  auth_user *owned = new(auth_user);
  *owned = user;
  if (!map_insert(&reader->users, owned->username, owned)) {
    free(owned);
    return CONFIG_FILE_DUPLICATE_USER;
  }
  return CONFIG_FILE_SUCCESS;
}

static config_file_status
_read_record(char *line, config_reader *reader, const char **key) {
  char *text = _trim(line);
  *key = NULL;
  if (*text == '\0' || *text == '#') return CONFIG_FILE_SUCCESS;
  char *separator = strchr(text, '=');
  if (!separator) return CONFIG_FILE_SYNTAX_ERROR;
  *separator = '\0';
  *key = _trim(text);
  if (**key == '\0') return CONFIG_FILE_SYNTAX_ERROR;
  config_key setting;
  for (setting = 0; setting < KEY_COUNT; setting++) {
    if (strcmp(*key, key_names[setting]) == 0) break;
  }
  if (setting == KEY_COUNT) return CONFIG_FILE_UNKNOWN_KEY;
  char *value = _trim(separator + 1);
  if (setting == KEY_USER) return _read_user(value, reader);
  if (reader->seen[setting]) return CONFIG_FILE_DUPLICATE_KEY;
  if (
    !_set_value(setting, value, &reader->settings) ||
    config_validate(&reader->settings) != CONFIG_SUCCESS
  )
    return CONFIG_FILE_INVALID_VALUE;
  reader->seen[setting] = true;
  return CONFIG_FILE_SUCCESS;
}

static auth_users_snapshot _copy_users(config_reader *reader) {
  auth_users_snapshot snapshot = {.count = map_size(&reader->users)};
  if (snapshot.count == 0) return snapshot;
  snapshot.users = new_array(auth_user, snapshot.count);
  usize i = 0;
  const char *username;
  auth_user *user;
  map_foreach(username, user, &reader->users) snapshot.users[i++] = *user;
  qsort(
    snapshot.users,
    snapshot.count,
    sizeof(*snapshot.users),
    auth_compare_users
  );
  return snapshot;
}

config_file_status config_load_file(
  const char *path,
  const server_config *base,
  config_file_data *out,
  config_file_error *error
) {
  _set_error(error, 0, NULL, 0);
  if (
    !path || *path == '\0' || !out || config_validate(base) != CONFIG_SUCCESS
  ) {
    return CONFIG_FILE_INVALID_ARGUMENT;
  }
  FILE *file = fopen(path, "rb");
  if (!file) {
    _set_error(error, 0, NULL, errno);
    return CONFIG_FILE_IO_ERROR;
  }
  config_reader reader = {.settings = *base};
  map_init(&reader.users, hash_cstring, compare_cstring);
  map_manage_values(&reader.users, (void (*)(auth_user *)) free);
  config_file_status status;
  usize line_number = 0;
  char line[CONFIG_FILE_MAX_LINE_LENGTH + 2];
  while (true) {
    bool present;
    status = _read_line(file, line, &present);
    if (status == CONFIG_FILE_SUCCESS && !present) break;
    line_number++;
    if (status != CONFIG_FILE_SUCCESS) {
      _set_error(
        error,
        line_number,
        NULL,
        status == CONFIG_FILE_IO_ERROR ? (errno ? errno : EIO) : 0
      );
      break;
    }
    const char *key;
    status = _read_record(line, &reader, &key);
    if (status != CONFIG_FILE_SUCCESS) {
      _set_error(error, line_number, key, 0);
      break;
    }
  }
  if (fclose(file) != 0 && status == CONFIG_FILE_SUCCESS) {
    status = CONFIG_FILE_IO_ERROR;
    _set_error(error, 0, NULL, errno ? errno : EIO);
  }
  if (status == CONFIG_FILE_SUCCESS) {
    config_file_data candidate = {
      .settings = reader.settings,
      .users = _copy_users(&reader)
    };
    config_file_free(out);
    *out = candidate;
  }
  map_free(&reader.users);
  return status;
}

void config_file_free(config_file_data *data) {
  if (!data) return;
  auth_free_users_snapshot(&data->users);
  *data = (config_file_data){0};
}

const char *config_file_status_message(config_file_status status) {
  switch (status) {
  case CONFIG_FILE_SUCCESS:
    return "success";
  case CONFIG_FILE_INVALID_ARGUMENT:
    return "invalid configuration file argument";
  case CONFIG_FILE_IO_ERROR:
    return "configuration file I/O failed";
  case CONFIG_FILE_LINE_TOO_LONG:
    return "configuration line exceeds the length limit";
  case CONFIG_FILE_SYNTAX_ERROR:
    return "expected key=value or user=username:password[:role]";
  case CONFIG_FILE_UNKNOWN_KEY:
    return "unknown configuration key";
  case CONFIG_FILE_DUPLICATE_KEY:
    return "duplicate configuration key";
  case CONFIG_FILE_INVALID_VALUE:
    return "invalid configuration value";
  case CONFIG_FILE_DUPLICATE_USER:
    return "duplicate configured username";
  default:
    return "unknown configuration file error";
  }
}
