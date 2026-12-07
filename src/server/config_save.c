#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <server/auth_store.h>
#include <shared/mem.h>

#include "config_file.h"

config_file_data config_file_capture() {
  return (config_file_data){
    .settings = config_get(),
    .users = auth_get_users(),
  };
}

static void _save_error(config_file_error *error, const char *key, int number) {
  if (!error) return;
  *error = (config_file_error){.system_errno = number};
  if (key) snprintf(error->key, sizeof(error->key), "%s", key);
}

static bool _valid_credential(const char *value, usize capacity) {
  return value[0] != '\0' && memchr(value, '\0', capacity) != NULL;
}

static int _compare_user_pointers(const void *a, const void *b) {
  const auth_user *const *first = a;
  const auth_user *const *second = b;
  return strcmp((*first)->username, (*second)->username);
}

static config_file_status _validate_snapshot(
  const config_file_data *data,
  const auth_user ***ordered,
  config_file_error *error
) {
  if (
    !data || (data->users.count > 0 && !data->users.users) ||
    data->users.count > SIZE_MAX / sizeof(auth_user)
  ) {
    return CONFIG_FILE_INVALID_ARGUMENT;
  }
  if (config_validate(&data->settings) != CONFIG_SUCCESS) {
    return CONFIG_FILE_INVALID_VALUE;
  }
  if (data->users.count == 0) return CONFIG_FILE_SUCCESS;

  const auth_user **users = new_array(const auth_user *, data->users.count);
  for (usize i = 0; i < data->users.count; i++) {
    const auth_user *user = &data->users.users[i];
    if (
      !_valid_credential(user->username, sizeof(user->username)) ||
      !_valid_credential(user->password, sizeof(user->password))
    ) {
      _save_error(error, "user", 0);
      free(users);
      return CONFIG_FILE_INVALID_VALUE;
    }
    users[i] = user;
  }
  qsort(users, data->users.count, sizeof(*users), _compare_user_pointers);
  for (usize i = 1; i < data->users.count; i++) {
    if (strcmp(users[i - 1]->username, users[i]->username) == 0) {
      _save_error(error, "user", 0);
      free(users);
      return CONFIG_FILE_DUPLICATE_USER;
    }
  }
  *ordered = users;
  return CONFIG_FILE_SUCCESS;
}

static bool _write_escaped(FILE *file, const char *text, bool escape_colon) {
  const unsigned char *start = (const unsigned char *) text;
  for (const unsigned char *p = start; *p; p++) {
    const char *escape = NULL;
    switch (*p) {
    case '\\':
      escape = "\\\\";
      break;
    case '\n':
      escape = "\\n";
      break;
    case '\r':
      escape = "\\r";
      break;
    case '\t':
      escape = "\\t";
      break;
    case ':':
      if (escape_colon) escape = "\\:";
      break;
    }
    if (escape) {
      if (fputs(escape, file) == EOF) return false;
    } else if (
      *p < 0x20 || *p >= 0x7f || (*p == ' ' && (p == start || p[1] == '\0'))
    ) {
      if (fprintf(file, "\\x%02X", (unsigned) *p) < 0) return false;
    } else if (fputc(*p, file) == EOF) {
      return false;
    }
  }
  return true;
}

static bool _write_string(FILE *file, const char *key, const char *value) {
  return fprintf(file, "%s=", key) >= 0 && _write_escaped(file, value, false) &&
         fputc('\n', file) != EOF;
}

static bool _write_snapshot(
  FILE *file,
  const config_file_data *data,
  const auth_user *const *users
) {
  const server_config *settings = &data->settings;
  if (
    !_write_string(file, "socks_address", settings->socks_address) ||
    !_write_string(file, "admin_address", settings->admin_address) ||
    fprintf(
      file,
      "socks_port=%" PRIu32 "\n"
      "admin_port=%" PRIu32 "\n"
      "handshake_buffer_size=%zu\n"
      "relay_buffer_size=%zu\n"
      "handshake_timeout_seconds=%" PRIu32 "\n"
      "connect_timeout_seconds=%" PRIu32 "\n"
      "relay_timeout_seconds=%" PRIu32 "\n"
      "log_enabled=%s\n",
      settings->socks_port,
      settings->admin_port,
      settings->handshake_buffer_size,
      settings->relay_buffer_size,
      settings->handshake_timeout_seconds,
      settings->connect_timeout_seconds,
      settings->relay_timeout_seconds,
      settings->log_enabled ? "true" : "false"
    ) < 0 ||
    !_write_string(file, "log_path", settings->log_path)
  )
    return false;

  for (usize i = 0; i < data->users.count; i++) {
    if (
      fputs("user=", file) == EOF ||
      !_write_escaped(file, users[i]->username, true) ||
      fputc(':', file) == EOF ||
      !_write_escaped(file, users[i]->password, false) ||
      fputc('\n', file) == EOF
    )
      return false;
  }
  return true;
}

// Always closes fd, transferring ownership to the stream if fdopen succeeds.
static int _write_temporary(
  int fd,
  const config_file_data *data,
  const auth_user *const *users
) {
  if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
    int number = errno;
    close(fd);
    return number ? number : EIO;
  }
  FILE *file = fdopen(fd, "wb");
  if (!file) {
    int number = errno;
    close(fd);
    return number ? number : EIO;
  }

  int number = 0;
  errno = 0;
  if (!_write_snapshot(file, data, users)) number = errno ? errno : EIO;
  if (!number && fflush(file) != 0) number = errno ? errno : EIO;
  if (!number && fsync(fileno(file)) != 0) number = errno ? errno : EIO;
  if (fclose(file) != 0 && !number) number = errno ? errno : EIO;
  return number;
}

config_file_status config_save_file(
  const char *path,
  const config_file_data *data,
  config_file_error *error
) {
  _save_error(error, NULL, 0);
  if (!path || *path == '\0') return CONFIG_FILE_INVALID_ARGUMENT;
  const auth_user **users = NULL;
  config_file_status status = _validate_snapshot(data, &users, error);
  if (status != CONFIG_FILE_SUCCESS) return status;

  const char *slash = strrchr(path, '/');
  usize directory_size = slash ? (usize) (slash - path) + 1 : 0;
  // Use a fixed basename so a valid destination at NAME_MAX still works.
  static const char pattern[] = ".socks-config-XXXXXX";
  if (directory_size > SIZE_MAX - sizeof(pattern)) {
    free(users);
    return CONFIG_FILE_INVALID_ARGUMENT;
  }
  char *temporary = new_array(char, directory_size + sizeof(pattern));
  memcpy(temporary, path, directory_size);
  memcpy(temporary + directory_size, pattern, sizeof(pattern));
  // A destination named like a temporary file must never be created early by
  // mkstemp. Choose a different first basename character, including for
  // dotfiles.
  if (path[directory_size] == '.') temporary[directory_size] = '~';

  int number = 0;
  int fd = mkstemp(temporary);
  if (fd < 0) {
    number = errno ? errno : EIO;
  } else {
    number = _write_temporary(fd, data, users);
    if (!number && rename(temporary, path) != 0) number = errno ? errno : EIO;
    if (number) unlink(temporary);
  }
  free(temporary);
  free(users);
  if (number) {
    _save_error(error, NULL, number);
    return CONFIG_FILE_IO_ERROR;
  }
  return CONFIG_FILE_SUCCESS;
}
