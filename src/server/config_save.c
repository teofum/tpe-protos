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

static void _save_error(config_file_error *error, int number) {
  if (!error) return;
  *error = (config_file_error){.system_errno = number};
}

static config_file_status _validate_snapshot(const config_file_data *data) {
  if (
    !data || (data->users.count > 0 && !data->users.users) ||
    data->users.count > SIZE_MAX / sizeof(auth_user)
  ) {
    return CONFIG_FILE_INVALID_ARGUMENT;
  }
  for (usize i = 0; i < data->users.count; i++) {
    if (!auth_role_is_valid(data->users.users[i].data.role)) {
      return CONFIG_FILE_INVALID_VALUE;
    }
  }
  if (config_validate(&data->settings) != CONFIG_SUCCESS) {
    return CONFIG_FILE_INVALID_VALUE;
  }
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

static bool _write_snapshot(FILE *file, const config_file_data *data) {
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
    const auth_user *user = &data->users.users[i];
    if (
      fputs("user=", file) == EOF ||
      !_write_escaped(file, user->username, true) || fputc(':', file) == EOF ||
      !_write_escaped(file, user->data.password, true) ||
      fputc(':', file) == EOF ||
      fputs(auth_role_name(user->data.role), file) == EOF ||
      fputc('\n', file) == EOF
    )
      return false;
  }
  return true;
}

// Always closes fd, transferring ownership to the stream if fdopen succeeds.
static int _write_temporary(int fd, const config_file_data *data) {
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
  if (!_write_snapshot(file, data)) number = errno ? errno : EIO;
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
  _save_error(error, 0);
  if (!path || *path == '\0') return CONFIG_FILE_INVALID_ARGUMENT;
  config_file_status status = _validate_snapshot(data);
  if (status != CONFIG_FILE_SUCCESS) return status;

  const char *slash = strrchr(path, '/');
  usize directory_size = slash ? (usize) (slash - path) + 1 : 0;
  // Use a fixed basename so a valid destination at NAME_MAX still works.
  static const char pattern[] = ".socks-config-XXXXXX";
  if (directory_size > SIZE_MAX - sizeof(pattern)) {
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
    number = _write_temporary(fd, data);
    if (!number && rename(temporary, path) != 0) number = errno ? errno : EIO;
    if (number) unlink(temporary);
  }
  free(temporary);
  if (number) {
    _save_error(error, number);
    return CONFIG_FILE_IO_ERROR;
  }
  return CONFIG_FILE_SUCCESS;
}
