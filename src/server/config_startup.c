#include <stdlib.h>
#include <string.h>

#include <server/auth_store.h>
#include <shared/mem.h>

#include "config_startup.h"

static void _apply_overrides(
  server_config *settings,
  const config_startup_overrides *overrides
) {
  u32 fields = overrides->fields;
  const server_config *values = &overrides->values;
  if (fields & CONFIG_OVERRIDE_SOCKS_ADDRESS) {
    memcpy(
      settings->socks_address,
      values->socks_address,
      sizeof(settings->socks_address)
    );
  }
  if (fields & CONFIG_OVERRIDE_ADMIN_ADDRESS) {
    memcpy(
      settings->admin_address,
      values->admin_address,
      sizeof(settings->admin_address)
    );
  }
  if (fields & CONFIG_OVERRIDE_SOCKS_PORT)
    settings->socks_port = values->socks_port;
  if (fields & CONFIG_OVERRIDE_ADMIN_PORT)
    settings->admin_port = values->admin_port;
  if (fields & CONFIG_OVERRIDE_HANDSHAKE_BUFFER_SIZE) {
    settings->handshake_buffer_size = values->handshake_buffer_size;
  }
  if (fields & CONFIG_OVERRIDE_RELAY_BUFFER_SIZE) {
    settings->relay_buffer_size = values->relay_buffer_size;
  }
  if (fields & CONFIG_OVERRIDE_HANDSHAKE_TIMEOUT_SECONDS) {
    settings->handshake_timeout_seconds = values->handshake_timeout_seconds;
  }
  if (fields & CONFIG_OVERRIDE_CONNECT_TIMEOUT_SECONDS) {
    settings->connect_timeout_seconds = values->connect_timeout_seconds;
  }
  if (fields & CONFIG_OVERRIDE_RELAY_TIMEOUT_SECONDS) {
    settings->relay_timeout_seconds = values->relay_timeout_seconds;
  }
  if (fields & CONFIG_OVERRIDE_LOG_ENABLED)
    settings->log_enabled = values->log_enabled;
  if (fields & CONFIG_OVERRIDE_LOG_PATH) {
    memcpy(settings->log_path, values->log_path, sizeof(settings->log_path));
  }
  if (fields & CONFIG_OVERRIDE_DISSECTORS)
    settings->dissectors_enabled = values->dissectors_enabled;
}

typedef struct {
  const auth_user *user;
  usize index;
} indexed_user;

static int _compare_indexed_users(const void *a, const void *b) {
  const indexed_user *first = a;
  const indexed_user *second = b;
  int order = strcmp(first->user->username, second->user->username);
  if (order) return order;
  return (first->index > second->index) - (first->index < second->index);
}

static bool _valid_credential(const char *text, usize capacity) {
  return text[0] != '\0' && memchr(text, '\0', capacity) != NULL;
}

static config_startup_status _merge_users(
  auth_users_snapshot *file_users,
  const config_startup_overrides *overrides,
  config_startup_error *error
) {
  usize count = overrides->user_count;
  if (count == 0) return CONFIG_STARTUP_SUCCESS;
  if (count > SIZE_MAX / sizeof(auth_user) - file_users->count) {
    return CONFIG_STARTUP_INVALID_ARGUMENT;
  }

  indexed_user *cli = new_array(indexed_user, count);
  for (usize i = 0; i < count; i++) {
    const auth_user *user = &overrides->users[i];
    if (
      !_valid_credential(user->username, sizeof(user->username)) ||
      !_valid_credential(user->data.password, sizeof(user->data.password)) ||
      !auth_role_is_valid(user->data.role)
    ) {
      if (error) *error = (config_startup_error){.user_index = i + 1};
      free(cli);
      return CONFIG_STARTUP_INVALID_USER;
    }
    cli[i] = (indexed_user){.user = user, .index = i};
  }
  qsort(cli, count, sizeof(*cli), _compare_indexed_users);
  usize duplicate_index = 0;
  for (usize i = 1; i < count; i++) {
    if (strcmp(cli[i - 1].user->username, cli[i].user->username) == 0) {
      usize index = cli[i].index + 1;
      if (duplicate_index == 0 || index < duplicate_index)
        duplicate_index = index;
    }
  }
  if (duplicate_index) {
    if (error) *error = (config_startup_error){.user_index = duplicate_index};
    free(cli);
    return CONFIG_STARTUP_DUPLICATE_USER;
  }

  auth_user *merged = new_array(auth_user, file_users->count + count);
  usize file_index = 0, cli_index = 0, merged_count = 0;
  while (file_index < file_users->count || cli_index < count) {
    if (cli_index == count) {
      merged[merged_count++] = file_users->users[file_index++];
    } else if (file_index == file_users->count) {
      merged[merged_count++] = *cli[cli_index++].user;
    } else {
      int order = strcmp(
        file_users->users[file_index].username,
        cli[cli_index].user->username
      );
      if (order == 0) {
        if (error) {
          *error =
            (config_startup_error){.user_index = cli[cli_index].index + 1};
        }
        free(merged);
        free(cli);
        return CONFIG_STARTUP_DUPLICATE_USER;
      }
      if (order < 0) {
        merged[merged_count++] = file_users->users[file_index++];
      } else {
        merged[merged_count++] = *cli[cli_index++].user;
      }
    }
  }
  free(cli);
  auth_free_users_snapshot(file_users);
  *file_users = (auth_users_snapshot){.count = merged_count, .users = merged};
  return CONFIG_STARTUP_SUCCESS;
}

config_startup_status config_startup_build(
  const config_startup_options *options,
  config_file_data *out,
  config_startup_error *error
) {
  if (error) *error = (config_startup_error){0};
  if (
    !options || !out ||
    (options->overrides.fields & ~(u32) CONFIG_OVERRIDE_ALL) ||
    (options->overrides.user_count > 0 && !options->overrides.users) ||
    options->overrides.user_count > SIZE_MAX / sizeof(auth_user)
  ) {
    return CONFIG_STARTUP_INVALID_ARGUMENT;
  }
  config_file_data candidate = {.settings = config_defaults()};
  if (options->file_path) {
    config_file_error file_error;
    config_file_status file_status = config_load_file(
      options->file_path,
      &candidate.settings,
      &candidate,
      &file_error
    );
    if (file_status != CONFIG_FILE_SUCCESS) {
      if (error) {
        *error = (config_startup_error){
          .file = {.status = file_status, .details = file_error}
        };
      }
      config_file_free(&candidate);
      return CONFIG_STARTUP_FILE_ERROR;
    }
  }

  _apply_overrides(&candidate.settings, &options->overrides);
  config_status validation = config_validate(&candidate.settings);
  if (validation != CONFIG_SUCCESS) {
    if (error) *error = (config_startup_error){.override_status = validation};
    config_file_free(&candidate);
    return CONFIG_STARTUP_INVALID_OVERRIDE;
  }
  config_startup_status status =
    _merge_users(&candidate.users, &options->overrides, error);
  if (status != CONFIG_STARTUP_SUCCESS) {
    config_file_free(&candidate);
    return status;
  }
  config_file_free(out);
  *out = candidate;
  return CONFIG_STARTUP_SUCCESS;
}

config_startup_status config_startup_initialize(
  const config_startup_options *options,
  config_startup_error *error
) {
  config_file_data candidate = {0};
  config_startup_status status =
    config_startup_build(options, &candidate, error);
  if (status != CONFIG_STARTUP_SUCCESS) return status;

  // The builder guarantees valid settings and unique, valid users. A failure
  // here is an internal invariant violation, not an invalid input file.
  if (config_update(&candidate.settings) != CONFIG_SUCCESS) abort();
  for (usize i = 0; i < candidate.users.count; i++) {
    const auth_user *user = &candidate.users.users[i];
    if (
      auth_add_user(user->username, user->data.password, user->data.role) !=
      AUTH_SUCCESS
    )
      abort();
  }
  config_file_free(&candidate);
  return CONFIG_STARTUP_SUCCESS;
}

const char *config_startup_status_message(config_startup_status status) {
  switch (status) {
  case CONFIG_STARTUP_SUCCESS:
    return "success";
  case CONFIG_STARTUP_INVALID_ARGUMENT:
    return "invalid startup configuration argument";
  case CONFIG_STARTUP_FILE_ERROR:
    return "could not load startup configuration file";
  case CONFIG_STARTUP_INVALID_OVERRIDE:
    return "invalid explicit configuration override";
  case CONFIG_STARTUP_INVALID_USER:
    return "invalid command-line user credentials";
  case CONFIG_STARTUP_DUPLICATE_USER:
    return "duplicate command-line username";
  default:
    return "unknown startup configuration error";
  }
}
