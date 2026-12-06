#include <string.h>

#include "config.h"

static const server_config defaults = {
  .socks_address = CONFIG_DEFAULT_SOCKS_ADDRESS,
  .admin_address = CONFIG_DEFAULT_ADMIN_ADDRESS,
  .socks_port = CONFIG_DEFAULT_SOCKS_PORT,
  .admin_port = CONFIG_DEFAULT_ADMIN_PORT,
  .handshake_buffer_size = CONFIG_DEFAULT_HANDSHAKE_BUFFER_SIZE,
  .relay_buffer_size = CONFIG_DEFAULT_RELAY_BUFFER_SIZE,
  .handshake_timeout_seconds = CONFIG_DEFAULT_HANDSHAKE_TIMEOUT_SECONDS,
  .connect_timeout_seconds = CONFIG_DEFAULT_CONNECT_TIMEOUT_SECONDS,
  .relay_timeout_seconds = CONFIG_DEFAULT_RELAY_TIMEOUT_SECONDS,
  .log_enabled = CONFIG_DEFAULT_LOG_ENABLED,
  .log_path = CONFIG_DEFAULT_LOG_PATH,
};

static server_config current;
static bool startup_finished;

server_config config_defaults(void) {
  return defaults;
}

void config_init(void) {
  current = config_defaults();
  startup_finished = false;
}

server_config config_get(void) {
  return current;
}

static bool valid_string(const char *value, usize capacity) {
  return memchr(value, '\0', capacity) != NULL && value[0] != '\0';
}

static bool valid_address(const char *value) {
  if (!valid_string(value, CONFIG_ADDRESS_CAPACITY)) return false;

  struct in_addr ipv4;
  struct in6_addr ipv6;
  return inet_pton(AF_INET, value, &ipv4) == 1 ||
         inet_pton(AF_INET6, value, &ipv6) == 1;
}

static bool valid_buffer_size(usize size) {
  return size >= CONFIG_MIN_BUFFER_SIZE && size <= CONFIG_MAX_BUFFER_SIZE;
}

static bool valid_timeout(u32 seconds) {
  return seconds >= CONFIG_MIN_TIMEOUT_SECONDS &&
         seconds <= CONFIG_MAX_TIMEOUT_SECONDS;
}

config_status config_validate(const server_config *candidate) {
  if (!candidate) return CONFIG_INVALID_ARGUMENT;

  if (
    !valid_address(candidate->socks_address) ||
    !valid_address(candidate->admin_address)
  ) {
    return CONFIG_INVALID_ADDRESS;
  }
  if (
    candidate->socks_port < CONFIG_MIN_PORT ||
    candidate->socks_port > CONFIG_MAX_PORT ||
    candidate->admin_port < CONFIG_MIN_PORT ||
    candidate->admin_port > CONFIG_MAX_PORT
  ) {
    return CONFIG_INVALID_PORT;
  }
  if (
    !valid_buffer_size(candidate->handshake_buffer_size) ||
    !valid_buffer_size(candidate->relay_buffer_size)
  ) {
    return CONFIG_INVALID_BUFFER_SIZE;
  }
  if (
    !valid_timeout(candidate->handshake_timeout_seconds) ||
    !valid_timeout(candidate->connect_timeout_seconds) ||
    !valid_timeout(candidate->relay_timeout_seconds)
  ) {
    return CONFIG_INVALID_TIMEOUT;
  }
  if (!valid_string(candidate->log_path, CONFIG_LOG_PATH_CAPACITY)) {
    return CONFIG_INVALID_LOG_PATH;
  }

  return CONFIG_SUCCESS;
}

config_status config_update(const server_config *candidate) {
  config_status status = config_validate(candidate);
  if (status != CONFIG_SUCCESS) return status;

  if (
    startup_finished &&
    (strcmp(candidate->socks_address, current.socks_address) != 0 ||
     strcmp(candidate->admin_address, current.admin_address) != 0 ||
     candidate->socks_port != current.socks_port ||
     candidate->admin_port != current.admin_port)
  ) {
    return CONFIG_STARTUP_ONLY;
  }

  current = *candidate;
  return CONFIG_SUCCESS;
}

void config_finish_startup(void) {
  startup_finished = true;
}

auth_result config_add_user(const char *username, const char *password) {
  return auth_add_user(username, password);
}

auth_result
config_update_user_password(const char *username, const char *password) {
  return auth_update_password(username, password);
}

auth_result config_delete_user(const char *username) {
  return auth_delete_user(username);
}

auth_users_snapshot config_get_users(void) {
  return auth_get_users();
}

void config_free_users_snapshot(auth_users_snapshot *snapshot) {
  auth_free_users_snapshot(snapshot);
}
