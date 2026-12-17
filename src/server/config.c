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
  .dissectors_enabled = CONFIG_DEFAULT_DISSECTORS_ENABLED,
};

static server_config current;
static bool startup_finished;

server_config config_defaults() {
  return defaults;
}

void config_init() {
  current = config_defaults();
  startup_finished = false;
}

server_config config_get() {
  return current;
}

static bool _valid_string(const char *value, usize capacity) {
  return memchr(value, '\0', capacity) != NULL && value[0] != '\0';
}

static bool _valid_address(const char *value) {
  if (!_valid_string(value, CONFIG_ADDRESS_CAPACITY)) return false;

  struct in_addr ipv4;
  struct in6_addr ipv6;
  return inet_pton(AF_INET, value, &ipv4) == 1 ||
         inet_pton(AF_INET6, value, &ipv6) == 1;
}

static bool _valid_buffer_size(usize size) {
  return size >= CONFIG_MIN_BUFFER_SIZE && size <= CONFIG_MAX_BUFFER_SIZE;
}

static bool _valid_timeout(u32 seconds) {
  return seconds >= CONFIG_MIN_TIMEOUT_SECONDS &&
         seconds <= CONFIG_MAX_TIMEOUT_SECONDS;
}

config_status config_validate(const server_config *candidate) {
  if (!candidate) return CONFIG_INVALID_ARGUMENT;

  if (
    !_valid_address(candidate->socks_address) ||
    !_valid_address(candidate->admin_address)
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
    !_valid_buffer_size(candidate->handshake_buffer_size) ||
    !_valid_buffer_size(candidate->relay_buffer_size)
  ) {
    return CONFIG_INVALID_BUFFER_SIZE;
  }
  if (
    !_valid_timeout(candidate->handshake_timeout_seconds) ||
    !_valid_timeout(candidate->connect_timeout_seconds) ||
    !_valid_timeout(candidate->relay_timeout_seconds)
  ) {
    return CONFIG_INVALID_TIMEOUT;
  }
  if (!_valid_string(candidate->log_path, CONFIG_LOG_PATH_CAPACITY)) {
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

void config_finish_startup() {
  startup_finished = true;
}
