#include <string.h>
#include <time.h>

#include <server/config.h>

#define MS_PER_SECOND 1000ull
#define NS_PER_MS 1000000ull

#include "access_log.h"

static log_store *store;
static char open_path[CONFIG_LOG_PATH_CAPACITY];

static void _close_store() {
  log_store_close(store);
  store = NULL;
}

static log_store_status _open_store_for(const server_config *cfg) {
  if (store && strcmp(open_path, cfg->log_path) == 0) return LOG_STORE_OK;

  _close_store();
  log_store_status status;
  store = log_store_open(cfg->log_path, &status);
  if (store) memcpy(open_path, cfg->log_path, sizeof open_path);
  return status;
}

log_store_status access_log_init() {
  store = NULL;
  server_config cfg = config_get();
  return cfg.log_enabled ? _open_store_for(&cfg) : LOG_STORE_OK;
}

log_store_status access_log_append(log_record *rec) {
  server_config cfg = config_get();
  if (!cfg.log_enabled) return LOG_STORE_OK;

  log_store_status status = _open_store_for(&cfg);
  if (status != LOG_STORE_OK) return status;
  return log_store_append(store, rec);
}

log_store_status access_log_flush() {
  return store ? log_store_flush(store) : LOG_STORE_OK;
}

void access_log_shutdown() {
  _close_store();
}

static u64 _wall_clock_ms() {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return (u64) ts.tv_sec * MS_PER_SECOND + (u64) ts.tv_nsec / NS_PER_MS;
}

static log_auth_result _to_log_auth_result(auth_result result) {
  switch (result) {
  case AUTH_SUCCESS:
    return LOG_AUTH_OK;
  case AUTH_USER_NOT_FOUND:
    return LOG_AUTH_UNKNOWN_USER;
  case AUTH_PASSWD_INCORRECT:
    return LOG_AUTH_BAD_PASSWORD;
  default:
    return LOG_AUTH_INVALID_CREDENTIAL;
  }
}

log_store_status access_log_auth(const socks_access_info *access) {
  log_record rec;
  log_record_build_auth(
    &rec,
    access->session_id,
    _wall_clock_ms(),
    &access->client,
    access->username,
    _to_log_auth_result(access->auth_result)
  );
  return access_log_append(&rec);
}

static log_target _requested_target(const socks_access_info *access) {
  if (access->requested_addr.type == S5ADDR_DNAME)
    return log_target_from_fqdn(access->requested_fqdn, access->requested_port);
  return log_target_from_address(&access->requested_addr);
}

log_store_status access_log_connect(
  const socks_access_info *access,
  const socks_address *connected,
  socks_status status
) {
  log_target target = _requested_target(access);
  log_record rec;
  log_record_build_connect(
    &rec,
    access->session_id,
    _wall_clock_ms(),
    &access->client,
    access->username,
    &target,
    connected,
    status
  );
  return access_log_append(&rec);
}

log_store_status access_log_pop3_cred(
  const socks_access_info *access,
  const char *username,
  const char *password
) {
  log_target target = _requested_target(access);
  log_record rec;
  log_record_build_pop3_cred(
    &rec,
    access->session_id,
    _wall_clock_ms(),
    &access->client,
    &target,
    username,
    password
  );
  return access_log_append(&rec);
}

log_store_status access_log_close(
  const socks_access_info *access,
  log_close_reason reason,
  u64 duration_ms
) {
  log_target target = _requested_target(access);
  log_transfer transfer = {
    .bytes_client_to_remote = access->bytes_client_to_remote,
    .bytes_remote_to_client = access->bytes_remote_to_client,
    .duration_ms = duration_ms,
  };
  log_record rec;
  log_record_build_close(
    &rec,
    access->session_id,
    _wall_clock_ms(),
    &access->client,
    access->username,
    &target,
    access->last_state,
    reason,
    &transfer
  );
  return access_log_append(&rec);
}
