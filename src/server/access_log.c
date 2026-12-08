#include <string.h>

#include <server/config.h>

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
