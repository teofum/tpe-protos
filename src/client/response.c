#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <client/state.h>
#include <client_shared/client.h>
#include <client_shared/response.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>
#include <shared/circular_buffer.h>
#include <shared/mem.h>
#include <shared/utils.h>

#include "response.h"

// Index of username in the list, or the list size if it isn't there.
static usize _find_user(cs_users *users, const char *username) {
  usize n = da_size(&users->records);
  for (usize i = 0; i < n; i++) {
    cs_user *user = da_get(&users->records, i);
    if (strcmp(user->username, username) == 0) return i;
  }
  return n;
}

typedef bool (*response_handler)(client_response *, client *, cs_client *);

/* -- Response handlers ----------------------------------------------------- */

static bool _handle_stats(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  cs_stats_data new_data;
  if (!res_decode_stats(res, &new_data)) return false;

  // Calculate deltas for history
  cs_stats_data *prev_data = &cs->stats.data;
  u64 delta_c2r = new_data.relayed_bytes_c2r - prev_data->relayed_bytes_c2r;
  u64 delta_r2c = new_data.relayed_bytes_r2c - prev_data->relayed_bytes_r2c;

  // Adjust for elapsed time to get actual bytes/second
  u64 interval = timer_get_interval(&cs->stats.timer);
  cs_stats_history history_item = {
    .c2r = delta_c2r * 1000 / interval,
    .r2c = delta_r2c * 1000 / interval,
  };

  // Zero out first item, delta is meaningless without previous value to compare
  if (cb_empty(&cs->stats.history)) history_item = (cs_stats_history){0};
  cb_append(&cs->stats.history, &history_item);

  // Set data
  *prev_data = new_data;
  return true;
}

static void _config_set_string(cs_config *config, const char *value) {
  if (!config->log_path.buf) {
    config->log_path.cap = ADMIN_CONFIG_STRING_MAX;
    config->log_path.buf = safe_calloc(1, config->log_path.cap + 1);
  }

  usize len = strlen(value);
  if (len > config->log_path.cap) len = config->log_path.cap;
  memcpy(config->log_path.buf, value, len);
  config->log_path.buf[len] = '\0';
  config->log_path.len = len;
  config->log_path.cur = 0;
}

static void
_config_apply_value(cs_config *config, const admin_config_value *value) {
  switch (value->key) {
  case AC_HANDSHAKE_BUFFER_SIZE:
    config->handshake_buffer_size.val = value->value.number;
    break;
  case AC_RELAY_BUFFER_SIZE:
    config->relay_buffer_size.val = value->value.number;
    break;
  case AC_HANDSHAKE_TIMEOUT_SECONDS:
    config->handshake_timeout_seconds.val = value->value.number;
    break;
  case AC_CONNECT_TIMEOUT_SECONDS:
    config->connect_timeout_seconds.val = value->value.number;
    break;
  case AC_RELAY_TIMEOUT_SECONDS:
    config->relay_timeout_seconds.val = value->value.number;
    break;
  case AC_LOG_ENABLED:
    config->log_enabled = value->value.boolean;
    break;
  case AC_LOG_PATH:
    _config_set_string(config, value->value.string);
    break;
  }
}

static bool
_handle_get_config(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  admin_config_value value;
  if (!res_decode_get_config(res, &value)) return false;
  _config_apply_value(&cs->config, &value);
  return true;
}

static bool
_handle_get_config_batch(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT];
  if (!res_decode_get_config_batch(res, values)) return false;
  for_range(i, 0, ADMIN_CONFIG_KEY_COUNT)
    _config_apply_value(&cs->config, &values[i]);
  cs->config.config_fetched = true;
  return true;
}

static bool
_handle_set_config(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (!res_decode_set_config(res)) return false;
  cs->config.config_fetched = false;
  cs->config.config_set_acknowledged = true;
  return true;
}

static bool
_handle_set_config_batch(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (!res_decode_set_config_batch(res)) return false;
  cs->config.config_fetched = false;
  cs->config.config_set_acknowledged = true;
  return true;
}

static bool
_handle_list_users(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  cs_users parsed = {0};
  if (!res_decode_list_users(res, &parsed)) return false;

  da_free(&cs->users.records);
  cs->users.records = parsed.records;
  cs->users.has_list = true;
  return true;
}

// Apply a CREATE/GRANT/PASSWD/DELETE change to the local user list.
static bool
_handle_user_change(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  cs_user changed;
  if (!res_decode_user_change(res, &changed)) return false;

  cs_users *users = &cs->users;
  users->change_acknowledged = true;
  if (!users->has_list) return true; // Nothing to update yet

  usize i = _find_user(users, changed.username);
  cs_user *existing = da_get(&users->records, i); // NULL if not found
  switch (res->method) {
  case AM_CREATE_USER:
    if (existing == NULL) da_push(&users->records, &changed);
    break;
  case AM_GRANT_USER:
    if (existing != NULL) existing->role = changed.role;
    break;
  case AM_DELETE_USER:
    da_remove(&users->records, i); // No-op if not found
    break;
  default: // PASSWD: passwords are not kept on the client
    break;
  }
  return true;
}

static bool _handle_sessions(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  cs_sessions parsed;
  if (!res_decode_sessions(res, &parsed)) return false;
  cs->sessions = parsed;
  return true;
}

static bool
_handle_kill_session(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  u64 session_id;
  if (!res_decode_kill_session(res, &session_id)) return false;

  for (usize i = 0; i < cs->sessions.n_records; i++) {
    if (cs->sessions.records[i].session_id == session_id) {
      cs->sessions.records[i].state = SS_KILLED;
      break;
    }
  }
  return true;
}

static void _apply_logs_page(
  cs_logs *logs,
  cs_logs_fill_mode fill_mode,
  const cs_log_record *records,
  usize count
) {
  switch (fill_mode) {
  case CS_LOGS_FILL_REPLACE:
    logs->n_records = min(count, (usize) LOGS_MAX);
    for (usize i = 0; i < logs->n_records; i++) {
      logs->records[i] = records[count - 1 - i];
    }
    break;
  case CS_LOGS_FILL_PREPEND: {
    usize new_count = min(count, (usize) LOGS_MAX);
    const cs_log_record *newest_new = records + (count - new_count);
    usize old_keep = min(logs->n_records, (usize) LOGS_MAX - new_count);
    if (old_keep > 0) {
      memmove(
        logs->records + new_count,
        logs->records,
        old_keep * sizeof *logs->records
      );
    }
    for (usize i = 0; i < new_count; i++) {
      logs->records[i] = newest_new[new_count - 1 - i];
    }
    logs->n_records = new_count + old_keep;
    break;
  }
  case CS_LOGS_FILL_APPEND: {
    usize space = LOGS_MAX - logs->n_records;
    usize take = min(count, space);
    for (usize i = 0; i < take; i++) {
      logs->records[logs->n_records + i] = records[count - 1 - i];
    }
    logs->n_records += take;
    break;
  }
  }
}

static cs_logs *_pending_logs(cs_client *cs) {
  switch (cs->logs_pending) {
  case CS_LOGS_CTX_LIVE:
    return &cs->live_logs;
  case CS_LOGS_CTX_QUERY:
    return &cs->query_logs;
  default:
    return NULL;
  }
}

static bool _handle_logs(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  cs_logs *logs = _pending_logs(cs);
  if (!logs) return false;

  cs_logs_fill_mode fill_mode = cs->logs_pending_fill_mode;
  u32 pending_generation = cs->logs_pending_generation;
  logs->poll_pending = false;
  cs->logs_pending = CS_LOGS_CTX_NONE;

  cs_log_record parsed[LOGS_MAX];
  usize parsed_count = 0;
  u64 next_cursor = 0;
  bool reached_end = false;
  if (
    !res_decode_logs(
      res,
      parsed,
      &parsed_count,
      &next_cursor,
      &reached_end
    )
  )
    return false;

  if (pending_generation != logs->generation) return true;

  logs->fill_mode = fill_mode;
  _apply_logs_page(logs, fill_mode, parsed, parsed_count);
  logs->cursor = next_cursor;
  logs->reached_end = reached_end;
  logs->loaded = true;
  return true;
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
  [AM_LOGS] = _handle_logs,
  [AM_GET_CONFIG] = _handle_get_config,
  [AM_GET_CONFIG_BATCH] = _handle_get_config_batch,
  [AM_SET_CONFIG] = _handle_set_config,
  [AM_SET_CONFIG_BATCH] = _handle_set_config_batch,
  [AM_LIST_USERS] = _handle_list_users,
  [AM_CREATE_USER] = _handle_user_change,
  [AM_PASSWD_USER] = _handle_user_change,
  [AM_GRANT_USER] = _handle_user_change,
  [AM_DELETE_USER] = _handle_user_change,
  [AM_LIST_SESSION] = _handle_sessions,
  [AM_KILL_SESSION] = _handle_kill_session,
  // TODO other methods go here...
};

/* -- Error handler --------------------------------------------------------- */

void _handle_error_response(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (res->method == AM_LOGS) {
    cs_logs *logs = _pending_logs(cs);
    if (logs) logs->poll_pending = false;
    cs->logs_pending = CS_LOGS_CTX_NONE;
  }
  const char *status_name = res->status <= AR_BAD_REQUEST
                              ? admin_status_name[res->status]
                              : "unknown status";
  if (cs->error) free(cs->error);
  cs->error = NULL;
  assert(
    asprintf(&cs->error, "Error response from server: %s", status_name) != -1
  );
}

/* -- Public API ------------------------------------------------------------ */

bool res_handle_responses(client *cli, cs_client *cs) {
  client_response res = {0};
  while (cl_pop_response(cli, &res)) {
    if (res.status != AR_SUCCESS) {
      _handle_error_response(&res, cli, cs);
      if (res.data) free(res.data);
      memset(&res, 0, sizeof(client_response));
      return false;
    }

    response_handler handler = _dispatch[res.method];
    if (!handler) {
      if (cs->error) free(cs->error);
      cs->error = strdup("Unhandled response from server");
      if (res.data) free(res.data);
      memset(&res, 0, sizeof(client_response));
      return false;
    }
    bool ret = handler(&res, cli, cs);

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
    if (!ret) {
      if (!cs->error) cs->error = safe_strdup("Malformed response from server");
      return false;
    }
  }

  return true;
}
