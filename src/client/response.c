#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>
#include <shared/circular_buffer.h>
#include <shared/mem.h>
#include <shared/utils.h>

#include "response.h"

static bool
_res_get_config(const client_response *res, admin_config_value *out) {
  return res && res->method == AM_GET_CONFIG && res->status == AR_SUCCESS &&
         admin_config_decode(res->data, res->dlen, out);
}

static bool _res_set_config(const client_response *res) {
  return res && res->method == AM_SET_CONFIG && res->status == AR_SUCCESS &&
         res->dlen == 0 && res->data == NULL;
}

static bool _res_set_config_batch(const client_response *res) {
  return res && res->method == AM_SET_CONFIG_BATCH &&
         res->status == AR_SUCCESS && res->dlen == 0 && res->data == NULL;
}

static bool _res_get_config_batch(
  const client_response *res,
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT]
) {
  if (
    !res || res->method != AM_GET_CONFIG_BATCH || res->status != AR_SUCCESS ||
    !res->data || res->dlen < 1 || res->data[0] != ADMIN_CONFIG_KEY_COUNT
  )
    return false;

  usize offset = 1;
  for (usize i = 0; i < ADMIN_CONFIG_KEY_COUNT; i++) {
    usize entry_len;
    if (
      !admin_config_decode_prefix(
        res->data + offset,
        res->dlen - offset,
        &values[i],
        &entry_len
      ) ||
      values[i].key != ADMIN_CONFIG_FIRST_KEY + i
    )
      return false;
    offset += entry_len;
  }
  return offset == res->dlen;
}

// Parse ULEN | UNAME, plus ROLE when with_role, starting at *offset. Names
// use
// the AUTH REQUEST rules: 1-255 bytes without NUL.
static bool _parse_user(
  const client_response *res,
  usize *offset,
  cs_user *out,
  bool with_role
) {
  if (*offset >= res->dlen) return false;
  u8 length = res->data[(*offset)++];
  if (length == 0 || length > res->dlen - *offset) return false;
  if (memchr(res->data + *offset, '\0', length)) return false;
  memcpy(out->username, res->data + *offset, length);
  out->username[length] = '\0';
  *offset += length;
  if (!with_role) return true;
  if (*offset >= res->dlen) return false;
  out->role = res->data[(*offset)++];
  return auth_role_is_valid(out->role);
}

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
  bool dlen_valid = res->dlen == (5 + N_SOCKS_STATUSES + 3) * sizeof(u64);
  if (!dlen_valid) return false; // TODO maybe handle error

  cs_stats_data new_data = {0};
  u64 *res_u64 = (u64 *) res->data;

  // Deserialize
  new_data.total_sessions = ntohll(res_u64[0]);
  new_data.current_sessions = ntohll(res_u64[1]);
  new_data.max_sessions = ntohll(res_u64[2]);
  new_data.relayed_bytes_c2r = ntohll(res_u64[3]);
  new_data.relayed_bytes_r2c = ntohll(res_u64[4]);
  for_range(i, 0, N_SOCKS_STATUSES) {
    new_data.replies_by_status[i] = ntohll(res_u64[5 + i]);
  }
  new_data.aborted_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 0]);
  new_data.no_method_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 1]);
  new_data.auth_fail_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 2]);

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
  if (!_res_get_config(res, &value)) return false;
  _config_apply_value(&cs->config, &value);
  return true;
}

static bool
_handle_get_config_batch(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT];
  if (!_res_get_config_batch(res, values)) return false;
  for_range(i, 0, ADMIN_CONFIG_KEY_COUNT)
    _config_apply_value(&cs->config, &values[i]);
  cs->config.config_fetched = true;
  return true;
}

static bool
_handle_set_config(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (!_res_set_config(res)) return false;
  cs->config.config_fetched = false;
  cs->config.config_set_acknowledged = true;
  return true;
}

static bool
_handle_set_config_batch(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (!_res_set_config_batch(res)) return false;
  cs->config.config_fetched = false;
  cs->config.config_set_acknowledged = true;
  return true;
}

static bool
_handle_list_users(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (!res->data || res->dlen < sizeof(u32)) return false;

  u32 network_count;
  memcpy(&network_count, res->data, sizeof network_count);
  usize count = ntohl(network_count);
  // Each entry takes at least 3 bytes: ULEN, one name byte and ROLE.
  if (count > (res->dlen - sizeof(u32)) / 3) return false;

  // Parse into a new array, so a malformed response leaves the list untouched.
  typeof(cs->users.records) parsed;
  da_init(&parsed);
  da_reserve(&parsed, count);
  usize offset = sizeof(u32);
  for (usize i = 0; i < count; i++) {
    cs_user user = {0};
    if (!_parse_user(res, &offset, &user, true)) {
      da_free(&parsed);
      return false;
    }
    da_push(&parsed, &user);
  }
  if (offset != res->dlen) {
    da_free(&parsed);
    return false;
  }

  da_free(&cs->users.records);
  cs->users.records = parsed;
  cs->users.has_list = true;
  return true;
}

// CREATE and GRANT echo ULEN | UNAME | ROLE; PASSWD and DELETE echo ULEN |
// UNAME. Apply the change to the local list instead of fetching it again.
static bool
_handle_user_change(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  bool with_role =
    res->method == AM_CREATE_USER || res->method == AM_GRANT_USER;
  cs_user changed = {0};
  usize offset = 0;
  if (
    !res->data || !_parse_user(res, &offset, &changed, with_role) ||
    offset != res->dlen
  )
    return false;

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

#define SESSION_LIST_HEADER_SIZE (1u + sizeof(u64))
#define SESSION_RECORD_SIZE 800u

static bool _parse_session_state(u8 raw, cs_session_state *state) {
  switch (raw) {
  case SS_HANDSHAKE:
  case SS_AUTH:
  case SS_REQUEST:
  case SS_RESOLVING:
  case SS_CONNECTING:
  case SS_REPLY:
  case SS_RELAY:
  case SS_CLOSING:
    *state = (cs_session_state) raw;
    return true;
  default:
    return false;
  }
}

static bool _parse_session_address(
  const u8 **cursor,
  const u8 *end,
  socks_address_type *out_atype,
  char *out_addr,
  char *out_fqdn,
  u16 *out_port
) {
  const u8 *p = *cursor;
  if (p >= end) return false;

  u8 raw_atype = *p++;
  switch (raw_atype) {
  case S5ADDR_IPV4:
    if ((usize) (end - p) < 4) return false;
    if (!inet_ntop(AF_INET, p, out_addr, SOCKS_FQDN_CAPACITY)) return false;
    p += 4;
    *out_atype = S5ADDR_IPV4;
    break;
  case S5ADDR_IPV6:
    if ((usize) (end - p) < 16) return false;
    if (!inet_ntop(AF_INET6, p, out_addr, SOCKS_FQDN_CAPACITY)) return false;
    p += 16;
    *out_atype = S5ADDR_IPV6;
    break;
  case S5ADDR_DNAME: {
    if (p >= end) return false;
    u8 len = *p++;
    if ((usize) (end - p) < len) return false;
    memcpy(out_fqdn, p, len);
    out_fqdn[len] = '\0';
    p += len;
    *out_atype = S5ADDR_DNAME;
    break;
  }
  default:
    return false;
  }

  if ((usize) (end - p) < sizeof(u16)) return false;
  u16 port_net;
  memcpy(&port_net, p, sizeof port_net);
  *out_port = ntohs(port_net);
  p += sizeof port_net;

  *cursor = p;
  return true;
}

static bool _parse_session_record(const u8 *data, cs_session_record *record) {
  memset(record, 0, sizeof *record);
  const u8 *p = data;
  const u8 *end = data + SESSION_RECORD_SIZE;

  u64 id_net;
  memcpy(&id_net, p, sizeof id_net);
  record->session_id = ntohll(id_net);
  p += sizeof id_net;

  if (p >= end || !_parse_session_state(*p++, &record->state)) return false;
  if (!_parse_session_address(
        &p,
        end,
        &record->client_atype,
        record->client_addr,
        record->client_fqdn,
        &record->client_port
      ))
    return false;
  if (!_parse_session_address(
        &p,
        end,
        &record->remote_atype,
        record->remote_addr,
        record->remote_fqdn,
        &record->remote_port
      ))
    return false;

  if (p >= end) return false;
  u8 ulen = *p++;
  if ((usize) (end - p) < ulen) return false;
  memcpy(record->uname, p, ulen);
  record->uname[ulen] = '\0';
  p += ulen;

  for (; p < end; p++) {
    if (*p != 0) return false;
  }
  return true;
}

static bool _handle_sessions(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (!res->data || res->dlen < SESSION_LIST_HEADER_SIZE) return false;

  const u8 *data = res->data;
  u8 psize = data[0];
  if (psize > SESSIONS_MAX) return false;
  if (
    res->dlen != SESSION_LIST_HEADER_SIZE + (usize) psize * SESSION_RECORD_SIZE
  )
    return false;

  cs_sessions parsed = {0};
  u64 cursor_net;
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  parsed.cursor = ntohll(cursor_net);
  parsed.n_records = psize;

  for (usize i = 0; i < psize; i++) {
    const u8 *record_data =
      data + SESSION_LIST_HEADER_SIZE + i * SESSION_RECORD_SIZE;
    if (!_parse_session_record(record_data, &parsed.records[i])) return false;
  }

  cs->sessions = parsed;
  return true;
}

static bool
_handle_kill_session(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (res->data == NULL || res->dlen != sizeof(u64)) return false;

  u64 id_net;
  memcpy(&id_net, res->data, sizeof id_net);
  u64 session_id = ntohll(id_net);
  if (session_id == 0) return false;

  for (usize i = 0; i < cs->sessions.n_records; i++) {
    if (cs->sessions.records[i].session_id == session_id) {
      cs->sessions.records[i].state = SS_KILLED;
      break;
    }
  }
  return true;
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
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
  (void) cs;
  const char *status_name = res->status <= AR_BAD_REQUEST
                              ? admin_status_name[res->status]
                              : "unknown status";
  assert(
    asprintf(&cs->error, "Error response from server: %s", status_name) != -1
  );
  if (res->data) free(res->data);
  memset(res, 0, sizeof(client_response));
}

/* -- Public API ------------------------------------------------------------ */

bool res_handle_responses(client *cli, cs_client *cs) {
  client_response res = {0};
  while (cl_pop_response(cli, &res)) {
    if (res.status != AR_SUCCESS) {
      _handle_error_response(&res, cli, cs);
      return false;
    }

    response_handler handler = _dispatch[res.method];
    if (!handler) {
      cs->error = strdup("Unhandled response from server");
      if (res.data) free(res.data);
      memset(&res, 0, sizeof(client_response));
      return false;
    }
    bool ret = handler(&res, cli, cs);

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
    if (!ret) return false;
  }

  return true;
}
