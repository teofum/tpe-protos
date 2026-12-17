#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>
#include <shared/mem.h>
#include <shared/utils.h>

#include "request.h"

#define REQUEST_HEADER_SIZE 5
#define SESSIONS_REQUEST_SIZE (1u + sizeof(u64))
#define LOGS_FIXED_REQUEST_SIZE (8u + 8u + 1u + 4u + 8u + 8u + 2u + 1u)

static u8 *_req_init(client_request *req, admin_method method, u32 dlen) {
  req->len = dlen + REQUEST_HEADER_SIZE;
  req->data = safe_calloc(1, req->len);

  u8 m = method;
  req->data[0] = m;

  dlen = htonl(dlen);
  memcpy(req->data + 1, &dlen, sizeof(u32));

  return req->data + REQUEST_HEADER_SIZE;
}

bool req_stats(client *cli) {
  client_request req;
  _req_init(&req, AM_STATS, 0);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_get_config(client *cli, admin_config_key key) {
  admin_config_type type;
  if (!cli || !admin_config_key_type(key, &type)) return false;

  client_request req;
  u8 *body = _req_init(&req, AM_GET_CONFIG, 1);
  body[0] = key;

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_get_config_batch(client *cli) {
  if (!cli) return false;
  client_request req;
  _req_init(&req, AM_GET_CONFIG_BATCH, 0);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_set_config(client *cli, const admin_config_value *value) {
  if (!cli || !value) return false;

  u8 encoded[ADMIN_CONFIG_MAX_WIRE_SIZE];
  usize len;
  if (!admin_config_encode(value, encoded, sizeof encoded, &len)) return false;

  client_request req;
  u8 *body = _req_init(&req, AM_SET_CONFIG, (u32) len);
  memcpy(body, encoded, len);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_set_config_batch(
  client *cli,
  const admin_config_value *values,
  usize count
) {
  if (!cli || !values || count == 0 || count > ADMIN_CONFIG_KEY_COUNT)
    return false;

  u8 body[ADMIN_CONFIG_BATCH_MAX_WIRE_SIZE];
  body[0] = (u8) count;
  usize len = 1;
  u32 seen = 0;
  for (usize i = 0; i < count; i++) {
    usize entry_len;
    if (!admin_config_encode(
          &values[i],
          body + len,
          sizeof body - len,
          &entry_len
        ))
      return false;

    u32 key_bit = 1u << values[i].key;
    if (seen & key_bit) return false;
    seen |= key_bit;
    len += entry_len;
  }

  client_request req;
  u8 *data = _req_init(&req, AM_SET_CONFIG_BATCH, (u32) len);
  memcpy(data, body, len);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

static u8 *_write_user_field(u8 *out, const char *value) {
  usize length = strlen(value);
  *out++ = (u8) length;
  memcpy(out, value, length);
  return out + length;
}

static bool _req_user(
  client *cli,
  admin_method method,
  const char *username,
  const char *password,
  auth_role role
) {
  if (!cli || !username || !auth_credential_is_valid(username)) return false;
  bool has_password = method == AM_CREATE_USER || method == AM_PASSWD_USER;
  bool has_role = method == AM_CREATE_USER || method == AM_GRANT_USER;
  if (has_password && (!password || !auth_credential_is_valid(password)))
    return false;
  if (has_role && !auth_role_is_valid(role)) return false;

  usize length = 1 + strlen(username);
  if (has_password) length += 1 + strlen(password);
  if (has_role) length++;
  client_request req;
  u8 *out = _req_init(&req, method, (u32) length);
  out = _write_user_field(out, username);
  if (has_password) out = _write_user_field(out, password);
  if (has_role) *out = role;

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_list_users(client *cli) {
  if (!cli) return false;
  client_request req;
  _req_init(&req, AM_LIST_USERS, 0);
  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_sessions(client *cli, u8 pmax, u64 cursor) {
  if (!cli) return false;

  client_request req;
  u8 *out = _req_init(&req, AM_LIST_SESSION, SESSIONS_REQUEST_SIZE);
  *out++ = pmax > 0 ? pmax : (u8) SESSIONS_MAX;
  u64 cursor_net = htonll(cursor);
  memcpy(out, &cursor_net, sizeof cursor_net);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_create_user(
  client *cli,
  const char *username,
  const char *password,
  auth_role role
) {
  return _req_user(cli, AM_CREATE_USER, username, password, role);
}

bool req_passwd_user(client *cli, const char *username, const char *password) {
  return _req_user(cli, AM_PASSWD_USER, username, password, ROLE_USER);
}

bool req_grant_user(client *cli, const char *username, auth_role role) {
  return _req_user(cli, AM_GRANT_USER, username, NULL, role);
}

bool req_delete_user(client *cli, const char *username) {
  return _req_user(cli, AM_DELETE_USER, username, NULL, ROLE_USER);
}
bool req_kill_session(client *cli, u64 session_id) {
  if (!cli) return false;

  client_request req;
  u8 *out = _req_init(&req, AM_KILL_SESSION, sizeof(u64));
  u64 id_net = htonll(session_id);
  memcpy(out, &id_net, sizeof id_net);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_logs(
  client *cli,
  const cs_log_filter *filter,
  u64 cursor,
  u16 max_records
) {
  if (!cli || !filter || max_records == 0 || max_records > LOGS_MAX)
    return false;
  if (filter->before_ms != 0 && filter->before_ms < filter->from_ms)
    return false;

  usize uname_len = strnlen(filter->username, sizeof filter->username);
  if (uname_len >= sizeof filter->username) return false;

  client_request req;
  u32 dlen = (u32) (LOGS_FIXED_REQUEST_SIZE + uname_len);
  u8 *out = _req_init(&req, AM_LOGS, dlen);

  u64 from_net = htonll(filter->from_ms);
  memcpy(out, &from_net, sizeof from_net);
  out += sizeof from_net;

  u64 before_net = htonll(filter->before_ms);
  memcpy(out, &before_net, sizeof before_net);
  out += sizeof before_net;

  *out++ = filter->type_mask;

  u32 run_net = htonl(filter->run_id);
  memcpy(out, &run_net, sizeof run_net);
  out += sizeof run_net;

  u64 session_net = htonll(filter->session_id);
  memcpy(out, &session_net, sizeof session_net);
  out += sizeof session_net;

  u64 cursor_net = htonll(cursor);
  memcpy(out, &cursor_net, sizeof cursor_net);
  out += sizeof cursor_net;

  u16 max_net = htons(max_records);
  memcpy(out, &max_net, sizeof max_net);
  out += sizeof max_net;

  *out++ = (u8) uname_len;
  memcpy(out, filter->username, uname_len);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

static bool _req_logs_ctx(
  client *cli,
  cs_client *cs,
  cs_logs_ctx ctx,
  cs_logs_fill_mode fill_mode,
  u16 max_records
) {
  if (!cli || !cs || cs->logs_pending != CS_LOGS_CTX_NONE) return false;

  cs_logs *logs =
    ctx == CS_LOGS_CTX_LIVE ? &cs->live_logs : &cs->query_logs;
  logs->fill_mode = fill_mode;
  if (!req_logs(cli, &logs->filter, logs->cursor, max_records)) return false;

  logs->poll_pending = true;
  cs->logs_pending = ctx;
  cs->logs_pending_fill_mode = fill_mode;
  cs->logs_pending_generation = logs->generation;
  return true;
}

bool req_logs_page(
  client *cli,
  cs_client *cs,
  cs_logs_fill_mode fill_mode,
  u16 max_records
) {
  return _req_logs_ctx(
    cli,
    cs,
    CS_LOGS_CTX_QUERY,
    fill_mode,
    max_records
  );
}

bool req_logs_live_poll(client *cli, cs_client *cs, u16 max_records) {
  return _req_logs_ctx(
    cli,
    cs,
    CS_LOGS_CTX_LIVE,
    CS_LOGS_FILL_PREPEND,
    max_records
  );
}

bool req_logs_live_tick(client *cli, cs_client *cs, u16 max_records) {
  if (!cli || !cs || cl_state(cli) != CS_READY || max_records == 0)
    return false;
  if (!timer_update(&cs->live_logs.timer)) return false;
  return req_logs_live_poll(cli, cs, max_records);
}
