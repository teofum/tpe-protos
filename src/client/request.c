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

void cs_logs_start_live(
  cs_client *cs,
  const cs_log_filter *filter,
  u64 interval_ms
) {
  if (!cs || !filter) return;

  cs_logs *logs = &cs->logs;
  logs->n_records = 0;
  logs->cursor = 0;
  logs->reached_end = false;
  logs->loaded = false;
  logs->poll_pending = false;
  logs->fill_mode = CS_LOGS_FILL_PREPEND;
  logs->filter = *filter;
  timer_init(&logs->timer, interval_ms, TIMER_ENABLED);
}

void cs_logs_stop_live(cs_client *cs) {
  if (!cs) return;
  timer_set_mode(&cs->logs.timer, TIMER_DISABLED);
}

bool req_logs_live_poll(client *cli, cs_client *cs) {
  if (!cli || !cs || cs->logs.poll_pending) return false;

  cs->logs.fill_mode = CS_LOGS_FILL_PREPEND;
  if (!req_logs(cli, &cs->logs.filter, cs->logs.cursor, LOGS_MAX))
    return false;
  cs->logs.poll_pending = true;
  return true;
}

bool req_logs_live_tick(client *cli, cs_client *cs) {
  if (!cli || !cs || cl_state(cli) != CS_READY) return false;
  if (!timer_update(&cs->logs.timer)) return false;
  return req_logs_live_poll(cli, cs);
}
