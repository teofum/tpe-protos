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
