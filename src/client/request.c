#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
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

bool req_sessions(client *cli, u64 cursor) {
  if (!cli) return false;

  client_request req;
  u8 *out = _req_init(&req, AM_LIST_SESSION, SESSIONS_REQUEST_SIZE);
  *out++ = (u8) SESSIONS_MAX;
  u64 cursor_net = htonll(cursor);
  memcpy(out, &cursor_net, sizeof cursor_net);

  bool success = cl_push_request(cli, &req);
  if (!success) free(req.data);
  return success;
}

bool req_kill_session(client *cli, cs_client *cs, u64 session_id) {
  if (!cli) return false;

  client_request req;
  u8 *out = _req_init(&req, AM_KILL_SESSION, sizeof(u64));
  u64 id_net = htonll(session_id);
  memcpy(out, &id_net, sizeof id_net);

  bool success = cl_push_request(cli, &req);
  if (!success) {
    free(req.data);
    return false;
  }
  if (cs) cs->sessions.pending_kill_id = session_id;
  return true;
}
