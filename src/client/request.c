#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <shared/admin_types.h>
#include <shared/mem.h>

#include "request.h"

#define REQUEST_HEADER_SIZE 5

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
