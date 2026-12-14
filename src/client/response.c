#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_types.h>
#include <shared/utils.h>

#include "response.h"

typedef void (*response_handler)(client_response *, client *, cs_client *);

/* -- Response handlers ----------------------------------------------------- */

void _handle_stats(client_response *res, client *cli, cs_client *cs) {
  bool dlen_valid = res->dlen == (5 + N_SOCKS_STATUSES + 3) * sizeof(u64);
  if (!dlen_valid) return; // TODO maybe handle error

  cs_stats_data *data = &cs->stats.data;
  u64 *res_u64 = (u64 *) res->data;

  // Deserialize
  data->total_sessions++; //= ntohll(res_u64[0]);
  data->current_sessions = ntohll(res_u64[1]);
  data->max_sessions = ntohll(res_u64[2]);
  data->relayed_bytes_c2r = ntohll(res_u64[3]);
  data->relayed_bytes_r2c = ntohll(res_u64[4]);
  for_range(i, 0, N_SOCKS_STATUSES) {
    data->replies_by_status[i] = ntohll(res_u64[5 + i]);
  }
  data->aborted_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 0]);
  data->no_method_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 1]);
  data->auth_fail_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 2]);
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
  // TODO other methods go here...
};

/* -- Error handler --------------------------------------------------------- */

void _handle_error_response(client_response *res, client *cli, cs_client *cs) {
  cs->error = "Error response from server";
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
      // Unhandled method, this could be a server bug or missing handler
      // What to do here?
      cs->error = "Unhandled response from server";
      return false;
    }
    handler(&res, cli, cs);

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
  }

  return true;
}
