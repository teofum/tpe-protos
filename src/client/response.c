#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_types.h>
#include <shared/utils.h>

#include "response.h"
#include "shared/circular_buffer.h"

typedef void (*response_handler)(client_response *, client *, cs_client *);

/* -- Response handlers ----------------------------------------------------- */

void _handle_stats(client_response *res, client *cli, cs_client *cs) {
  bool dlen_valid = res->dlen == (5 + N_SOCKS_STATUSES + 3) * sizeof(u64);
  if (!dlen_valid) return; // TODO maybe handle error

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
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
  // TODO other methods go here...
};

/* -- Error handler --------------------------------------------------------- */

void _handle_error_response(client_response *res, client *cli, cs_client *cs) {
  cs->error = strdup("Error response from server");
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
    handler(&res, cli, cs);

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
  }

  return true;
}
