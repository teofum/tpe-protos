#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>

#include "response.h"

bool res_get_config(const client_response *res, admin_config_value *out) {
  return res && res->method == AM_GET_CONFIG && res->status == AR_SUCCESS &&
         admin_config_decode(res->data, res->dlen, out);
}

bool res_set_config(const client_response *res) {
  return res && res->method == AM_SET_CONFIG && res->status == AR_SUCCESS &&
         res->dlen == 0 && res->data == NULL;
}

bool res_set_config_batch(const client_response *res) {
  return res && res->method == AM_SET_CONFIG_BATCH &&
         res->status == AR_SUCCESS && res->dlen == 0 && res->data == NULL;
}

typedef bool (*response_handler)(
  client *, cs_client *, const client_response *
);

/* -- Response handlers ----------------------------------------------------- */

static bool _handle_stats(
  client *cli, cs_client *cs, const client_response *res
) {
  // TODO
  (void) cli;
  (void) cs;
  (void) res;
  return true;
}

static bool _handle_get_config(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  admin_config_value value;
  if (!res_get_config(res, &value)) return false;
  cs->last_config_value = value;
  cs->has_config_value = true;
  return true;
}

static bool _handle_set_config(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  if (!res_set_config(res)) return false;
  cs->config_set_acknowledged = true;
  return true;
}

static bool _handle_set_config_batch(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  if (!res_set_config_batch(res)) return false;
  cs->config_set_acknowledged = true;
  return true;
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
  [AM_GET_CONFIG] = _handle_get_config,
  [AM_SET_CONFIG] = _handle_set_config,
  [AM_SET_CONFIG_BATCH] = _handle_set_config_batch,
  // TODO other methods go here...
};

/* -- Error handler --------------------------------------------------------- */

void _handle_error_response(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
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
    if (!handler || !handler(cli, cs, &res)) {
      // Unhandled method, this could be a server bug or missing handler
      if (res.data) free(res.data);
      return false;
    }

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
  }

  return true;
}
