#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_types.h>

#include "response.h"

typedef void (*response_handler)(client *, cs_client *);

/* -- Response handlers ----------------------------------------------------- */

void _handle_stats(client *cli, cs_client *cs) {
  // TODO
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
  // TODO other methods go here...
};

/* -- Error handler --------------------------------------------------------- */

void _handle_error_response(client_response *res, client *cli, cs_client *cs) {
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
      return false;
    }
    handler(cli, cs);

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
  }

  return true;
}
