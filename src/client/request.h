#ifndef REQUEST_HEADER
#define REQUEST_HEADER

#include <client/state.h>
#include <client_shared/request.h>

/** Queue one logs query request using the logs state's filter and cursor. */
bool req_logs_page(
  client *cli,
  cs_client *cs,
  cs_logs_fill_mode fill_mode,
  u16 max_records
);
/** Queue one live tail request using the logs state's filter and cursor. */
bool req_logs_live_poll(client *cli, cs_client *cs, u16 max_records);
/** Poll the live tail request if its timer is due and no poll is pending. */
bool req_logs_live_tick(client *cli, cs_client *cs, u16 max_records);

#endif
