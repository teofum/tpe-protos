#include <string.h>

#include <client/request.h>
#include <client/state.h>
#include <client_shared/request.h>
#include <shared/timer.h>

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
