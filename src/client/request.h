#ifndef REQUEST_HEADER
#define REQUEST_HEADER

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_config.h>

bool req_stats(client *cli);
bool req_get_config(client *cli, admin_config_key key);
bool req_get_config_batch(client *cli);
bool req_set_config(client *cli, const admin_config_value *value);
/** Queue one atomic update of 1..ADMIN_CONFIG_KEY_COUNT distinct keys. */
bool req_set_config_batch(
  client *cli,
  const admin_config_value *values,
  usize count
);
bool req_sessions(client *cli, u8 pmax, u64 cursor);
bool req_kill_session(client *cli, u64 session_id);
bool req_logs(
  client *cli,
  const cs_log_filter *filter,
  u64 cursor,
  u16 max_records
);
/** Reset logs state and start tailing records matching filter on the timer. */
void cs_logs_start_live(
  cs_client *cs,
  const cs_log_filter *filter,
  u64 interval_ms
);
void cs_logs_stop_live(cs_client *cs);
/** Queue one live tail request using the logs state's filter and cursor. */
bool req_logs_live_poll(client *cli, cs_client *cs);
/** Poll the live tail request if its timer is due and no poll is pending. */
bool req_logs_live_tick(client *cli, cs_client *cs);

#endif
