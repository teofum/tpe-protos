#ifndef REQUEST_HEADER
#define REQUEST_HEADER

#include <client/client.h>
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

#endif
