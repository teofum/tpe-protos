#ifndef CLIENT_SHARED_RESPONSE_HEADER
#define CLIENT_SHARED_RESPONSE_HEADER

#include <client_shared/client.h>
#include <client_shared/types.h>
#include <shared/admin_config.h>

/** Deserialize common server responses into caller-owned structs. */

bool res_decode_stats(const client_response *res, cs_stats_data *out);

bool res_decode_get_config(
  const client_response *res,
  admin_config_value *out
);
bool res_decode_get_config_batch(
  const client_response *res,
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT]
);
bool res_decode_set_config(const client_response *res);
bool res_decode_set_config_batch(const client_response *res);

bool res_decode_list_users(const client_response *res, cs_users *out);
bool res_decode_user_change(const client_response *res, cs_user *out);

bool res_decode_sessions(const client_response *res, cs_sessions *out);
bool res_decode_kill_session(const client_response *res, u64 *out_session_id);

bool res_decode_logs(
  const client_response *res,
  cs_log_record records[LOGS_MAX],
  usize *out_count,
  u64 *out_next_cursor,
  bool *out_reached_end
);

#endif
