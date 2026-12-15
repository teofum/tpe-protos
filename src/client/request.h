#ifndef REQUEST_HEADER
#define REQUEST_HEADER

#include <client/client.h>
#include <client/state.h>

bool req_stats(client *cli);
bool req_sessions(client *cli, u64 cursor);
bool req_kill_session(client *cli, cs_client *cs, u64 session_id);

#endif
