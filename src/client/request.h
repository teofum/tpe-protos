#ifndef REQUEST_HEADER
#define REQUEST_HEADER

#include <client/client.h>

bool req_stats(client *cli);
bool req_sessions(client *cli, u64 cursor);
bool req_kill_session(client *cli, u64 session_id);

#endif
