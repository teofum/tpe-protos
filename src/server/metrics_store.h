#ifndef METRICS_STORE_HEADER
#define METRICS_STORE_HEADER

#include <stdbool.h>

#include <server/socks.h>
#include <shared/types.h>

/* -- Session lifecycle hooks ----------------------------------------------- */

// Call when a new session is created.
void met_session_created();

// Call once when a session is definitively destroyed. Obviously, call this
// *before* the actual destructor.
void met_session_destroyed(socks_session *session);

// Call when bytes are sent to remote from c2r buffer.
void met_data_relayed_c2r(usize bytes);

// Call when bytes are sent to client from r2c buffer.
void met_data_relayed_r2c(usize bytes);

#endif
