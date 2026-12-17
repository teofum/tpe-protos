#ifndef METRICS_STORE_HEADER
#define METRICS_STORE_HEADER

#include <server/socks.h>
#include <shared/admin_types.h>
#include <shared/types.h>

// TODO: timing metrics, we already have the relevant timestamps in session

/** Point-in-time copy of all server metrics. */
typedef struct {
  u64 total_sessions;
  u64 current_sessions, max_sessions;
  u64 relayed_bytes_c2r, relayed_bytes_r2c;

  // Replies sent to clients, indexed by socks_status.
  u64 replies_by_status[N_SOCKS_STATUSES];

  u64 aborted_sessions;
  u64 no_method_sessions;
  u64 auth_fail_sessions;
} metrics_snapshot;

_Static_assert(
  sizeof(metrics_snapshot) == ADMIN_STATS_WIRE_SIZE,
  "metrics snapshot must match STATS wire layout"
);

/* -- Store lifecycle ------------------------------------------------------- */

/** Reset every counter. Intended for server startup and isolated tests. */
void met_reset();

/** Return an independent snapshot. Mutating it does not change the store. */
metrics_snapshot met_get();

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
