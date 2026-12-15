#ifndef CLIENT_STATE_HEADER
#define CLIENT_STATE_HEADER

#include <client/client.h>
#include <client/ui.h>
#include <shared/circular_buffer.h>
#include <shared/socks_types.h>
#include <shared/timer.h>
#include <shared/types.h>

#define STATS_TIMER_MIN 125
#define STATS_TIMER_MAX 8000

/* -- UI state -------------------------------------------------------------- */

typedef struct cs_login {
  ui_textbuf uname;
  ui_textbuf passwd;
  ui_tabindex ti;
} cs_login;

typedef struct {
  u64 total_sessions;
  u64 current_sessions, max_sessions;
  u64 relayed_bytes_c2r, relayed_bytes_r2c;

  // Replies sent to clients, indexed by socks_status.
  u64 replies_by_status[N_SOCKS_STATUSES];

  u64 aborted_sessions;
  u64 no_method_sessions;
  u64 auth_fail_sessions;
} cs_stats_data;

typedef struct {
  u32 c2r, r2c;
} cs_stats_history;

typedef struct {
  cs_stats_data data;
  timer timer;
  cbuffer(cs_stats_history) history;
} cs_stats;

/* -- Main state ------------------------------------------------------------ */

/**
 * Local client state. Holds UI and interaction state.
 */
typedef struct cs_client {
  cs_login login;
  cs_stats stats;

  const char *error;
  bool exit_requested;
} cs_client;

/* -- Init helpers ---------------------------------------------------------- */

cs_client *cs_init();
void cs_destroy(cs_client *cs);

#endif
