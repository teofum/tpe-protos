#ifndef CLIENT_STATE_HEADER
#define CLIENT_STATE_HEADER

#include "shared/auth.h"
#include <client/ui.h>
#include <client_shared/client.h>
#include <client_shared/types.h>
#include <shared/admin_config.h>
#include <shared/circular_buffer.h>
#include <shared/timer.h>
#include <shared/types.h>

#define STATS_TIMER_MIN 125
#define STATS_TIMER_MAX 8000

#define LOGS_LIVE_TIMER_DEFAULT 500

/* -- UI state -------------------------------------------------------------- */

/** Login */
typedef struct cs_login {
  ui_textbuf uname;
  ui_textbuf passwd;
  ui_tabindex ti;
} cs_login;

/** Stats */
typedef struct {
  u32 c2r, r2c;
} cs_stats_history;

typedef struct {
  cs_stats_data data;
  timer timer;
  cbuffer(cs_stats_history) history;
} cs_stats;

/** Sessions */
extern const char *cs_session_state_name[];
extern i32 cs_session_state_color[];

typedef struct {
  ui_tabindex ti;
} cs_sessions_ui;

/** Logs query filter controls */
typedef struct {
  bool from_enabled;
  ui_numbuf from_year, from_month, from_day, from_hour, from_minute;

  bool to_enabled;
  ui_numbuf to_year, to_month, to_day, to_hour, to_minute;

  bool types[LOG_TYPE_POP3_CRED + 1];
  ui_textbuf username;

  ui_tabindex ti;
} cs_logs_ui;

/** Users */
typedef enum {
  CS_USER_DIALOG_NONE,
  CS_USER_DIALOG_NEW,
  CS_USER_DIALOG_PASSWD,
  CS_USER_DIALOG_ROLE,
  CS_USER_DIALOG_DELETE,
} cs_user_dialog;

typedef struct {
  ui_tabindex ti;
  cs_user_dialog dialog;
  ui_tabindex dialog_ti;

  char target[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  ui_textbuf username;
  ui_textbuf password;
  auth_role role;
} cs_users_ui;

/** Config */
typedef struct {
  ui_numbuf handshake_buffer_size;
  ui_numbuf relay_buffer_size;
  ui_numbuf handshake_timeout_seconds;
  ui_numbuf connect_timeout_seconds;
  ui_numbuf relay_timeout_seconds;
  bool log_enabled;
  ui_textbuf log_path;

  bool config_fetched;
  bool config_set_acknowledged;
  ui_tabindex ti;
} cs_config;

/* -- Main state ------------------------------------------------------------ */

typedef enum {
  P_DASHBOARD,
  P_LOGS,
  P_SESSIONS,
  P_USERS,
  P_CONFIG,
} cs_ui_panel;
extern const char *cs_ui_panel_name[];

/**
 * Local client state. Holds UI and interaction state.
 */
typedef struct cs_client {
  cs_login login;
  cs_stats stats;
  cs_sessions sessions;
  cs_sessions_ui sessions_ui;
  cs_logs live_logs;
  cs_logs query_logs;
  cs_logs_ui logs_ui;
  cs_users users;
  cs_users_ui users_ui;
  cs_config config;

  cs_logs_ctx logs_pending;
  cs_logs_fill_mode logs_pending_fill_mode;
  u32 logs_pending_generation;

  cs_ui_panel active_panel;
  char *error;
  bool exit_requested;
} cs_client;

/* -- State lifecycle ------------------------------------------------------- */

cs_client *cs_init(client *cli);
void cs_destroy(cs_client *cs);
void cs_reset(cs_client *cs, client *cli);
/** Start dashboard live logs once the admin connection becomes ready. */
void cs_on_ready(client *cli, cs_client *cs);

/* -- Panel state ----------------------------------------------------------- */

void cs_switch_panel(client *cli, cs_client *cs, cs_ui_panel panel);

/* -- Logs state ------------------------------------------------------------ */

/** Reset logs state and start tailing records matching filter on the timer. */
void cs_logs_start_live(
  cs_client *cs,
  const cs_log_filter *filter,
  u64 interval_ms
);
void cs_logs_stop_live(cs_client *cs);
/** Clear fetched logs and restart the live tail from the current time. */
void cs_logs_reset_live(cs_client *cs);
/** Toggle whether the live tail timer polls automatically. */
void cs_logs_toggle_live(cs_client *cs);
/** Maximum number of log rows currently visible in the dashboard. */
u16 cs_logs_pmax(void);
/** Whether a LOGS response is currently in flight. */
bool cs_logs_busy(const cs_client *cs);

/** Reset the logs filter controls to their defaults. */
void cs_logs_ui_clear(cs_logs_ui *ui);
/** Refresh the valid day range for the current year/month. */
void cs_logs_ui_update_bounds(cs_logs_ui *ui);
/** Convert the logs filter controls into a request filter. */
void cs_logs_ui_build_filter(
  const cs_logs_ui *ui,
  cs_log_filter *out
);
/** Replace the active log query filter and clear fetched records. */
void cs_logs_start_query(cs_client *cs, const cs_log_filter *filter);
/** Clear fetched records and rewind the active log query to cursor 0. */
void cs_logs_rewind_query(cs_client *cs);

#endif
