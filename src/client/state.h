#ifndef CLIENT_STATE_HEADER
#define CLIENT_STATE_HEADER

#include "shared/auth.h"
#include <client/client.h>
#include <client/ui.h>
#include <shared/admin_config.h>
#include <shared/circular_buffer.h>
#include <shared/dyn_array.h>
#include <shared/log_types.h>
#include <shared/socks_types.h>
#include <shared/timer.h>
#include <shared/types.h>

#define STATS_TIMER_MIN 125
#define STATS_TIMER_MAX 8000

#define SESSIONS_MAX 64
#define LOGS_MAX 64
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

/** Sessions */
typedef enum {
  SS_HANDSHAKE = 0x00,
  SS_AUTH = 0x01,
  SS_REQUEST = 0x02,
  SS_RESOLVING = 0x03,
  SS_CONNECTING = 0x04,
  SS_REPLY = 0x05,
  SS_RELAY = 0x06,
  SS_CLOSING = 0xFF,
  SS_KILLED = 0xFE, // Client-only marker for a successfully killed session
} cs_session_state;
extern const char *cs_session_state_name[];
extern i32 cs_session_state_color[];

typedef struct {
  u64 session_id;
  cs_session_state state;
  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];

  socks_address_type client_atype;
  union {
    char client_addr[SOCKS_FQDN_CAPACITY];
    char client_fqdn[SOCKS_FQDN_CAPACITY];
  };
  u16 client_port;

  socks_address_type remote_atype;
  union {
    char remote_addr[SOCKS_FQDN_CAPACITY];
    char remote_fqdn[SOCKS_FQDN_CAPACITY];
  };
  u16 remote_port;
} cs_session_record;

typedef struct {
  cs_session_record records[SESSIONS_MAX];
  usize n_records;
  u64 cursor;
} cs_sessions;

/** Logs */
typedef struct {
  bool present;
  socks_address_type atype;
  char addr[SOCKS_FQDN_CAPACITY];
  u16 port;
} cs_log_endpoint;

typedef struct {
  bool present;
  socks_address_type atype;
  union {
    char addr[SOCKS_FQDN_CAPACITY];
    char fqdn[SOCKS_FQDN_CAPACITY];
  };
  u16 port;
} cs_log_target;

typedef struct {
  log_auth_result result;
  cs_log_endpoint client;
  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
} cs_log_auth;

typedef struct {
  socks_status status;
  cs_log_endpoint client;
  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  cs_log_target target;
  cs_log_endpoint connected;
} cs_log_connect;

typedef struct {
  log_close_reason reason;
  cs_session_state last_state;
  cs_log_endpoint client;
  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  cs_log_target target;
  u64 bytes_c2r, bytes_r2c;
  u64 duration_ms;
} cs_log_close;

typedef struct {
  cs_log_endpoint client;
  cs_log_target target;
  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
} cs_log_pop3_cred;

typedef struct {
  log_type type;
  u32 run_id;
  u64 session_id;
  u64 timestamp_ms;
  union {
    cs_log_auth auth;
    cs_log_connect connect;
    cs_log_close close;
    cs_log_pop3_cred pop3_cred;
  };
} cs_log_record;

typedef struct {
  u64 from_ms;
  u64 before_ms;
  u8 type_mask;
  u32 run_id;
  u64 session_id;
  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
} cs_log_filter;

typedef enum {
  CS_LOGS_FILL_REPLACE = 0,
  CS_LOGS_FILL_PREPEND,
  CS_LOGS_FILL_APPEND,
} cs_logs_fill_mode;

typedef enum {
  CS_LOGS_CTX_NONE = 0,
  CS_LOGS_CTX_LIVE,
  CS_LOGS_CTX_QUERY,
} cs_logs_ctx;

typedef struct {
  // Records are stored newest first regardless of response order.
  cs_log_record records[LOGS_MAX];
  usize n_records;
  u64 cursor;
  bool reached_end;
  bool loaded;

  // Controls how the next LOGS response fills records.
  cs_logs_fill_mode fill_mode;

  // Live tailing state: filter and cursor are reused by timer polls.
  cs_log_filter filter;
  timer timer;
  bool poll_pending;
  u32 generation;
} cs_logs;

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
typedef struct {
  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_role role;
} cs_user;

typedef struct {
  // Sorted by username as LIST USERS returns them; users created afterwards are
  // appended until the next LIST. Zeroed (no storage) until the first LIST.
  dyn_array(cs_user) records;
  bool has_list;            // records holds the result of a LIST USERS
  bool change_acknowledged; // Last CREATE/PASSWD/GRANT/DELETE succeeded
} cs_users;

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
