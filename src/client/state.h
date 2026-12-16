#ifndef CLIENT_STATE_HEADER
#define CLIENT_STATE_HEADER

#include "shared/auth.h"
#include <client/client.h>
#include <client/ui.h>
#include <shared/admin_config.h>
#include <shared/circular_buffer.h>
#include <shared/dyn_array.h>
#include <shared/socks_types.h>
#include <shared/timer.h>
#include <shared/types.h>

#define STATS_TIMER_MIN 125
#define STATS_TIMER_MAX 8000

#define SESSIONS_MAX 64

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
  cs_users users;
  cs_config config;

  cs_ui_panel active_panel;
  char *error;
  bool exit_requested;
} cs_client;

/* -- Init helpers ---------------------------------------------------------- */

cs_client *cs_init();
void cs_destroy(cs_client *cs);

/* -- Panel state ----------------------------------------------------------- */

void cs_switch_panel(client *cli, cs_client *cs, cs_ui_panel panel);

#endif
