#ifndef CLIENT_STATE_HEADER
#define CLIENT_STATE_HEADER

#include "shared/auth.h"
#include <client/client.h>
#include <client/ui.h>
#include <shared/admin_config.h>
#include <shared/circular_buffer.h>
#include <shared/socks_types.h>
#include <shared/timer.h>
#include <shared/types.h>

#define STATS_TIMER_MIN 125
#define STATS_TIMER_MAX 8000

#define SESSIONS_MAX 64
#define LOGS_MAX 64
#define LOGS_LIVE_TIMER_DEFAULT 1000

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
typedef enum {
  CS_LOG_TYPE_AUTH = 0x01,
  CS_LOG_TYPE_CONNECT = 0x02,
  CS_LOG_TYPE_CLOSE = 0x03,
} cs_log_type;

typedef enum {
  CS_LOG_AUTH_OK = 0,
  CS_LOG_AUTH_UNKNOWN_USER = 1,
  CS_LOG_AUTH_BAD_PASSWORD = 2,
  CS_LOG_AUTH_INVALID_CREDENTIAL = 3,
} cs_log_auth_result;

typedef enum {
  CS_LOG_CLOSE_CLIENT_CLOSED = 1,
  CS_LOG_CLOSE_REMOTE_CLOSED = 2,
  CS_LOG_CLOSE_IO_ERROR = 3,
  CS_LOG_CLOSE_HANDSHAKE_TIMEOUT = 4,
  CS_LOG_CLOSE_CONNECT_TIMEOUT = 5,
  CS_LOG_CLOSE_RELAY_IDLE_TIMEOUT = 6,
  CS_LOG_CLOSE_PROTOCOL_ERROR = 7,
  CS_LOG_CLOSE_NO_ACCEPTABLE_AUTH_METHOD = 8,
  CS_LOG_CLOSE_AUTH_FAILED = 9,
  CS_LOG_CLOSE_REQUEST_FAILED = 10,
  CS_LOG_CLOSE_KILLED_BY_ADMIN = 11,
  CS_LOG_CLOSE_SERVER_SHUTDOWN = 12,
} cs_log_close_reason;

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
  cs_log_auth_result result;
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
  cs_log_close_reason reason;
  cs_session_state last_state;
  cs_log_endpoint client;
  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  cs_log_target target;
  u64 bytes_c2r, bytes_r2c;
  u64 duration_ms;
} cs_log_close;

typedef struct {
  cs_log_type type;
  u32 run_id;
  u64 session_id;
  u64 timestamp_ms;
  union {
    cs_log_auth auth;
    cs_log_connect connect;
    cs_log_close close;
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
} cs_logs;

/* -- Main state ------------------------------------------------------------ */

/**
 * Local client state. Holds UI and interaction state.
 */
typedef struct cs_client {
  cs_login login;
  cs_stats stats;
  cs_sessions sessions;
  cs_logs logs;

  admin_config_value last_config_value;
  bool has_config_value;
  admin_config_value config_snapshot[ADMIN_CONFIG_KEY_COUNT];
  bool has_config_snapshot;
  bool config_set_acknowledged;

  char *error;
  bool exit_requested;
} cs_client;

/* -- Init helpers ---------------------------------------------------------- */

cs_client *cs_init();
void cs_destroy(cs_client *cs);

#endif
