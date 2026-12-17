#ifndef CLIENT_SHARED_TYPES_HEADER
#define CLIENT_SHARED_TYPES_HEADER

#include <shared/auth.h>
#include <shared/dyn_array.h>
#include <shared/log_types.h>
#include <shared/socks_types.h>
#include <shared/timer.h>
#include <shared/types.h>

#define SESSIONS_MAX 64
#define LOGS_MAX 64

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

#endif
