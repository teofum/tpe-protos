#ifndef SOCKS_SERVER_HEADER
#define SOCKS_SERVER_HEADER

#include <arpa/inet.h>

#include <server/auth_store.h>
#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/socks_types.h>
#include <shared/stm.h>
#include <shared/types.h>

#define get_session(key) ((socks_session *) key->data)

#define SOCKS_VER 0x05 // SOCKS protocol version
#define AUTH_VER 0x01  // Username/Password auth version

#define IPV4_LEN 4
#define IPV6_LEN 16

/* -- Types ----------------------------------------------------------------- */

typedef enum {
  S5A_NONE = 0x00,
  S5A_GSSAPI = 0x01,
  S5A_USER_PASS = 0x02,
  S5A_NO_ACCEPTABLE_METHODS = 0xFF,
} socks_auth_method;

typedef enum {
  S5CMD_CONNECT = 0x01,
  S5CMD_BIND = 0x02,
  S5CMD_UDP_ASSOC = 0x03,
} socks_cmd;

typedef struct socks_address {
  socks_address_type type;
  union {
    struct sockaddr sa;
    struct sockaddr_in ipv4;
    struct sockaddr_in6 ipv6;
  };
} socks_address;

typedef enum {
  SES_ABORTED,    // Unexpected failure or closed by client before reply
  SES_NO_METHODS, // Handshake fail (no acceptable methods)
  SES_AUTH_FAIL,  // Auth failure sent to client
  SES_REPLIED,    // Reached the reply state and reply sent to client
} socks_session_outcome;

typedef enum {
  SES_END_UNKNOWN,
  SES_END_CLIENT_CLOSED,
  SES_END_REMOTE_CLOSED,
  SES_END_PROTOCOL_ERROR,
  SES_END_IO_ERROR,
  SES_END_HANDSHAKE_TIMEOUT,
  SES_END_CONNECT_TIMEOUT,
  SES_END_RELAY_TIMEOUT,
  SES_END_KILLED,
} socks_end_cause;

typedef enum {
  ST_HELLO,
  ST_HELLO_REPLY,
  ST_AUTH,
  ST_AUTH_REPLY,
  ST_REQUEST,
  ST_RESOLVE,
  ST_CONNECT,
  ST_SOCKS_REPLY,
  ST_RELAY,
  ST_ERROR,
  ST_DONE,
  N_SOCKS_STATES,
} socks_state;

typedef struct socks_session socks_session;
typedef struct socks_server socks_server;

/**
 * State data struct defs. Naming convention: sd_<state>
 * State name should match the one used for handlers.
 *
 * The actual structs are defined in each state's implementation and are treated
 * as opaque here, as their implementation should only ever be used by their
 * corresponding state.
 */
typedef struct sd_hello sd_hello;
typedef struct sd_auth sd_auth;
typedef struct sd_request sd_request;
typedef struct sd_resolve sd_resolve;
typedef struct sd_connect sd_connect;
typedef struct sd_relay sd_relay;

typedef struct {
  u64 session_id;
  socks_address client;
  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_result auth_result;
  socks_address requested_addr;
  char requested_fqdn[SOCKS_FQDN_CAPACITY];
  u16 requested_port;
  socks_address connected_addr;
  u64 bytes_client_to_remote;
  u64 bytes_remote_to_client;
  socks_end_cause end_cause;
  socks_state last_state;
} socks_access_info;

/* -- Session --------------------------------------------------------------- */

struct socks_session {
  socks_server *server;     // Server that owns this session
  i32 client_fd, remote_fd; // Sockets
  u8 registered_fds;        // Registered with the selector; teardown at zero
  buffer hs_in, hs_out;     // Handshake buffers
  buffer c2r, r2c;          // Relay buffers: larger size, lazily initialized

  socks_auth_method auth_method;
  socks_access_info access;

  socks_status request_status;   // Status code returned to client
  socks_session_outcome outcome; // Outcome used for metrics/logging

  struct timespec accepted_at;        // Session created
  struct timespec resolve_started_at; // DNS resolve attempt started
  struct timespec connect_started_at; // Connection attempt started
  struct timespec replied_at;         // Client reply sent
  struct timespec deadline; // For the current state. DEADLINE_NONE = none
  bool did_resolve;         // Connection involved DNS resolve
  bool timeout_restart; // Set by a state to ask socks.c to restart the current
                        // state's timeout RELAY: data moved; CONNECT: new
                        // attempt started. Consumed per event

  // Only one of addrs or fqdn is used at a time. If the session is in RESOLVE
  // state, addr_count MUST be zero and fqdn MUST be non-null. In the CONNECT
  // state, addr_count MUST be nonzero and addrs non-null.
  u32 addr_count;
  union {
    socks_address *addrs;
    char *fqdn;
  };
  u16 port;

  state_machine stm;

  // Opaque state data used by each individual state internally.
  // MUST be null on state transition (create on begin/destroy on end handler).
  // The indirection here costs a few allocations but lets us:
  //  1. Allocate large state data structs only for the duration of that state
  //  2. Make the types opaque for better encapsulation
  //  3. Enforce null on state transition preventing uninitialized state bugs
  union {
    sd_hello *hello;
    sd_auth *auth;
    sd_request *request;
    sd_resolve *resolve;
    sd_connect *connect;
    sd_relay *relay;
  } state_data;
};

// Kept static inline in the header because state unit tests include their
// implementation .c files directly and link only shared sources, not socks.c.
static inline bool session_is_authenticated(const socks_session *session) {
  return session->access.auth_result == AUTH_SUCCESS;
}

static inline void
session_mark_end(socks_session *session, socks_end_cause cause) {
  if (session->access.end_cause == SES_END_UNKNOWN)
    session->access.end_cause = cause;
}

// Overrides any earlier cause: the server itself ended the session
static inline void
session_force_end(socks_session *session, socks_end_cause cause) {
  session->access.end_cause = cause;
}

static inline socks_state
session_flag_protocol_error(socks_session *session, socks_state next) {
  if (next == ST_ERROR) session_mark_end(session, SES_END_PROTOCOL_ERROR);
  return next;
}

static inline socks_state
session_fail_receive(socks_session *session, isize received) {
  bool closed_by_client = received == 0;
  session_mark_end(
    session,
    closed_by_client ? SES_END_CLIENT_CLOSED : SES_END_IO_ERROR
  );
  return ST_ERROR;
}

/* -- Session API ----------------------------------------------------------- */

bool session_add_remote(
  socks_session *session,
  fd_selector s,
  i32 remote_fd,
  fd_interest interest
);

/* -- Server API ------------------------------------------------------------ */

/** Start the nonblocking SOCKS listener from the initialized config store.
 * IPv4/IPv6 literals are supported. On failure no listener is retained and
 * errno describes the error. The application owns config/auth initialization
 * and endpoint locking after its listeners have started.
 */
socks_server *socks_init(fd_selector s);

/** Unregister and close the listener and active sessions. NULL is harmless. */
void socks_shutdown(socks_server *srv);

/** Number of active SOCKS sessions. */
usize socks_session_count(socks_server *srv);

/** Index of the first session with ID >= session_id, or the session count if
 * none. The session list is sorted by ascending session ID. */
usize socks_session_lower_bound(socks_server *srv, u64 session_id);

/** Session at the given list index, or NULL if out of range. Sessions are
 * sorted by ascending session ID and shift as sessions are added or removed. */
socks_session *socks_session_at(socks_server *srv, usize index);

/** Terminate a session by ID. Returns true if it existed and was killed. */
bool socks_session_kill(socks_server *srv, u64 session_id);

/** Apply completed DNS resolutions to sessions in ST_RESOLVE. Call once per
 * main loop iteration, after selector_select(). NULL is harmless. */
void socks_check_resolves(socks_server *srv);

/** Run the timeout transition of every session whose deadline expired. Call
 * once per main loop iteration, after selector_select(). NULL is harmless. */
void socks_check_timeouts(socks_server *srv);

#endif
