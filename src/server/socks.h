#ifndef SOCKS_SERVER_HEADER
#define SOCKS_SERVER_HEADER

#include <arpa/inet.h>

#include <server/auth_store.h>
#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>

#define get_session(key) ((socks_session *)key->data)

#define SOCKS_VER 0x05 // SOCKS protocol version
#define AUTH_VER 0x01  // Username/Password auth version

#define IPV4_LEN 4
#define IPV6_LEN 16
#define SOCKS_FQDN_CAPACITY 256u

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

typedef enum {
  S5ADDR_IPV4 = 0x01,
  S5ADDR_DNAME = 0x03,
  S5ADDR_IPV6 = 0x04,
} socks_address_type;

typedef struct socks_address {
  socks_address_type type;
  union {
    struct sockaddr sa;
    struct sockaddr_in ipv4;
    struct sockaddr_in6 ipv6;
  };
} socks_address;

typedef enum {
  S5R_SUCCESS = 0x00,
  S5R_SERVFAIL = 0x01,
  S5R_CONN_NOT_ALLOWED = 0x02,
  S5R_UNREACHABLE_NETWORK = 0x03,
  S5R_UNREACHABLE_HOST = 0x04,
  S5R_CONN_REFUSED = 0x05,
  S5R_TTL_EXPIRED = 0x06,
  S5R_BAD_COMMAND = 0x07,
  S5R_BAD_ATYPE = 0x08,
  N_SOCKS_STATUSES,
} socks_status;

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
  bool did_resolve;                   // Connection involved DNS resolve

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
    sd_connect *connect;
    sd_relay *relay;
  } state_data;
};

static inline bool session_is_authenticated(const socks_session *session) {
  return session->access.auth_result == AUTH_SUCCESS;
}

static inline void
session_mark_end(socks_session *session, socks_end_cause cause) {
  if (session->access.end_cause == SES_END_UNKNOWN)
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

/** Unregister and close the listener. NULL is harmless. */
void socks_shutdown(socks_server *srv);

#endif
