#ifndef SOCKS_SERVER_HEADER
#define SOCKS_SERVER_HEADER

#include <server/config.h>
#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>

#define get_session(key) ((socks_session *) key->data)

#define SOCKS_VER 0x05 // SOCKS protocol version
#define AUTH_VER 0x01  // Username/Password auth version

typedef enum {
  S5A_NONE = 0x00,
  S5A_GSSAPI = 0x01,
  S5A_USER_PASS = 0x02,
  S5A_NO_ACCEPTABLE_METHODS = 0xFF,
} socks_auth_method;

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

struct socks_session {
  i32 client_fd, remote_fd; // Sockets
  // Capture once when accepted. Buffers and future timers use this snapshot;
  // authentication and the future access logger still use their live stores.
  server_config config;
  buffer hs_in, hs_out; // Handshake buffers
  buffer c2r, r2c;      // Relay buffers: larger size, lazily initialized

  socks_auth_method auth_method;
  bool authenticated;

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
  } state_data;
};

/** Start the nonblocking SOCKS listener from the initialized config store.
 * IPv4/IPv6 literals are supported. On failure no listener is retained and
 * errno describes the error. The application owns config/auth initialization
 * and endpoint locking after its listeners have started.
 */
socks_server *socks_init(fd_selector s);

/** Unregister and close the listener. NULL is harmless. */
void socks_shutdown(socks_server *srv);

#endif
