#ifndef ADMIN_HEADER
#define ADMIN_HEADER

#include <server/auth_store.h>
#include <server/metrics_store.h>
#include <shared/admin_types.h>
#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>
#include <time.h>

#define get_admin_session(key) ((admin_session *) key->data)

/* -- Types ----------------------------------------------------------------- */

typedef enum {
  AS_HANDSHAKE,
  AS_HANDSHAKE_REPLY,
  AS_REQUEST,
  AS_RESPONSE,
  AS_ERROR,
  AS_DONE,
  N_ADMIN_STATES,
} admin_state;

typedef struct admin_session admin_session;
typedef struct admin_server admin_server;

/**
 * Admin state data struct defs. Naming convention: asd_<state>
 * State name should match the one used for handlers.
 *
 * The actual structs are defined in each state's implementation and are treated
 * as opaque here, as their implementation should only ever be used by their
 * corresponding state.
 */
typedef struct asd_handshake asd_handshake;
typedef struct asd_request asd_request;
typedef struct asd_response asd_response;

struct admin_session {
  admin_server *server; // Server that owns this session
  i32 client_fd;
  socks_server *socks;
  buffer in, out;

  // USER is invalid for an admin session, so 0x00 here effectively means "not
  // authenticated"
  auth_role authenticated_role;
  char user[AUTH_MAX_CREDENTIAL_LENGTH + 1];

  state_machine stm;

  admin_method request_method;
  admin_status request_status;
  usize response_dlen;
  u8 *response_data;
  // Set by a method's prepare step for its handler, which frees it
  void *method_context;

  struct timespec deadline; // For the current state. DEADLINE_NONE = none;

  union {
    asd_handshake *handshake;
    asd_request *request;
    asd_response *response;
  } state_data;
};

/* -- Server API ------------------------------------------------------------ */

admin_server *admin_init(fd_selector s);

/** Attach the SOCKS server whose sessions admin methods expose. */
void admin_set_socks_server(admin_server *srv, socks_server *socks);

/** Unregister and close the listener and active sessions. NULL is harmless*/
void admin_shutdown(admin_server *srv);

/** Close every session whose deadline expired. Call once per main loop
 * iteration.*/
void admin_check_timeouts(admin_server *srv);

#endif
