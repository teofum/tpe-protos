#ifndef ADMIN_HEADER
#define ADMIN_HEADER

#include <server/auth_store.h>
#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>

#define get_admin_session(key) ((admin_session *) key->data)

#define ADMIN_MAGIC_LEN 4
extern const u8 admin_magic[ADMIN_MAGIC_LEN];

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

typedef enum {
  /* General monitoring and config */
  AM_STATS = 0x00,
  AM_LOGS = 0x01,
  AM_GET_CONFIG = 0x03,
  AM_SET_CONFIG = 0x04,
  /* User management */
  AM_LIST_USERS = 0x10,
  AM_CREATE_USER = 0x11,
  AM_PASSWD_USER = 0x12,
  AM_GRANT_USER = 0x13,
  AM_SUSPEND_USER = 0x14,
  /* Session management */
  AM_LIST_SESSION = 0x20,
  AM_KILL_SESSION = 0x21,
} admin_method;

typedef enum {
  AR_SUCCESS = 0x00,       // Success response
  AR_SERVFAIL = 0x01,      // General server failure
  AR_INVALID_LOGIN = 0x02, // Bad credentials
  AR_UNAUTHORIZED = 0x03,  // User lacks required permission level
  AR_UNAVAILABLE = 0x04,   // Request method is not available
  AR_BAD_REQUEST = 0x05,   // Request is ill-formed or contains invalid data
} admin_status;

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

struct admin_session {
  i32 client_fd;
  buffer in, out;

  // USER is invalid for an admin session, so 0x00 here effectively means "not
  // authenticated"
  auth_role authenticated_role;

  state_machine stm;

  admin_method request_method;
  admin_status request_status;
  union {
    union {
      void *dummy; // TODO replace with actual data struct pointers
    } request_data;
    union {
      void *dummy; // TODO replace with actual data struct pointers
    } response_data;
  };

  union {
    asd_handshake *handshake;
  } state_data;
};

/* -- Server API ------------------------------------------------------------ */

admin_server *admin_init(fd_selector s);

void admin_shutdown(admin_server *srv);

#endif
