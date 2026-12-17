#ifndef CLIENT_HEADER
#define CLIENT_HEADER

#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/selector.h>
#include <shared/types.h>

/* -- Types ----------------------------------------------------------------- */

typedef enum {
  CS_DISCONNECTED,
  CS_CONNECT,
  CS_HANDSHAKE,
  CS_READY,
  N_CLIENT_STATES,
} client_state;

typedef struct client client;

typedef struct {
  u8 *data;
  usize len;
} client_request;

typedef struct {
  admin_method method;
  admin_status status;
  u32 dlen;
  u8 *data;
} client_response;

/* -- Client API ------------------------------------------------------------ */

client *cl_init(fd_selector s);
void cl_shutdown(client *cli);
bool cl_select(client *cli);

void cl_set_server(client *cli, const char *address, u16 port);

bool cl_connect(client *cli, const char *uname, const char *passwd);
void cl_disconnect(client *cli);

/**
 * Queue a request to be sent to the server. Takes ownership of the request
 * data if successful; otherwise caller retains ownership.
 */
bool cl_push_request(client *cli, client_request *req);
bool cl_pop_response(client *cli, client_response *out_res);

auth_role cl_get_role(client *cli);
const char *cl_get_username(client *cli);
client_state cl_state(client *cli);
const char *cl_error(client *cli);

void cl_clear_error(client *cli);

#endif
