#ifndef CLIENT_HEADER
#define CLIENT_HEADER

#include <shared/admin_types.h>
#include <shared/auth.h>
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
  usize len, sent;
} client_request;

typedef struct {
  u8 *data;
  usize len, recvd;
} client_response;

/* -- Client API ------------------------------------------------------------ */

client *cl_init();
void cl_shutdown(client *cli);
bool cl_select(client *cli);

bool cl_connect(client *cli, const char *uname, const char *passwd);
void cl_disconnect(client *cli);

bool cl_request(client *cli, client_request *req);

auth_role cl_get_role(client *cli);
client_state cl_state(client *cli);
const char *cl_error(client *cli);

void cl_clear_error(client *cli);

#endif
