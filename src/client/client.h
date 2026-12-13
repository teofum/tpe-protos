#ifndef CLIENT_HEADER
#define CLIENT_HEADER

#include <shared/admin_types.h>
#include <shared/auth.h>

/* -- Types ----------------------------------------------------------------- */

typedef struct client client;

/* -- Client API ------------------------------------------------------------ */

client *cl_init();
void cl_shutdown(client *cli);

bool cl_connect(client *cli, const char *uname, const char *passwd);
void cl_disconnect(client *cli);

auth_role cl_get_role(client *cli);

#endif
