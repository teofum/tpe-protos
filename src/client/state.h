#ifndef CLIENT_STATE_HEADER
#define CLIENT_STATE_HEADER

#include <client/client.h>
#include <client/ui.h>
#include <shared/admin_config.h>
#include <shared/types.h>

/* -- UI state -------------------------------------------------------------- */

typedef struct cs_login {
  ui_textbuf uname;
  ui_textbuf passwd;
  ui_tabindex ti;
} cs_login;

typedef struct {
  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_role role;
} cs_user;

/* -- Main state ------------------------------------------------------------ */

/**
 * Local client state. Holds UI and interaction state.
 */
typedef struct cs_client {
  cs_login login;
  admin_config_value last_config_value;
  bool has_config_value;
  admin_config_value config_snapshot[ADMIN_CONFIG_KEY_COUNT];
  bool has_config_snapshot;
  bool config_set_acknowledged;
  cs_user *users;
  usize user_count;
  bool has_user_list;
  bool user_change_acknowledged;
  // TODO ...

  const char *error;
  bool exit_requested;
} cs_client;

/* -- Init helpers ---------------------------------------------------------- */

cs_client *cs_init();
void cs_destroy(cs_client *cs);

#endif
