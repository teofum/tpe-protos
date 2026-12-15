#include <shared/mem.h>

#include "state.h"

#define LOGIN_UI_ITEMS 4

static void _init_login(cs_login *login) {
  ui_textbuf_init(&login->uname, AUTH_MAX_CREDENTIAL_LENGTH);
  ui_textbuf_init(&login->passwd, AUTH_MAX_CREDENTIAL_LENGTH);
  login->ti = ui_tabindex_create(LOGIN_UI_ITEMS);
}

static void _destroy_login(cs_login *login) {
  if (login->uname.buf) free(login->uname.buf);
  if (login->passwd.buf) free(login->passwd.buf);
}

cs_client *cs_init() {
  cs_client *cs = new(cs_client);

  _init_login(&cs->login);

  return cs;
}

void cs_destroy(cs_client *cs) {
  if (!cs) return;

  _destroy_login(&cs->login);

  free(cs->users);

  free(cs);
}
