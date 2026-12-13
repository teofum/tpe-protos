#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include <curses.h>

#include <client/client.h>
#include <client/ui.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/mem.h>
#include <shared/types.h>

static bool _login(ui_textbuf *uname, ui_textbuf *passwd, ui_tabindex *ti) {
  bool ret = false;

  ui_anchor_next(UI_CENTER, UI_CENTER);
  ui_origin_next(UI_CENTER, UI_CENTER);
  ui_window((rect){0, 0, 50, 11}, "Login");
  {
    ui_tabindex_update(ti);

    rect r = {0, 0, 0};
    if (ui_textinput(r, "Username", uname, ui_tabitem(ti, 0)))
      ui_tabindex_next(ti);

    r.y += 4;
    ret = ui_maskedinput(r, "Password", passwd, ui_tabitem(ti, 1));
  }
  ui_frame_end();

  return ret;
}

int main(int argc, char *const *argv) {
  client *cli = cl_init();
  ui_init();

  ui_textbuf uname;
  ui_textbuf_init(&uname, AUTH_MAX_CREDENTIAL_LENGTH);
  ui_textbuf passwd;
  ui_textbuf_init(&passwd, AUTH_MAX_CREDENTIAL_LENGTH);

  ui_tabindex ti = ui_tabindex_create(2);

  while (true) {
    cl_select(cli);

    ui_update_input();
    ui_begin();

    switch (cl_state(cli)) {
    case CS_DISCONNECTED:
      if (_login(&uname, &passwd, &ti)) {
        cl_connect(cli, uname.buf, passwd.buf);
      }
      break;
    default:
      break;
    }

    if (cl_error(cli)) {
      attr_set(A_NORMAL, COLOR_RED, NULL);
      mvaddstr(0, 0, cl_error(cli));
    }

    ui_end();
  }

  ui_shutdown();
  cl_shutdown(cli);

  return 0;
}
