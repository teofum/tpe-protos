#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include <curses.h>

#include <client/client.h>
#include <client/state.h>
#include <client/ui.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/mem.h>
#include <shared/types.h>

static bool _login(cs_login *l, bool *quit, bool active) {
  bool ret = false;
  ui_tabindex *ti = &l->ti;

  ui_anchor_next(UI_CENTER, UI_CENTER);
  ui_origin_next(UI_CENTER, UI_CENTER);
  ui_window((rect){0, 0, 50, 13}, "Login");
  {
    ui_tabindex_update(ti);

    rect r = {0, 0, 0};
    if (ui_textinput(r, "Username", &l->uname, ui_tabitem(ti, 0) && active))
      ui_tabindex_next(ti);

    r.y += 4;
    if (ui_maskedinput(r, "Password", &l->passwd, ui_tabitem(ti, 1) && active))
      ui_tabindex_next(ti);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_END, UI_END);
    ret = ui_button((rect){-1, 0, 12}, "Log in", ui_tabitem(ti, 2) && active);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_START, UI_END);
    *quit = ui_button((rect){1, 0, 12}, "Exit", ui_tabitem(ti, 3) && active);
  }
  ui_frame_end();

  return ret;
}

int main(int argc, char *const *argv) {
  client *cli = cl_init();
  cs_client *cs = cs_init();
  ui_init();

  while (!cs->exit_requested) {
    cl_select(cli);
    const char *error = cl_error(cli);

    ui_update_input();
    ui_begin();

    switch (cl_state(cli)) {
    case CS_DISCONNECTED:
      if (_login(&cs->login, &cs->exit_requested, !error)) {
        cl_connect(cli, cs->login.uname.buf, cs->login.passwd.buf);
      }
      break;
    default:
      break;
    }

    if (error) {
      ui_anchor_next(UI_CENTER, UI_CENTER);
      ui_origin_next(UI_CENTER, UI_CENTER);
      ui_window((rect){0, 0, 70, 9}, "Error");
      {
        ui_text((rect){0, 0}, "%s", error);

        ui_anchor_next(UI_CENTER, UI_END);
        ui_origin_next(UI_CENTER, UI_END);
        if (ui_button((rect){0, 0, 20}, "Dismiss", true)) {
          cl_clear_error(cli);
          cs->login.ti.idx = 0;
        }
      }
      ui_frame_end();
    }

    ui_end();
  }

  ui_shutdown();
  cs_destroy(cs);
  cl_shutdown(cli);

  return 0;
}
