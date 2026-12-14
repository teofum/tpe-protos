#include <stdbool.h>

#include <client/state.h>
#include <client/ui.h>

#include "client/client.h"
#include "client_ui.h"

/* -- Main entrypoint ------------------------------------------------------- */

void cui_main(client *cli, cs_client *cs) {
  ui_update_input();
  ui_begin();

  switch (cl_state(cli)) {
  case CS_DISCONNECTED:
    if (cui_login(&cs->login, &cs->exit_requested, !cs->error)) {
      cl_connect(cli, cs->login.uname.buf, cs->login.passwd.buf);
    }
    break;
  case CS_READY:
    cui_stats(&cs->stats);
    break;
  default:
    break;
  }

  if (cs->error) cui_error_overlay(cli, cs);

  ui_end();
}

/* -- UI screens ------------------------------------------------------------ */

bool cui_login(cs_login *l, bool *quit, bool active) {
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

void cui_stats(cs_stats *l) {
  i16 y = 0;
  ui_text((rect){0, y++}, "SESSIONS");
  ui_text((rect){2, y++}, "Total: %lu", l->data.total_sessions);
  ui_text((rect){2, y++}, "Current: %lu", l->data.current_sessions);
  ui_text((rect){2, y++}, "Max: %lu", l->data.max_sessions);
  y++;
  ui_text((rect){0, y++}, "BYTES RELAYED");
  ui_text((rect){2, y++}, "To clients: %lu", l->data.relayed_bytes_r2c);
  ui_text((rect){2, y++}, "To remote: %lu", l->data.relayed_bytes_c2r);
}

void cui_error_overlay(client *cli, cs_client *cs) {
  ui_anchor_next(UI_CENTER, UI_CENTER);
  ui_origin_next(UI_CENTER, UI_CENTER);
  ui_window((rect){0, 0, 70, 9}, "Error");
  {
    ui_text((rect){0, 0}, "%s", cs->error);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_CENTER, UI_END);
    if (ui_button((rect){0, 0, 20}, "Dismiss", true)) {
      cl_clear_error(cli);
      cs->login.ti.idx = 0;
    }
  }
  ui_frame_end();
}
