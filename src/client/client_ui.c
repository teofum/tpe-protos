#include <curses.h>
#include <stdbool.h>
#include <wchar.h>

#include <client/client.h>
#include <client/state.h>
#include <client/ui.h>
#include <shared/circular_buffer.h>
#include <shared/types.h>

#include "client_ui.h"

#define HIST_BYTES_SCALE (1024 * 16)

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

static u32 _get_history_c2r(void *data, usize i) {
  cbuffer(cs_stats_history) *hist = data;
  return cb_peek_back(hist, i)->c2r / HIST_BYTES_SCALE;
}

static u32 _get_history_r2c(void *data, usize i) {
  cbuffer(cs_stats_history) *hist = data;
  return cb_peek_back(hist, i)->r2c / HIST_BYTES_SCALE;
}

void cui_stats(cs_stats *l) {
  ui_frame_begin((rect){0, 0, 0, 24}, UI_FRAME_BORDER, (vec2i){0, 0});
  ui_anchor(UI_END, UI_CENTER);
  {
    usize hlen = cb_len(&l->history);

    ui_origin_next(UI_END, UI_START);
    ui_hline(0, 0, 0);
    ui_origin_next(UI_END, UI_START);
    ui_text((rect){-32, 0}, "client⇢remote▲▼remote⇢client");

    ui_origin_next(UI_END, UI_END);
    ui_histogram((rect){-30, -1, 0, 5}, hlen, &l->history, _get_history_c2r);
    ui_origin_next(UI_END, UI_START);
    ui_histogram((rect){-30, 1, 0, 5}, hlen, &l->history, _get_history_r2c);

    ui_origin_next(UI_START, UI_CENTER);
    ui_frame_begin((rect){-29, 0, 31, 20}, UI_FRAME_BORDER, (vec2i){2, 1});
    ui_anchor(UI_START, UI_START);
    {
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
    ui_anchor(UI_END, UI_CENTER);
    ui_frame_end();
  }
  ui_anchor(UI_START, UI_START);
  ui_frame_end();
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
