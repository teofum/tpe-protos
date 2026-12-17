#include <curses.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include <client_shared/client.h>
#include <client/state.h>
#include <client/ui.h>
#include <shared/circular_buffer.h>
#include <shared/socks_types.h>
#include <shared/timer.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "client/request.h"
#include "client_ui.h"
#include "shared/auth.h"
#include "shared/log_types.h"
#include "shared/time_utils.h"

#define HIST_SCALE (1024 * 32) // Number in KiB/s where the histogram tops out
#define STATS_WINDOW_WIDTH 42

#define CONFIG_WINDOW_WIDTH 60
#define CONFIG_WINDOW_HEIGHT 23
#define CONFIG_COLUMN_GAP 2
#define CONFIG_WINDOW_BORDER_PADDING 6 // 2 * (window border + padding)

#define LOGS_YEAR_WIDTH 8 // 4 digits + 2 arrows + 2 border columns
#define LOGS_NUM_WIDTH 6  // 2 digits + 2 arrows + 2 border columns
#define LOGS_FILTER_WIDTH (LOGS_YEAR_WIDTH + LOGS_NUM_WIDTH * 4 + 4)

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
  case CS_READY: {
    ui_frame_begin((rect){0, 0, 0, -1}, UI_FRAME_NONE, (vec2i){0, 0});
    switch (cs->active_panel) {
    case P_DASHBOARD:
      cui_dashboard(cli, cs);
      break;
    case P_LOGS:
      cui_logs(cli, cs, !cs->error);
      break;
    case P_SESSIONS:
      cui_sessions(cli, cs, !cs->error);
      break;
    case P_USERS:
      cui_users(cli, cs, !cs->error);
      break;
    case P_CONFIG:
      cui_config(cli, cs, !cs->error);
      break;
    }
    ui_frame_end();

    cui_statusline(cli, cs, !cs->error);
    break;
  }
  case CS_CONNECT:
  case CS_HANDSHAKE:
    ui_anchor_next(UI_CENTER, UI_CENTER);
    ui_origin_next(UI_CENTER, UI_CENTER);
    ui_text((rect){0, 0, 0, 1}, "Connecting...");
    break;
  default:
    break;
  }

  if (cs->error) cui_error_overlay(cli, cs);

  ui_end();
}

/* -- UI screens ------------------------------------------------------------ */

/* -- Login ----------------------------------------------------------------- */

bool cui_login(cs_login *l, bool *quit, bool active) {
  bool ret = false;
  ui_tabindex *ti = &l->ti;

  ui_anchor_next(UI_CENTER, UI_CENTER);
  ui_origin_next(UI_CENTER, UI_CENTER);
  ui_window((rect){0, 0, 50, 13}, "login", (vec2i){2, 1});
  {
    ui_tabindex_update(ti);

    rect r = {0, 0, 0};
    if (ui_textinput(r, "username", &l->uname, ui_tabitem(ti, 0) && active))
      ui_tabindex_next(ti);

    r.y += 4;
    if (ui_maskedinput(r, "password", &l->passwd, ui_tabitem(ti, 1) && active))
      ui_tabindex_next(ti);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_END, UI_END);
    ui_disabled(l->uname.len == 0 || l->passwd.len == 0);
    ret = ui_button((rect){-1, -1, 12}, "log in", ui_tabitem(ti, 2) && active);
    ui_end_disabled();

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_START, UI_END);
    *quit = ui_button((rect){1, -1, 12}, "exit", ui_tabitem(ti, 3) && active);
  }
  ui_frame_end();

  return ret;
}

/* -- Shared statusline/nav help -------------------------------------------- */

void cui_statusline(client *cli, cs_client *cs, bool active) {
  bool is_admin = cl_get_role(cli) == ROLE_ADMIN;

  ui_anchor_next(UI_START, UI_END);
  ui_frame_begin((rect){0, -1, 0, 1}, UI_FRAME_NONE, (vec2i){0, 0});
  {
    ui_text((rect){1, 0}, "quit");
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){1, 0}, A_BOLD, "q");

    for_range(i, 0, 5) {
      if (i == P_CONFIG && !is_admin) continue;

      ui_text((rect){12 + i * 12, 0}, cs_ui_panel_name[i]);
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a(
        (rect){12 + i * 12, 0},
        A_BOLD,
        (const char[]){cs_ui_panel_name[i][0], 0}
      );
    }
  }
  ui_frame_end();

  if (active) {
    if (ui_take_char('q')) cs->exit_requested = true;
    if (ui_take_char('d')) cs_switch_panel(cli, cs, P_DASHBOARD);
    if (ui_take_char('l')) cs_switch_panel(cli, cs, P_LOGS);
    if (ui_take_char('s')) cs_switch_panel(cli, cs, P_SESSIONS);
    if (ui_take_char('u')) cs_switch_panel(cli, cs, P_USERS);
    if (is_admin && ui_take_char('c')) cs_switch_panel(cli, cs, P_CONFIG);
  }
}

/* -- Dashboard ------------------------------------------------------------- */

void cui_dashboard(client *cli, cs_client *cs) {
  vec2i avail = ui_avail((vec2i){0, 0});
  i16 h = avail.y >= 32 ? 15 : 0;
  i16 w = avail.x >= 80 ? 30 : 0;

  ui_frame_begin((rect){0, 0, 0, h}, UI_FRAME_NONE, (vec2i){0, 0});
  cui_stats(&cs->stats);
  ui_frame_end();

  if (avail.y >= 32) {
    if (avail.x >= 80) {
      ui_frame_begin((rect){0, h, w, 0}, UI_FRAME_NONE, (vec2i){0, 0});
      cui_stats_breakdown(&cs->stats);
      ui_frame_end();
    }
    ui_frame_begin((rect){w, h, 0, 0}, UI_FRAME_NONE, (vec2i){0, 0});
    cui_live_logs(cli, cs);
    ui_frame_end();
  }
}

static u32 _get_history_c2r(void *data, usize i, u16 h) {
  cbuffer(cs_stats_history) *hist = data;
  return cb_peek_back(hist, i)->c2r / 1024 * h / HIST_SCALE;
}

static u32 _get_history_r2c(void *data, usize i, u16 h) {
  cbuffer(cs_stats_history) *hist = data;
  return cb_peek_back(hist, i)->r2c / 1024 * h / HIST_SCALE;
}

static void
_human_readable_bytes(u64 bytes, u64 *out, const char **out_unit, u64 scale) {
  static const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
  usize i;
  for (i = 0; i < 5 && bytes >= 1024 * scale; i++) bytes = bytes >> 10;
  *out = bytes;
  *out_unit = units[i];
}

void cui_stats(cs_stats *l) {
  i16 w = STATS_WINDOW_WIDTH;

  ui_window((rect){0, 0}, "stats", (vec2i){0, 0});
  {
    // Timer interval adjust
    u64 iv = timer_get_interval(&l->timer);
    ui_anchor(UI_END, UI_START);
    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-10, -1}, "┐       ┌");
    ui_color_next(iv < STATS_TIMER_MAX ? COLOR_HIGHLIGHT : COLOR_DIM);
    ui_text_a((rect){-3, -1}, iv < STATS_TIMER_MAX ? A_BOLD : A_NORMAL, "+");
    ui_color_next(iv > STATS_TIMER_MIN ? COLOR_HIGHLIGHT : COLOR_DIM);
    ui_text_a((rect){-9, -1}, iv > STATS_TIMER_MIN ? A_BOLD : A_NORMAL, "-");
    ui_origin_next(UI_END, UI_START);
    ui_text(
      (rect){-4, -1},
      "%lu%s",
      iv >= 1000 ? iv / 1000 : iv,
      iv >= 1000 ? "s " : "ms"
    );

    if (iv > STATS_TIMER_MIN && ui_take_char('-')) {
      timer_set_interval(&l->timer, iv / 2);
    } else if (iv < STATS_TIMER_MAX && ui_take_char('+')) {
      timer_set_interval(&l->timer, iv * 2);
    }

    // Relayed data histogram
    ui_anchor(UI_END, UI_CENTER);
    ui_origin_next(UI_END, UI_START);
    ui_color_next(COLOR_WIN_BORDER);
    ui_hline(-1, 0, 0);
    ui_text((rect){-w - 32, 0}, "client→remote");
    ui_text((rect){-w - 18, 0}, "▲▼");
    ui_text((rect){-w - 15, 0}, "remote→client");

    usize hlen = cb_len(&l->history);
    ui_origin_next(UI_END, UI_END);
    ui_histogram((rect){-w - 1, -1, 0, 0}, hlen, &l->history, _get_history_c2r);
    ui_origin_next(UI_END, UI_START);
    ui_histogram((rect){-w - 1, 1, 0, 0}, hlen, &l->history, _get_history_r2c);

    // Basic stats window
    ui_origin_next(UI_START, UI_CENTER);
    ui_frame_begin((rect){-w, 0, w, 7}, UI_FRAME_BORDER, (vec2i){1, 0});
    ui_anchor(UI_START, UI_START);
    {
      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){0, -1}, "┐        ┌");
      ui_color_next(COLOR_WIN_TITLE);
      ui_text_a((rect){1, -1}, A_BOLD, "sessions");

      i16 y = 0;
      ui_text((rect){0, y++}, "current: %3lu", l->data.current_sessions);
      ui_text((rect){0, y++}, "max:     %3lu", l->data.max_sessions);
      ui_text((rect){0, y++}, "total:   %3lu", l->data.total_sessions);

      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){16, -1}, "┐            ┌");
      ui_color_next(COLOR_WIN_TITLE);
      ui_text_a((rect){17, -1}, A_BOLD, "data relayed");

      u64 number;
      const char *unit;
      y = 0;
      ui_color_next(COLOR_DIM);
      ui_text((rect){16, y++}, "to remote   to client");
      _human_readable_bytes(l->data.relayed_bytes_c2r, &number, &unit, 16);
      ui_color_next(number == 0 ? COLOR_DIM : COLOR_DEFAULT);
      ui_text((rect){16, y}, "%6lu %s", number, unit);
      _human_readable_bytes(l->data.relayed_bytes_r2c, &number, &unit, 16);
      ui_color_next(number == 0 ? COLOR_DIM : COLOR_DEFAULT);
      ui_text((rect){28, y++}, "%6lu %s", number, unit);

      cs_stats_history *h0 = cb_peek_back(&l->history, 0);
      number = 0;
      unit = "B";
      if (h0) _human_readable_bytes(h0->c2r, &number, &unit, 2);
      ui_color_next(number == 0 ? COLOR_DIM : COLOR_DEFAULT);
      ui_text((rect){16, y}, "%4lu %s/s", number, unit);
      if (h0) _human_readable_bytes(h0->r2c, &number, &unit, 2);
      ui_color_next(number == 0 ? COLOR_DIM : COLOR_DEFAULT);
      ui_text((rect){28, y++}, "%4lu %s/s", number, unit);

      ui_anchor_next(UI_START, UI_CENTER);
      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-2, 0}, "┤");

      ui_anchor(UI_START, UI_END);
      ui_text((rect){0, -1}, "load");
      ui_progress((rect){5, -1, 32}, l->data.current_sessions, 512);
    }
    ui_anchor(UI_END, UI_CENTER);
    ui_frame_end();

    ui_anchor_next(UI_START, UI_CENTER);
    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-1, 0}, "├");
  }
  ui_anchor(UI_START, UI_START);
  ui_frame_end();
}

void cui_stats_breakdown(cs_stats *l) {
  ui_window((rect){0, 0}, "session status", (vec2i){1, 0});
  {
    u64 finished = l->data.total_sessions - l->data.current_sessions;
    i16 y = 0;
    ui_color_next(COLOR_DIM);
    ui_text((rect){0, y}, "finished total");
    ui_color_next(finished > 0 ? COLOR_DEFAULT : COLOR_DIM);
    ui_text((rect){20, y++}, "%6lu", finished);
    y++;
    for (socks_status s = 0; s < N_SOCKS_STATUSES; s++) {
      u32 color = s == S5R_SERVFAIL ? RGB(5, 1, 1) : COLOR_DEFAULT;
      ui_color_next(COLOR_DIM);
      ui_text((rect){0, y}, "%s", socks_status_name[s]);
      ui_color_next(l->data.replies_by_status[s] > 0 ? color : COLOR_DIM);
      ui_text((rect){20, y++}, "%6lu", l->data.replies_by_status[s]);
    }
    y++;
    ui_color_next(COLOR_DIM);
    ui_text((rect){0, y}, "auth failed");
    ui_color_next(l->data.auth_fail_sessions > 0 ? COLOR_DEFAULT : COLOR_DIM);
    ui_text((rect){20, y++}, "%6lu", l->data.auth_fail_sessions);
    ui_color_next(COLOR_DIM);
    ui_text((rect){0, y}, "handshake failed");
    ui_color_next(l->data.no_method_sessions > 0 ? COLOR_DEFAULT : COLOR_DIM);
    ui_text((rect){20, y++}, "%6lu", l->data.no_method_sessions);
    ui_color_next(COLOR_DIM);
    ui_text((rect){0, y}, "aborted");
    ui_color_next(l->data.aborted_sessions > 0 ? RGB(5, 3, 1) : COLOR_DIM);
    ui_text((rect){20, y++}, "%6lu", l->data.aborted_sessions);
  }
  ui_frame_end();
}

static i32 _log_type_color[] = {
  [LOG_TYPE_AUTH] = RGB(1, 3, 5),
  [LOG_TYPE_CONNECT] = RGB(2, 5, 3),
  [LOG_TYPE_CLOSE] = RGB(3, 2, 4),
  [LOG_TYPE_ADMIN] = RGB(5, 1, 4),
  [LOG_TYPE_POP3_CRED] = RGB(5, 4, 2),
};

static const char *_log_type_checkbox_label[] = {
  [LOG_TYPE_AUTH] = "auth",
  [LOG_TYPE_CONNECT] = "connect",
  [LOG_TYPE_CLOSE] = "close",
  [LOG_TYPE_ADMIN] = "admin",
  [LOG_TYPE_POP3_CRED] = "pop3",
};

static u16 _logs_pmax(i16 avail_h) {
  return (u16) min(LOGS_MAX, max(1, avail_h));
}

static void _draw_logs_body(cs_logs *l, vec2i avail) {
  i16 log_bottom = avail.y;
  i16 text_x = 37;
  i16 text_w = max(1, avail.x - text_x);
  i16 y = 0;

  for_range(i, 0, l->n_records) {
    if (y >= log_bottom) break;

    cs_log_record *r = &l->records[i];

    char time_iso[TIMESTAMP_MIN_BUF_SIZE];
    format_timestamp_ms(r->timestamp_ms, time_iso);

    ui_text((rect){0, y}, "%19s", time_iso);
    ui_text((rect){20, y}, "%6lu", r->session_id);
    ui_color_next(_log_type_color[r->type]);
    ui_text_a((rect){27, y}, A_BOLD, "%-10s", log_type_name[r->type]);

    rect trect = {text_x, y, text_w, log_bottom - y};
    u16 lines = 1;
    switch (r->type) {
    case LOG_TYPE_AUTH: {
      if (r->auth.result == LOG_AUTH_OK) {
        lines = ui_text_wrap(
          trect,
          "%s logged in from %s:%d",
          r->auth.uname,
          r->auth.client.addr,
          r->auth.client.port
        );
      } else {
        ui_color_next(RGB(5, 2, 2));
        lines = ui_text_wrap(
          trect,
          "failed auth attempt for %s from %s:%d (%s)",
          r->auth.uname,
          r->auth.client.addr,
          r->auth.client.port,
          log_auth_result_name[r->auth.result]
        );
      }
      break;
    }
    case LOG_TYPE_CLOSE: {
      char relayed_str[100] = {0};
      if (r->close.bytes_c2r > 0 || r->close.bytes_r2c > 0) {
        u64 num_c2r, num_r2c;
        const char *unit_c2r, *unit_r2c;
        _human_readable_bytes(r->close.bytes_c2r, &num_c2r, &unit_c2r, 1);
        _human_readable_bytes(r->close.bytes_r2c, &num_r2c, &unit_r2c, 1);
        snprintf(
          relayed_str,
          sizeof(relayed_str),
          ", relayed %lu%s/%lu%s",
          num_c2r,
          unit_c2r,
          num_r2c,
          unit_r2c
        );
      }
      lines = ui_text_wrap(
        trect,
        "closed after %lums in state %s (%s%s)",
        r->close.duration_ms,
        cs_session_state_name[r->close.last_state],
        log_close_reason_name[r->close.reason],
        relayed_str
      );
      break;
    }
    case LOG_TYPE_CONNECT: {
      if (r->connect.status == S5R_SUCCESS) {
        lines = ui_text_wrap(
          trect,
          "connected to %s:%d (%s)",
          r->connect.target.addr,
          r->connect.target.port,
          r->connect.connected.addr
        );
      } else {
        ui_color_next(RGB(5, 2, 2));
        lines = ui_text_wrap(
          trect,
          "connection to %s:%d failed (%s)",
          r->connect.target.addr,
          r->connect.target.port,
          socks_status_name[r->connect.status]
        );
      }
      break;
    }
    case LOG_TYPE_ADMIN: {
      // Currently unused; reserved.
      break;
    }
    case LOG_TYPE_POP3_CRED: {
      lines = ui_text_wrap(
        trect,
        "pop3 credentials %s:%s for %s:%d from %s:%d",
        r->pop3_cred.uname,
        r->pop3_cred.password,
        r->pop3_cred.target.addr,
        r->pop3_cred.target.port,
        r->pop3_cred.client.addr,
        r->pop3_cred.client.port
      );
      break;
    }
    }
    y += (i16) lines;
  }

  if (!l->reached_end && avail.y > 1) {
    ui_color_next(COLOR_HIGHLIGHT);
    ui_anchor_next(UI_CENTER, UI_START);
    ui_origin_next(UI_CENTER, UI_START);
    ui_text((rect){0, -1}, "newer logs available (m)");
  }
}

void cui_live_logs(client *cli, cs_client *cs) {
  cs_logs *l = &cs->live_logs;
  ui_window((rect){0, 0}, "server log", (vec2i){1, 0});
  {
    ui_anchor(UI_END, UI_START);
    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-21, -1}, "┐    ┌");
    ui_text((rect){-20, -1}, "more");
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){-20, -1}, A_BOLD, "m");

    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-14, -1}, "┐   ┌");
    ui_text((rect){-13, -1}, "top");
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){-13, -1}, A_BOLD, "t");

    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-8, -1}, "┐      ┌");
    ui_text((rect){-7, -1}, "live");
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){-5, -1}, A_BOLD, "v");
    if (cs->live_logs.timer.mode == TIMER_ENABLED) {
      ui_color_next(COLOR_HIGHLIGHT);
      ui_spinner((rect){-2, -1});
    } else {
      ui_text((rect){-2, -1}, "X");
    }

    ui_anchor(UI_START, UI_START);
  }

  vec2i avail = ui_avail((vec2i){0, 0});
  u16 pmax = _logs_pmax(avail.y);

  if (!l->loaded) {
    ui_anchor_next(UI_CENTER, UI_CENTER);
    ui_origin_next(UI_CENTER, UI_CENTER);
    ui_text((rect){0, 0, 0, 1}, "Fetching logs...");
  } else {
    _draw_logs_body(l, avail);
  }
  ui_frame_end();

  if (ui_take_char('m')) {
    req_logs_live_poll(cli, cs, pmax);
  } else if (ui_take_char('t')) {
    cs_logs_reset_live(cs);
    req_logs_live_poll(cli, cs, pmax);
  } else if (ui_take_char('v')) {
    cs_logs_toggle_live(cs);
  }
}

static void
_logs_date_row(cs_logs_ui *ui, bool from, i16 y, u16 tab_base, bool active) {
  ui_numbuf *year = from ? &ui->from_year : &ui->to_year;
  ui_numbuf *month = from ? &ui->from_month : &ui->to_month;
  ui_numbuf *day = from ? &ui->from_day : &ui->to_day;
  ui_numbuf *hour = from ? &ui->from_hour : &ui->to_hour;
  ui_numbuf *minute = from ? &ui->from_minute : &ui->to_minute;

  rect r = {0, y, LOGS_YEAR_WIDTH, 0};
  ui_numinput(r, "year", year, active && ui_tabitem(&ui->ti, tab_base));

  r.x += LOGS_YEAR_WIDTH;
  r.w = LOGS_NUM_WIDTH;
  ui_numinput(r, "mon", month, active && ui_tabitem(&ui->ti, tab_base + 1));

  r.x += LOGS_NUM_WIDTH;
  ui_numinput(r, "day", day, active && ui_tabitem(&ui->ti, tab_base + 2));

  r.x += LOGS_NUM_WIDTH;
  ui_numinput(r, "hour", hour, active && ui_tabitem(&ui->ti, tab_base + 3));

  r.x += LOGS_NUM_WIDTH;
  ui_numinput(r, "min", minute, active && ui_tabitem(&ui->ti, tab_base + 4));
}

static void
_logs_fetch_from_start(client *cli, cs_client *cs, cs_logs_ui *ui, u16 pmax) {
  if (cs_logs_busy(cs)) return;

  cs_log_filter filter;
  cs_logs_ui_build_filter(ui, &filter);
  cs_logs_start_query(cs, &filter);
  req_logs_page(cli, cs, CS_LOGS_FILL_REPLACE, pmax);
}

static void
_logs_type_checkbox(cs_logs_ui *ui, log_type type, i16 y, bool active) {
  usize checked_count = 0;
  for (i32 t = LOG_TYPE_AUTH; t <= LOG_TYPE_POP3_CRED; t++) {
    if (ui->types[t]) checked_count++;
  }

  bool checked = ui->types[type];
  if (
    ui_checkbox((rect){0, y}, _log_type_checkbox_label[type], &checked, active)
  ) {
    if (!checked && checked_count <= 1) return;
    ui->types[type] = checked;
  }
}

void cui_logs(client *cli, cs_client *cs, bool active) {
  cs_logs *l = &cs->query_logs;
  cs_logs_ui *ui = &cs->logs_ui;
  ui_tabindex *ti = &ui->ti;
  bool apply = false;
  bool reset = false;

  ui_window((rect){0, 0, LOGS_FILTER_WIDTH, 0}, "filters", (vec2i){1, 0});
  {
    ui_tabindex_update(ti);
    cs_logs_ui_update_bounds(ui);

    i16 y = 0;
    ui_checkbox(
      (rect){0, y++},
      "time from",
      &ui->from_enabled,
      active && ui_tabitem(ti, 0)
    );
    _logs_date_row(ui, true, y, 1, active);
    y += 3;

    ui_checkbox(
      (rect){0, y++},
      "time to",
      &ui->to_enabled,
      active && ui_tabitem(ti, 6)
    );
    _logs_date_row(ui, false, y, 7, active);
    y += 3;

    for (i32 type = LOG_TYPE_AUTH; type <= LOG_TYPE_POP3_CRED; type++) {
      _logs_type_checkbox(
        ui,
        type,
        y++,
        active && ui_tabitem(ti, (u16) (12 + type - LOG_TYPE_AUTH))
      );
    }

    if (
      ui_textinput(
        (rect){0, y},
        "username",
        &ui->username,
        active && ui_tabitem(ti, 17)
      )
    )
      ui_tabindex_next(ti);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_END, UI_END);
    apply =
      ui_button((rect){-1, -1, 10}, "apply", active && ui_tabitem(ti, 18));

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_START, UI_END);
    reset = ui_button((rect){1, -1, 10}, "reset", active && ui_tabitem(ti, 19));
  }
  ui_frame_end();

  u16 pmax = 1;
  ui_window((rect){LOGS_FILTER_WIDTH, 0, 0, 0}, "server log", (vec2i){1, 0});
  {
    ui_anchor(UI_END, UI_START);
    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-22, -1}, "┐     ┌");
    ui_text((rect){-21, -1}, "begin");
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){-21, -1}, A_BOLD, "b");

    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-14, -1}, "┐    ┌");
    ui_text((rect){-13, -1}, "more");
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){-13, -1}, A_BOLD, "m");

    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){-7, -1}, "┐     ┌");
    ui_text((rect){-6, -1}, "reset");
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){-6, -1}, A_BOLD, "r");
    ui_anchor(UI_START, UI_START);

    vec2i avail = ui_avail((vec2i){0, 0});
    pmax = _logs_pmax(avail.y);

    if (!l->loaded) {
      ui_anchor_next(UI_CENTER, UI_CENTER);
      ui_origin_next(UI_CENTER, UI_CENTER);
      ui_text(
        (rect){0, 0, 0, 1},
        l->poll_pending ? "Fetching logs..." : "No logs loaded; apply filters"
      );
    } else {
      _draw_logs_body(l, avail);
    }
  }
  ui_frame_end();

  if (active && ui_take_char('b')) {
    _logs_fetch_from_start(cli, cs, ui, pmax);
  } else if (active && ui_take_char('m')) {
    req_logs_page(cli, cs, CS_LOGS_FILL_PREPEND, pmax);
  } else if (active && ui_take_char('r')) {
    cs_logs_ui_clear(ui);
  }

  if (apply) {
    _logs_fetch_from_start(cli, cs, ui, pmax);
  } else if (reset) {
    cs_logs_ui_clear(ui);
  }
}

/* -- Sessions -------------------------------------------------------------- */

static u8 _sessions_pmax(i16 avail_h) {
  i16 available = avail_h - 1;
  if (available < 1) available = 1;
  return (u8) min(SESSIONS_MAX, available);
}

void cui_sessions(client *cli, cs_client *cs, bool active) {
  cs_sessions *s = &cs->sessions;
  cs_sessions_ui *ui = &cs->sessions_ui;
  bool is_admin = cl_get_role(cli) == ROLE_ADMIN;

  usize count = s->n_records;
  if ((usize) ui->ti.n_items != count) {
    ui->ti.n_items = (u16) count;
    if (ui->ti.idx >= ui->ti.n_items)
      ui->ti.idx = count ? (u16) (count - 1) : 0;
  }

  if (active && ui->ti.n_items > 0) {
    ui_tabindex_update(&ui->ti);
    if (ui_take_char(KEY_DOWN)) {
      ui_tabindex_next(&ui->ti);
    } else if (ui_take_char(KEY_UP)) {
      ui_tabindex_prev(&ui->ti);
    }
  }

  if (ui->ti.n_items == 0) {
    ui->ti.idx = 0;
  } else if (ui->ti.idx >= ui->ti.n_items) {
    ui->ti.idx = ui->ti.n_items - 1;
  }

  cs_session_record *selected =
    ui->ti.n_items > 0 ? &s->records[ui->ti.idx] : NULL;

  vec2i avail;
  ui_window((rect){0, 0}, "sessions", (vec2i){2, 1});
  {
    avail = ui_avail((vec2i){0, 0});

    if (is_admin) {
      ui_anchor(UI_END, UI_START);
      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-30, -2}, "┐    ┌");
      ui_text((rect){-29, -2}, "kill");
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a((rect){-29, -2}, A_BOLD, "k");

      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-23, -2}, "┐       ┌");
      ui_text((rect){-22, -2}, "refresh");
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a((rect){-22, -2}, A_BOLD, "r");

      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-13, -2}, "┐    ┌");
      ui_text((rect){-12, -2}, "more");
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a((rect){-12, -2}, A_BOLD, "m");

      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-6, -2}, "┐     ┌");
      ui_text((rect){-5, -2}, "begin");
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a((rect){-5, -2}, A_BOLD, "b");
      ui_anchor(UI_START, UI_START);
    } else {
      ui_anchor(UI_END, UI_START);
      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-23, -2}, "┐       ┌");
      ui_text((rect){-22, -2}, "refresh");
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a((rect){-22, -2}, A_BOLD, "r");

      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-13, -2}, "┐    ┌");
      ui_text((rect){-12, -2}, "more");
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a((rect){-12, -2}, A_BOLD, "m");

      ui_color_next(COLOR_WIN_BORDER);
      ui_text((rect){-6, -2}, "┐     ┌");
      ui_text((rect){-5, -2}, "begin");
      ui_color_next(COLOR_HIGHLIGHT);
      ui_text_a((rect){-5, -2}, A_BOLD, "b");
      ui_anchor(UI_START, UI_START);
    }

    i16 y = 0;
    ui_color_next(COLOR_DIM);
    ui_text_a(
      (rect){0, y++},
      A_BOLD,
      "%8s %-10s %-20s %-40s %-5s %-40s %-5s",
      "id",
      "state",
      "username",
      "client",
      "port",
      "remote",
      "port"
    );

    i16 rows = avail.y > 0 ? avail.y - 1 : 0;
    for_range(i, 0, min(s->n_records, (usize) rows)) {
      cs_session_record *sr = &s->records[i];
      i16 row_y = y++;
      if (i == ui->ti.idx) {
        char line[1024];
        snprintf(
          line,
          sizeof line,
          "%8lu %-10s %-20s %-40s %-5u %-40s %-5u",
          sr->session_id,
          cs_session_state_name[sr->state],
          sr->uname,
          sr->client_addr,
          sr->client_port,
          sr->remote_addr,
          sr->remote_port
        );
        i32 max_w = avail.x > 0 ? avail.x : 0;
        if ((usize) max_w < sizeof line && strlen(line) > (usize) max_w)
          line[max_w] = '\0';
        ui_color_next(BG(COLOR_HIGHLIGHT));
        ui_text((rect){0, row_y, avail.x}, "%-*s", max_w, line);
      } else {
        ui_text(
          (rect){0, row_y},
          "%8lu %-10d %-20s %-40s %-5u %-40s %-5u",
          sr->session_id,
          sr->state,
          sr->uname,
          sr->client_addr,
          sr->client_port,
          sr->remote_addr,
          sr->remote_port
        );
        ui_color_next(cs_session_state_color[sr->state]);
        ui_text((rect){9, row_y}, "%-10s", cs_session_state_name[sr->state]);
      }
    }
  }
  ui_frame_end();

  u8 pmax = _sessions_pmax(avail.y);
  if (active && is_admin && selected && ui_take_char('k')) {
    req_kill_session(cli, selected->session_id);
  } else if (ui_take_char('r'))
    req_sessions(cli, pmax, s->n_records > 0 ? s->records[0].session_id : 0);
  else if (ui_take_char('b'))
    req_sessions(cli, pmax, 0);
  else if (ui_take_char('m'))
    req_sessions(cli, pmax, s->cursor);
}

/* -- Users ----------------------------------------------------------------- */

static void _users_open_dialog(
  cs_client *cs,
  cs_user_dialog dialog,
  const cs_user *target
) {
  cs_users_ui *ui = &cs->users_ui;
  ui->dialog = dialog;
  ui->target[0] = '\0';
  if (target) { strlcpy(ui->target, target->username, sizeof ui->target); }

  switch (dialog) {
  case CS_USER_DIALOG_NEW:
    ui_textbuf_clear(&ui->username);
    ui_textbuf_clear(&ui->password);
    ui->role = ROLE_USER;
    ui->dialog_ti = ui_tabindex_create(7);
    break;
  case CS_USER_DIALOG_PASSWD:
    ui_textbuf_clear(&ui->password);
    ui->dialog_ti = ui_tabindex_create(3);
    break;
  case CS_USER_DIALOG_ROLE:
    ui->role = target ? target->role : ROLE_USER;
    ui->dialog_ti = ui_tabindex_create(5);
    break;
  case CS_USER_DIALOG_DELETE:
    ui->dialog_ti = ui_tabindex_create(2);
    break;
  default:
    break;
  }
}

static void _users_role_checkbox(
  cs_users_ui *ui,
  auth_role role,
  i16 x,
  i16 y,
  bool active
) {
  bool checked = ui->role == role;
  if (ui_checkbox((rect){x, y}, auth_role_name(role), &checked, active)) {
    if (checked) ui->role = role;
  }
}

static void _users_dialog_buttons(
  ui_tabindex *ti,
  bool active,
  u16 cancel_idx,
  u16 confirm_idx,
  const char *confirm_label,
  bool *cancel,
  bool *confirm
) {
  ui_anchor_next(UI_CENTER, UI_END);
  ui_origin_next(UI_END, UI_END);
  *cancel = ui_button(
    (rect){-1, -1, 10},
    "cancel",
    active && ui_tabitem(ti, cancel_idx)
  );

  ui_anchor_next(UI_CENTER, UI_END);
  ui_origin_next(UI_START, UI_END);
  *confirm = ui_button(
    (rect){1, -1, 10},
    confirm_label,
    active && ui_tabitem(ti, confirm_idx)
  );
}

static void _users_draw_dialog(client *cli, cs_client *cs, bool active) {
  cs_users_ui *ui = &cs->users_ui;
  cs_user_dialog dialog = ui->dialog;
  if (dialog == CS_USER_DIALOG_NONE) return;

  ui_tabindex *ti = &ui->dialog_ti;
  if (active) ui_tabindex_update(ti);

  rect wr;
  const char *title;
  switch (dialog) {
  case CS_USER_DIALOG_NEW:
    wr = (rect){0, 0, 38, 15};
    title = "new user";
    break;
  case CS_USER_DIALOG_PASSWD:
    wr = (rect){0, 0, 38, 9};
    title = "change password";
    break;
  case CS_USER_DIALOG_ROLE:
    wr = (rect){0, 0, 38, 8};
    title = "change role";
    break;
  case CS_USER_DIALOG_DELETE:
    wr = (rect){0, 0, 46, 9};
    title = "delete user";
    break;
  default:
    return;
  }

  ui_anchor_next(UI_CENTER, UI_CENTER);
  ui_origin_next(UI_CENTER, UI_CENTER);
  ui_window(wr, title, (vec2i){2, 1});

  bool cancel = false;
  bool confirm = false;

  switch (dialog) {
  case CS_USER_DIALOG_NEW: {
    i16 y = 0;
    if (
      ui_textinput(
        (rect){0, y},
        "username",
        &ui->username,
        active && ui_tabitem(ti, 0)
      )
    )
      ui_tabindex_next(ti);

    y += 4;
    if (
      ui_maskedinput(
        (rect){0, y},
        "password",
        &ui->password,
        active && ui_tabitem(ti, 1)
      )
    )
      ui_tabindex_next(ti);

    y += 4;
    _users_role_checkbox(ui, ROLE_USER, 0, y, active && ui_tabitem(ti, 2));
    _users_role_checkbox(ui, ROLE_MONITOR, 9, y, active && ui_tabitem(ti, 3));
    _users_role_checkbox(ui, ROLE_ADMIN, 20, y, active && ui_tabitem(ti, 4));
    _users_dialog_buttons(ti, active, 5, 6, "ok", &cancel, &confirm);
    break;
  }
  case CS_USER_DIALOG_PASSWD:
    if (
      ui_maskedinput(
        (rect){0, 0},
        "new password",
        &ui->password,
        active && ui_tabitem(ti, 0)
      )
    )
      ui_tabindex_next(ti);
    _users_dialog_buttons(ti, active, 1, 2, "ok", &cancel, &confirm);
    break;
  case CS_USER_DIALOG_ROLE:
    _users_role_checkbox(ui, ROLE_USER, 0, 0, active && ui_tabitem(ti, 0));
    _users_role_checkbox(ui, ROLE_MONITOR, 9, 0, active && ui_tabitem(ti, 1));
    _users_role_checkbox(ui, ROLE_ADMIN, 20, 0, active && ui_tabitem(ti, 2));
    _users_dialog_buttons(ti, active, 3, 4, "ok", &cancel, &confirm);
    break;
  case CS_USER_DIALOG_DELETE: {
    vec2i avail = ui_avail((vec2i){0, 0});
    ui_color_next(RGB(5, 2, 2));
    ui_text_wrap((rect){0, 0, avail.x, 3}, "Delete user \"%s\"?", ui->target);
    _users_dialog_buttons(ti, active, 0, 1, "delete", &cancel, &confirm);
    break;
  }
  default:
    break;
  }

  ui_frame_end();

  if (cancel) {
    ui->dialog = CS_USER_DIALOG_NONE;
    return;
  }
  if (!confirm) return;

  bool ok = false;
  switch (dialog) {
  case CS_USER_DIALOG_NEW:
    ok = req_create_user(cli, ui->username.buf, ui->password.buf, ui->role);
    break;
  case CS_USER_DIALOG_PASSWD:
    ok = req_passwd_user(cli, ui->target, ui->password.buf);
    break;
  case CS_USER_DIALOG_ROLE:
    ok = req_grant_user(cli, ui->target, ui->role);
    break;
  case CS_USER_DIALOG_DELETE:
    ok = req_delete_user(cli, ui->target);
    break;
  default:
    break;
  }
  if (ok) ui->dialog = CS_USER_DIALOG_NONE;
}

static void _users_draw_hints(bool is_admin, bool self) {
  if (!is_admin) return;

  struct {
    char key;
    const char *label;
  } hints[4];
  usize n_hints = 0;
  hints[n_hints++] = (typeof(hints[0])){'n', "new"};
  hints[n_hints++] = (typeof(hints[0])){'p', "passwd"};
  if (!self) {
    hints[n_hints++] = (typeof(hints[0])){'r', "role"};
    hints[n_hints++] = (typeof(hints[0])){'x', " delete"};
  }

  i16 total = (i16) (n_hints - 1);
  for (usize i = 0; i < n_hints; i++) total += (i16) strlen(hints[i].label) + 2;

  i16 x = -(total - 1);
  ui_anchor(UI_END, UI_START);
  for (usize i = 0; i < n_hints; i++) {
    i16 w = (i16) strlen(hints[i].label) + 2;
    ui_color_next(COLOR_WIN_BORDER);
    ui_text((rect){x, -2}, "┐%*s┌", w - 2, "");
    ui_text((rect){x + 1, -2}, "%s", hints[i].label);
    ui_color_next(COLOR_HIGHLIGHT);
    ui_text_a((rect){x + 1, -2}, A_BOLD, "%c", hints[i].key);
    x += w + 1;
  }
  ui_anchor(UI_START, UI_START);
}

void cui_users(client *cli, cs_client *cs, bool active) {
  cs_users *users = &cs->users;
  cs_users_ui *ui = &cs->users_ui;
  bool is_admin = cl_get_role(cli) == ROLE_ADMIN;

  usize count = da_size(&users->records);
  if (count > 0xFFFF) count = 0xFFFF;
  if ((usize) ui->ti.n_items != count) {
    ui->ti.n_items = (u16) count;
    if (ui->ti.idx >= ui->ti.n_items)
      ui->ti.idx = count ? (u16) (count - 1) : 0;
  }

  if (active && ui->dialog == CS_USER_DIALOG_NONE && ui->ti.n_items > 0) {
    ui_tabindex_update(&ui->ti);
    if (ui_take_char(KEY_DOWN)) {
      ui_tabindex_next(&ui->ti);
    } else if (ui_take_char(KEY_UP)) {
      ui_tabindex_prev(&ui->ti);
    }
  }

  if (ui->ti.n_items == 0) {
    ui->ti.idx = 0;
  } else if (ui->ti.idx >= ui->ti.n_items) {
    ui->ti.idx = ui->ti.n_items - 1;
  }

  cs_user *selected =
    ui->ti.n_items > 0 ? da_get(&users->records, ui->ti.idx) : NULL;
  bool self =
    selected != NULL && strcmp(selected->username, cl_get_username(cli)) == 0;

  ui_window((rect){0, 0}, "users", (vec2i){2, 1});
  {
    _users_draw_hints(is_admin, self);

    vec2i avail = ui_avail((vec2i){0, 0});
    ui_color_next(COLOR_DIM);
    ui_text_a((rect){0, 0}, A_BOLD, "%-10s %s", "role", "username");

    if (!users->has_list) {
      ui_text((rect){0, 1}, "Fetching users...");
    } else if (count == 0) {
      ui_text((rect){0, 1}, "No users configured");
    } else {
      usize max_rows = avail.y > 1 ? (usize) (avail.y - 1) : 0;
      usize offset = 0;
      if (max_rows > 0 && ui->ti.idx >= max_rows)
        offset = ui->ti.idx - max_rows + 1;

      for (usize row = 0; row < max_rows && offset + row < count; row++) {
        usize i = offset + row;
        cs_user *user = da_get(&users->records, i);
        const char *role = auth_role_name(user->role);
        if (!role) role = "?";

        char line[1024];
        snprintf(line, sizeof line, "%-10s %s", role, user->username);
        i32 max_w = avail.x > 0 ? avail.x : 0;
        if ((usize) max_w < sizeof line && strlen(line) > (usize) max_w)
          line[max_w] = '\0';

        i16 y = (i16) (row + 1);
        if (i == ui->ti.idx) {
          ui_color_next(BG(COLOR_HIGHLIGHT));
          ui_text((rect){0, y, avail.x}, "%-*s", max_w, line);
        } else {
          ui_text((rect){0, y}, "%s", line);
        }
      }
    }

    if (active && ui->dialog == CS_USER_DIALOG_NONE && is_admin) {
      if (ui_take_char('n')) {
        _users_open_dialog(cs, CS_USER_DIALOG_NEW, NULL);
      } else if (selected && ui_take_char('p')) {
        _users_open_dialog(cs, CS_USER_DIALOG_PASSWD, selected);
      } else if (selected && !self && ui_take_char('r')) {
        _users_open_dialog(cs, CS_USER_DIALOG_ROLE, selected);
      } else if (selected && !self && ui_take_char('x')) {
        _users_open_dialog(cs, CS_USER_DIALOG_DELETE, selected);
      }
    }

    if (ui->dialog != CS_USER_DIALOG_NONE) _users_draw_dialog(cli, cs, active);
  }
  ui_frame_end();
}

/* -- Config ---------------------------------------------------------------- */

static usize _config_collect_values(
  const cs_config *cfg,
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT]
) {
  usize count = 0;

  values[count++] = (admin_config_value){
    .key = AC_HANDSHAKE_BUFFER_SIZE,
    .type = AC_U32,
    .value.number = (u32) cfg->handshake_buffer_size.val,
  };
  values[count++] = (admin_config_value){
    .key = AC_RELAY_BUFFER_SIZE,
    .type = AC_U32,
    .value.number = (u32) cfg->relay_buffer_size.val,
  };
  values[count++] = (admin_config_value){
    .key = AC_HANDSHAKE_TIMEOUT_SECONDS,
    .type = AC_U32,
    .value.number = (u32) cfg->handshake_timeout_seconds.val,
  };
  values[count++] = (admin_config_value){
    .key = AC_CONNECT_TIMEOUT_SECONDS,
    .type = AC_U32,
    .value.number = (u32) cfg->connect_timeout_seconds.val,
  };
  values[count++] = (admin_config_value){
    .key = AC_RELAY_TIMEOUT_SECONDS,
    .type = AC_U32,
    .value.number = (u32) cfg->relay_timeout_seconds.val,
  };
  values[count++] = (admin_config_value){
    .key = AC_LOG_ENABLED,
    .type = AC_BOOL,
    .value.boolean = cfg->log_enabled,
  };

  admin_config_value path = {.key = AC_LOG_PATH, .type = AC_STRING};
  strlcpy(
    path.value.string,
    cfg->log_path.buf ? cfg->log_path.buf : "",
    sizeof path.value.string
  );
  values[count++] = path;

  return count;
}

void cui_config(client *cli, cs_client *cs, bool active) {
  cs_config *cfg = &cs->config;
  ui_tabindex *ti = &cfg->ti;

  ui_anchor_next(UI_CENTER, UI_CENTER);
  ui_origin_next(UI_CENTER, UI_CENTER);
  ui_window(
    (rect){0, 0, CONFIG_WINDOW_WIDTH, CONFIG_WINDOW_HEIGHT},
    "config",
    (vec2i){2, 1}
  );
  {
    ui_tabindex_update(ti);

    i16 inner_w = CONFIG_WINDOW_WIDTH - CONFIG_WINDOW_BORDER_PADDING;
    i16 col_w = (inner_w - CONFIG_COLUMN_GAP) / 2;
    i16 right_x = col_w + CONFIG_COLUMN_GAP;

    rect r = {0, 0, col_w, 0};
    ui_numinput(
      r,
      "handshake buffer size",
      &cfg->handshake_buffer_size,
      ui_tabitem(ti, 0) && active
    );

    r.x = right_x;
    ui_numinput(
      r,
      "relay buffer size",
      &cfg->relay_buffer_size,
      ui_tabitem(ti, 1) && active
    );

    r.x = 0;
    r.y += 4;
    ui_numinput(
      r,
      "handshake timeout (s)",
      &cfg->handshake_timeout_seconds,
      ui_tabitem(ti, 2) && active
    );

    r.x = right_x;
    ui_numinput(
      r,
      "connect timeout (s)",
      &cfg->connect_timeout_seconds,
      ui_tabitem(ti, 3) && active
    );

    r.x = 0;
    r.y += 4;
    ui_numinput(
      r,
      "relay timeout (s)",
      &cfg->relay_timeout_seconds,
      ui_tabitem(ti, 4) && active
    );

    r.w = 0;
    r.y += 4;
    ui_checkbox(
      r,
      "enable logging",
      &cfg->log_enabled,
      ui_tabitem(ti, 5) && active
    );

    r.x = 0;
    r.w = 0;
    r.y += 2;
    if (
      ui_textinput(r, "log path", &cfg->log_path, ui_tabitem(ti, 6) && active)
    )
      ui_tabindex_next(ti);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_END, UI_END);
    bool apply =
      ui_button((rect){-1, -1, 12}, "apply", ui_tabitem(ti, 7) && active);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_START, UI_END);
    bool reset =
      ui_button((rect){1, -1, 12}, "reset", ui_tabitem(ti, 8) && active);

    if (apply) {
      admin_config_value values[ADMIN_CONFIG_KEY_COUNT];
      usize count = _config_collect_values(cfg, values);
      req_set_config_batch(cli, values, count);
    }
    if (reset) req_get_config_batch(cli);
  }
  ui_frame_end();
}

void cui_error_overlay(client *cli, cs_client *cs) {
  ui_anchor_next(UI_CENTER, UI_CENTER);
  ui_origin_next(UI_CENTER, UI_CENTER);
  ui_window((rect){0, 0, 70, 9}, "Error", (vec2i){2, 1});
  {
    ui_text((rect){0, 0}, "%s", cs->error);

    ui_anchor_next(UI_CENTER, UI_END);
    ui_origin_next(UI_CENTER, UI_END);
    if (ui_button((rect){0, 0, 20}, "Dismiss", true)) {
      if (cs->error) free(cs->error);
      cs->error = NULL;
      cs->login.ti.idx = 0;
    }
  }
  ui_frame_end();
}
