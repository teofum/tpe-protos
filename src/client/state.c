#include <string.h>

#include <client/ui.h>
#include <shared/circular_buffer.h>
#include <shared/mem.h>
#include <shared/timer.h>

#include "state.h"

#define LOGIN_UI_ITEMS 4

#define STATS_TIMER_DEFAULT 1000
#define STATS_HISTORY_SIZE 256

const char *cs_ui_panel_name[] = {
  [P_DASHBOARD] = "dashboard",
  [P_SESSIONS] = "sessions",
  [P_USERS] = "users",
  [P_CONFIG] = "config",
};

const char *cs_session_state_name[] = {
  [SS_HANDSHAKE] = "handshake",
  [SS_AUTH] = "auth",
  [SS_REQUEST] = "request",
  [SS_RESOLVING] = "resolving",
  [SS_CONNECTING] = "connecting",
  [SS_REPLY] = "reply",
  [SS_RELAY] = "relay",
  [SS_CLOSING] = "closing",
  [SS_KILLED] = "killed",
};

i32 cs_session_state_color[] = {
  [SS_HANDSHAKE] = RGB(2, 3, 5),
  [SS_AUTH] = RGB(2, 3, 5),
  [SS_REQUEST] = COLOR_DEFAULT,
  [SS_RESOLVING] = RGB(5, 4, 2),
  [SS_CONNECTING] = RGB(5, 4, 2),
  [SS_REPLY] = COLOR_DEFAULT,
  [SS_RELAY] = RGB(2, 5, 3),
  [SS_CLOSING] = GREY(7),
  [SS_KILLED] = RGB(5, 1, 1),
};

static void _init_login(cs_login *login) {
  ui_textbuf_init(&login->uname, AUTH_MAX_CREDENTIAL_LENGTH);
  ui_textbuf_init(&login->passwd, AUTH_MAX_CREDENTIAL_LENGTH);
  login->ti = ui_tabindex_create(LOGIN_UI_ITEMS);
}

static void _destroy_login(cs_login *login) {
  if (login->uname.buf) free(login->uname.buf);
  if (login->passwd.buf) free(login->passwd.buf);
}

static void _init_stats(cs_stats *stats) {
  timer_init(&stats->timer, STATS_TIMER_DEFAULT, TIMER_ENABLED);
  cb_init(&stats->history, STATS_HISTORY_SIZE);
}

static void _destroy_stats(cs_stats *stats) {
  timer_set_mode(&stats->timer, TIMER_DISABLED);
  cb_free(&stats->history);
}

static void _init_sessions(cs_sessions *sessions) {
  memset(sessions, 0, sizeof(cs_sessions));
}

cs_client *cs_init() {
  cs_client *cs = new(cs_client);
  cs->active_panel = P_DASHBOARD;

  _init_login(&cs->login);
  _init_stats(&cs->stats);
  _init_sessions(&cs->sessions);

  return cs;
}

void cs_destroy(cs_client *cs) {
  if (!cs) return;

  _destroy_login(&cs->login);
  _destroy_stats(&cs->stats);

  free(cs);
}
