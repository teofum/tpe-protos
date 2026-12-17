#include <string.h>

#include <client/request.h>
#include <client/ui.h>
#include <shared/circular_buffer.h>
#include <shared/dyn_array.h>
#include <shared/mem.h>
#include <shared/time_utils.h>
#include <shared/timer.h>
#include <shared/utils.h>

#include "client/client.h"
#include "state.h"

#define LOGIN_UI_ITEMS 4
#define CONFIG_UI_ITEMS 9

#define STATS_TIMER_DEFAULT 1000
#define STATS_HISTORY_SIZE 256

#define CONFIG_MIN_BUFFER_SIZE 512
#define CONFIG_MAX_BUFFER_SIZE (64 * 1024)
#define CONFIG_MIN_TIMEOUT_SECONDS 1
#define CONFIG_MAX_TIMEOUT_SECONDS 3600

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

static void _destroy_users(cs_users *users) {
  da_free(&users->records);
  memset(users, 0, sizeof(cs_users));
}

static void _init_sessions(cs_sessions *sessions) {
  memset(sessions, 0, sizeof(cs_sessions));
}

static void _init_logs(cs_logs *logs) {
  memset(logs, 0, sizeof(cs_logs));
  timer_init(&logs->timer, LOGS_LIVE_TIMER_DEFAULT, TIMER_DISABLED);
}

static void _destroy_logs(cs_logs *logs) {
  timer_set_mode(&logs->timer, TIMER_DISABLED);
}

void cs_logs_start_live(
  cs_client *cs,
  const cs_log_filter *filter,
  u64 interval_ms
) {
  if (!cs || !filter) return;

  cs_logs *logs = &cs->logs;
  logs->n_records = 0;
  logs->cursor = 0;
  logs->reached_end = false;
  logs->loaded = false;
  logs->poll_pending = false;
  logs->fill_mode = CS_LOGS_FILL_PREPEND;
  logs->filter = *filter;
  timer_init(&logs->timer, interval_ms, TIMER_ENABLED);
}

void cs_logs_stop_live(cs_client *cs) {
  if (!cs) return;
  timer_set_mode(&cs->logs.timer, TIMER_DISABLED);
}

void cs_logs_reset_live(cs_client *cs) {
  if (!cs) return;

  cs_logs *logs = &cs->logs;
  logs->n_records = 0;
  logs->cursor = 0;
  logs->reached_end = false;
  logs->loaded = false;
  logs->filter.from_ms = timespec_to_ms(get_wall_time());
}

void cs_logs_toggle_live(cs_client *cs) {
  if (!cs) return;

  timer *t = &cs->logs.timer;
  timer_set_mode(
    t,
    t->mode == TIMER_DISABLED ? TIMER_ENABLED : TIMER_DISABLED
  );
}

u16 cs_logs_pmax(void) {
  // The dashboard shows logs only when its content area is at least 32 rows
  // tall, below a 15-row stats pane and inside a 2-row bordered window, with
  // one row reserved at the bottom for the "newer logs" marker.
  i16 content_h = ui_screen_bounds().h - 1;
  if (content_h < 32) return 0;
  i16 rows = content_h - 15 - 2 - 1;
  if (rows < 1) rows = 1;
  return (u16) min(LOGS_MAX, rows);
}

static void _init_config(cs_config *config) {
  memset(config, 0, sizeof(cs_config));
  ui_numbuf_init(
    &config->handshake_buffer_size,
    CONFIG_MIN_BUFFER_SIZE,
    CONFIG_MAX_BUFFER_SIZE,
    512
  );
  ui_numbuf_init(
    &config->relay_buffer_size,
    CONFIG_MIN_BUFFER_SIZE,
    CONFIG_MAX_BUFFER_SIZE,
    512
  );
  ui_numbuf_init(
    &config->handshake_timeout_seconds,
    CONFIG_MIN_TIMEOUT_SECONDS,
    CONFIG_MAX_TIMEOUT_SECONDS,
    5
  );
  ui_numbuf_init(
    &config->connect_timeout_seconds,
    CONFIG_MIN_TIMEOUT_SECONDS,
    CONFIG_MAX_TIMEOUT_SECONDS,
    5
  );
  ui_numbuf_init(
    &config->relay_timeout_seconds,
    CONFIG_MIN_TIMEOUT_SECONDS,
    CONFIG_MAX_TIMEOUT_SECONDS,
    5
  );
  ui_textbuf_init(&config->log_path, ADMIN_CONFIG_STRING_MAX);
  config->ti = ui_tabindex_create(CONFIG_UI_ITEMS);
}

static void _destroy_config(cs_config *config) {
  if (config->log_path.buf) free(config->log_path.buf);
}

cs_client *cs_init(client *cli) {
  cs_client *cs = new(cs_client);
  cs_reset(cs, cli);

  return cs;
}

void cs_destroy(cs_client *cs) {
  if (!cs) return;

  _destroy_login(&cs->login);
  _destroy_stats(&cs->stats);
  _destroy_logs(&cs->logs);
  _destroy_config(&cs->config);

  _destroy_users(&cs->users);

  free(cs);
}

static void _dashboard_enter(client *cli, cs_client *cs) {
  cs_log_filter live_log_filter = {
    .from_ms = timespec_to_ms(get_wall_time()),
  };
  cs_logs_start_live(cs, &live_log_filter, LOGS_LIVE_TIMER_DEFAULT);
  u16 pmax = cs_logs_pmax();
  if (cl_state(cli) == CS_READY && pmax > 0)
    req_logs_live_poll(cli, cs, pmax);
}

static void _dashboard_leave(client *cli, cs_client *cs) {
  (void) cli;
  cs_logs_stop_live(cs);
}

static void _sessions_enter(client *cli, cs_client *cs) {
  (void) cs;
  // The sessions window fills the content frame minus its border and padding,
  // and the first body row is the table header.
  i16 avail_h = ui_screen_bounds().h - 5;
  i16 available = avail_h - 1;
  if (available < 1) available = 1;
  req_sessions(cli, (u8) min(SESSIONS_MAX, available), 0);
}

static void _sessions_leave(client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
}

static void _users_enter(client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
}

static void _users_leave(client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
}

static void _config_enter(client *cli, cs_client *cs) {
  (void) cs;
  req_get_config_batch(cli);
}

static void _config_leave(client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
}

static void _panel_leave(client *cli, cs_client *cs) {
  switch (cs->active_panel) {
  case P_DASHBOARD:
    _dashboard_leave(cli, cs);
    break;
  case P_SESSIONS:
    _sessions_leave(cli, cs);
    break;
  case P_USERS:
    _users_leave(cli, cs);
    break;
  case P_CONFIG:
    _config_leave(cli, cs);
    break;
  }
}

static void _panel_enter(client *cli, cs_client *cs) {
  switch (cs->active_panel) {
  case P_DASHBOARD:
    _dashboard_enter(cli, cs);
    break;
  case P_SESSIONS:
    _sessions_enter(cli, cs);
    break;
  case P_USERS:
    _users_enter(cli, cs);
    break;
  case P_CONFIG:
    _config_enter(cli, cs);
    break;
  }
}

void cs_reset(cs_client *cs, client *cli) {
  _init_login(&cs->login);
  _init_stats(&cs->stats);
  _init_sessions(&cs->sessions);
  _init_logs(&cs->logs);
  _init_config(&cs->config);

  cs->active_panel = P_DASHBOARD;
  _panel_enter(cli, cs);
}

void cs_switch_panel(client *cli, cs_client *cs, cs_ui_panel panel) {
  if (!cs || cs->active_panel == panel) return;

  _panel_leave(cli, cs);
  cs->active_panel = panel;
  _panel_enter(cli, cs);
}
