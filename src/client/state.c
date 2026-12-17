#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <client/request.h>
#include <client/ui.h>
#include <shared/circular_buffer.h>
#include <shared/dyn_array.h>
#include <shared/mem.h>
#include <shared/time_utils.h>
#include <shared/timer.h>
#include <shared/utils.h>

#include <client_shared/client.h>
#include "state.h"

#define LOGIN_UI_ITEMS 4
#define CONFIG_UI_ITEMS 9
#define LOGS_UI_ITEMS 20

#define LOGS_MIN_YEAR 1970
#define LOGS_MAX_YEAR 9999

#define STATS_TIMER_DEFAULT 1000
#define STATS_HISTORY_SIZE 256

#define CONFIG_MIN_BUFFER_SIZE 512
#define CONFIG_MAX_BUFFER_SIZE (64 * 1024)
#define CONFIG_MIN_TIMEOUT_SECONDS 1
#define CONFIG_MAX_TIMEOUT_SECONDS 3600

const char *cs_ui_panel_name[] = {
  [P_DASHBOARD] = "dashboard",
  [P_LOGS] = "logs",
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
  if (login->uname.buf) free(login->uname.buf);
  if (login->passwd.buf) free(login->passwd.buf);
  ui_textbuf_init(&login->uname, AUTH_MAX_CREDENTIAL_LENGTH);
  ui_textbuf_init(&login->passwd, AUTH_MAX_CREDENTIAL_LENGTH);
  login->ti = ui_tabindex_create(LOGIN_UI_ITEMS);
}

static void _destroy_login(cs_login *login) {
  if (login->uname.buf) free(login->uname.buf);
  if (login->passwd.buf) free(login->passwd.buf);
}

static void _init_stats(cs_stats *stats) {
  cb_free(&stats->history);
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

static void _init_users_ui(cs_users_ui *ui) {
  if (ui->username.buf) free(ui->username.buf);
  if (ui->password.buf) free(ui->password.buf);
  memset(ui, 0, sizeof(cs_users_ui));
  ui_textbuf_init(&ui->username, AUTH_MAX_CREDENTIAL_LENGTH);
  ui_textbuf_init(&ui->password, AUTH_MAX_CREDENTIAL_LENGTH);
  ui->ti = ui_tabindex_create(0);
  ui->dialog_ti = ui_tabindex_create(0);
  ui->role = ROLE_USER;
}

static void _destroy_users_ui(cs_users_ui *ui) {
  if (ui->username.buf) free(ui->username.buf);
  if (ui->password.buf) free(ui->password.buf);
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

static bool _is_leap_year(i64 year) {
  return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
}

static i64 _days_in_month(i64 year, i64 month) {
  assert(month >= 1 && month <= 12);
  static const i64 days[] = {31, 28, 31, 30, 31, 30,
                             31, 31, 30, 31, 30, 31};
  if (month == 2 && _is_leap_year(year)) return 29;
  return days[month - 1];
}

static void _update_date_bounds(
  ui_numbuf *year,
  ui_numbuf *month,
  ui_numbuf *day
) {
  i64 max_day = _days_in_month(year->val, month->val);
  day->max = max_day;
  if (day->val > max_day) day->val = max_day;
  if (day->val < day->min) day->val = day->min;
}

void cs_logs_ui_update_bounds(cs_logs_ui *ui) {
  if (!ui) return;
  _update_date_bounds(&ui->from_year, &ui->from_month, &ui->from_day);
  _update_date_bounds(&ui->to_year, &ui->to_month, &ui->to_day);
}

static void _datetime_default(i64 out[5], int day_offset) {
  time_t secs = get_wall_time().tv_sec;
  struct tm tm;
  localtime_r(&secs, &tm);
  tm.tm_mday += day_offset;
  tm.tm_hour = 0;
  tm.tm_min = 0;
  tm.tm_sec = 0;
  tm.tm_isdst = -1;
  mktime(&tm);

  out[0] = tm.tm_year + 1900;
  out[1] = tm.tm_mon + 1;
  out[2] = tm.tm_mday;
  out[3] = 0;
  out[4] = 0;
}

static u64 _datetime_to_ms(const i64 dt[5]) {
  struct tm tm = {
    .tm_year = (int) dt[0] - 1900,
    .tm_mon = (int) dt[1] - 1,
    .tm_mday = (int) dt[2],
    .tm_hour = (int) dt[3],
    .tm_min = (int) dt[4],
    .tm_sec = 0,
    .tm_isdst = -1,
  };
  time_t secs = mktime(&tm);
  if (secs == (time_t) -1) return 0;
  return (u64) secs * 1000;
}

static void _set_datetime(
  ui_numbuf *year,
  ui_numbuf *month,
  ui_numbuf *day,
  ui_numbuf *hour,
  ui_numbuf *minute,
  const i64 dt[5]
) {
  year->val = dt[0];
  month->val = dt[1];
  day->val = dt[2];
  hour->val = dt[3];
  minute->val = dt[4];
}

static void _init_datetime_numbufs(
  ui_numbuf *year,
  ui_numbuf *month,
  ui_numbuf *day,
  ui_numbuf *hour,
  ui_numbuf *minute
) {
  ui_numbuf_init(year, LOGS_MIN_YEAR, LOGS_MAX_YEAR, 1);
  ui_numbuf_init(month, 1, 12, 1);
  ui_numbuf_init(day, 1, 31, 1);
  ui_numbuf_init(hour, 0, 23, 1);
  ui_numbuf_init(minute, 0, 59, 1);
}

void cs_logs_ui_clear(cs_logs_ui *ui) {
  if (!ui) return;

  i64 from[5], to[5];
  _datetime_default(from, 0);
  _datetime_default(to, 1);

  ui->from_enabled = false;
  _set_datetime(
    &ui->from_year,
    &ui->from_month,
    &ui->from_day,
    &ui->from_hour,
    &ui->from_minute,
    from
  );

  ui->to_enabled = false;
  _set_datetime(
    &ui->to_year,
    &ui->to_month,
    &ui->to_day,
    &ui->to_hour,
    &ui->to_minute,
    to
  );

  for (i32 type = LOG_TYPE_AUTH; type <= LOG_TYPE_POP3_CRED; type++)
    ui->types[type] = true;

  ui_textbuf_clear(&ui->username);

  cs_logs_ui_update_bounds(ui);
}

static void _init_logs_ui(cs_logs_ui *ui) {
  if (ui->username.buf) free(ui->username.buf);
  memset(ui, 0, sizeof(cs_logs_ui));

  _init_datetime_numbufs(
    &ui->from_year,
    &ui->from_month,
    &ui->from_day,
    &ui->from_hour,
    &ui->from_minute
  );
  _init_datetime_numbufs(
    &ui->to_year,
    &ui->to_month,
    &ui->to_day,
    &ui->to_hour,
    &ui->to_minute
  );
  ui_textbuf_init(&ui->username, AUTH_MAX_CREDENTIAL_LENGTH);
  ui->ti = ui_tabindex_create(LOGS_UI_ITEMS);
  cs_logs_ui_clear(ui);
}

static void _destroy_logs_ui(cs_logs_ui *ui) {
  if (ui->username.buf) free(ui->username.buf);
}

void cs_logs_ui_build_filter(
  const cs_logs_ui *ui,
  cs_log_filter *out
) {
  if (!ui || !out) return;
  memset(out, 0, sizeof *out);

  if (ui->from_enabled) {
    i64 from[5] = {
      ui->from_year.val,
      ui->from_month.val,
      ui->from_day.val,
      ui->from_hour.val,
      ui->from_minute.val,
    };
    out->from_ms = _datetime_to_ms(from);
  }

  if (ui->to_enabled) {
    i64 to[5] = {
      ui->to_year.val,
      ui->to_month.val,
      ui->to_day.val,
      ui->to_hour.val,
      ui->to_minute.val,
    };
    out->before_ms = _datetime_to_ms(to);
  }

  u8 mask = 0;
  for (i32 type = LOG_TYPE_AUTH; type <= LOG_TYPE_POP3_CRED; type++) {
    if (ui->types[type]) mask |= (u8) (1u << type);
  }
  out->type_mask = mask;

  if (ui->username.buf) {
    strlcpy(out->username, ui->username.buf, sizeof out->username);
  }
}

void cs_logs_rewind_query(cs_client *cs) {
  if (!cs) return;

  cs_logs *logs = &cs->query_logs;
  logs->n_records = 0;
  logs->cursor = 0;
  logs->reached_end = false;
  logs->loaded = false;
  logs->fill_mode = CS_LOGS_FILL_REPLACE;
  logs->generation++;
}

void cs_logs_start_query(cs_client *cs, const cs_log_filter *filter) {
  if (!cs || !filter) return;

  cs_logs_rewind_query(cs);
  cs->query_logs.filter = *filter;
}

void cs_logs_start_live(
  cs_client *cs,
  const cs_log_filter *filter,
  u64 interval_ms
) {
  if (!cs || !filter) return;

  cs_logs *logs = &cs->live_logs;
  logs->n_records = 0;
  logs->cursor = 0;
  logs->reached_end = false;
  logs->loaded = false;
  logs->fill_mode = CS_LOGS_FILL_PREPEND;
  logs->filter = *filter;
  timer_init(&logs->timer, interval_ms, TIMER_ENABLED);
  logs->generation++;
}

void cs_logs_stop_live(cs_client *cs) {
  if (!cs) return;
  timer_set_mode(&cs->live_logs.timer, TIMER_DISABLED);
}

void cs_logs_reset_live(cs_client *cs) {
  if (!cs) return;

  cs_logs *logs = &cs->live_logs;
  logs->n_records = 0;
  logs->cursor = 0;
  logs->reached_end = false;
  logs->loaded = false;
  logs->filter.from_ms = timespec_to_ms(get_wall_time());
  logs->generation++;
}

void cs_logs_toggle_live(cs_client *cs) {
  if (!cs) return;

  timer *t = &cs->live_logs.timer;
  timer_set_mode(t, t->mode == TIMER_DISABLED ? TIMER_ENABLED : TIMER_DISABLED);
}

bool cs_logs_busy(const cs_client *cs) {
  return cs && cs->logs_pending != CS_LOGS_CTX_NONE;
}

u16 cs_logs_pmax(void) {
  // The dashboard shows logs only when its content area is at least 32 rows
  // tall, below a 15-row stats pane and inside a 2-row bordered window
  i16 content_h = ui_screen_bounds().h - 1;
  if (content_h < 32) return 0;
  i16 rows = content_h - 15 - 2;
  if (rows < 1) rows = 1;
  return (u16) min(LOGS_MAX, rows);
}

static void _init_config(cs_config *config) {
  if (config->log_path.buf) free(config->log_path.buf);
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
  _destroy_logs(&cs->live_logs);
  _destroy_logs(&cs->query_logs);
  _destroy_logs_ui(&cs->logs_ui);
  _destroy_config(&cs->config);

  _destroy_users(&cs->users);
  _destroy_users_ui(&cs->users_ui);

  if (cs->error) free(cs->error);
  free(cs);
}

static void _dashboard_enter(client *cli, cs_client *cs) {
  if (cl_state(cli) != CS_READY) return;

  cs_log_filter live_log_filter = {
    .from_ms = timespec_to_ms(get_wall_time()),
  };
  cs_logs_start_live(cs, &live_log_filter, LOGS_LIVE_TIMER_DEFAULT);
  u16 pmax = cs_logs_pmax();
  if (pmax > 0) req_logs_live_poll(cli, cs, pmax);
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

static void _logs_enter(client *cli, cs_client *cs) {
  (void) cli;
  cs_logs_rewind_query(cs);
}

static void _logs_leave(client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
}

static void _sessions_leave(client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
}

static void _users_enter(client *cli, cs_client *cs) {
  cs->users_ui.dialog = CS_USER_DIALOG_NONE;
  cs->users_ui.ti.idx = 0;
  req_list_users(cli);
}

static void _users_leave(client *cli, cs_client *cs) {
  (void) cli;
  cs->users_ui.dialog = CS_USER_DIALOG_NONE;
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
  case P_LOGS:
    _logs_leave(cli, cs);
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
  case P_LOGS:
    _logs_enter(cli, cs);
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
  cs->sessions_ui.ti = ui_tabindex_create(0);
  _init_logs(&cs->live_logs);
  _init_logs(&cs->query_logs);
  _init_logs_ui(&cs->logs_ui);
  _destroy_users(&cs->users);
  _init_users_ui(&cs->users_ui);
  _init_config(&cs->config);
  cs->logs_pending = CS_LOGS_CTX_NONE;
  cs->logs_pending_fill_mode = CS_LOGS_FILL_REPLACE;
  cs->logs_pending_generation = 0;

  cs->active_panel = P_DASHBOARD;
  _panel_enter(cli, cs);
}

void cs_on_ready(client *cli, cs_client *cs) {
  if (!cli || !cs) return;
  if (cs->active_panel == P_DASHBOARD) _dashboard_enter(cli, cs);
}

void cs_switch_panel(client *cli, cs_client *cs, cs_ui_panel panel) {
  if (!cs || cs->active_panel == panel) return;

  _panel_leave(cli, cs);
  cs->active_panel = panel;
  _panel_enter(cli, cs);
}
