#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include <client_shared/types.h>
#include <shared/socks_types.h>
#include <shared/time_utils.h>
#include <shared/types.h>

#include "metrics.h"
#include "workload.h"

static const char *const _status_cols[N_SOCKS_STATUSES] = {
  [S5R_SUCCESS] = "success",
  [S5R_SERVFAIL] = "servfail",
  [S5R_CONN_NOT_ALLOWED] = "conn_not_allowed",
  [S5R_UNREACHABLE_NETWORK] = "unreachable_network",
  [S5R_UNREACHABLE_HOST] = "unreachable_host",
  [S5R_CONN_REFUSED] = "conn_refused",
  [S5R_TTL_EXPIRED] = "ttl_expired",
  [S5R_BAD_COMMAND] = "bad_command",
  [S5R_BAD_ATYPE] = "bad_atype",
};

static void _write_header(FILE *f) {
  fputs(
    "timestamp_ms,elapsed_ms,interval_ms,"
    "total_sessions,current_sessions,max_sessions,"
    "relayed_bytes_c2r,relayed_bytes_r2c",
    f
  );
  for (i32 i = 0; i < N_SOCKS_STATUSES; i++) {
    fprintf(f, ",replies_%s", _status_cols[i]);
  }
  fputs(
    ",aborted_sessions,no_method_sessions,auth_fail_sessions,"
    "d_total_sessions,d_relayed_bytes_c2r,d_relayed_bytes_r2c",
    f
  );
  for (i32 i = 0; i < N_SOCKS_STATUSES; i++) {
    fprintf(f, ",d_replies_%s", _status_cols[i]);
  }
  fputs(
    ",d_aborted_sessions,d_no_method_sessions,d_auth_fail_sessions,"
    "relayed_c2r_bytes_per_sec,relayed_r2c_bytes_per_sec,"
    "tester_started,tester_active,tester_completed,tester_errors,"
    "tester_sent_bytes,tester_recv_bytes,"
    "target_ramp_sessions,target_persistent_sessions\n",
    f
  );
}

static u64 _delta(u64 current, u64 prev) {
  return current >= prev ? current - prev : current;
}

bool metrics_open(tester *t) {
  if (t->args.output_path != NULL) {
    t->csv = fopen(t->args.output_path, "w");
    if (!t->csv) return false;
  } else {
    t->csv = stdout;
  }
  _write_header(t->csv);
  fflush(t->csv);
  return true;
}

void metrics_close(tester *t) {
  if (!t || !t->csv) return;
  if (t->args.output_path != NULL) {
    fclose(t->csv);
  } else {
    fflush(t->csv);
  }
  t->csv = NULL;
}

void metrics_emit(tester *t, const cs_stats_data *s, u64 now_ms) {
  cs_stats_data prev = t->have_stats ? t->prev_stats : (cs_stats_data){0};
  u64 interval_ms = 0;
  if (t->have_stats) {
    interval_ms = now_ms >= t->prev_stats_ms ? now_ms - t->prev_stats_ms : 0;
  }

  u64 d_total = 0;
  u64 d_c2r = 0;
  u64 d_r2c = 0;
  u64 d_aborted = 0;
  u64 d_no_method = 0;
  u64 d_auth_fail = 0;
  u64 d_replies[N_SOCKS_STATUSES] = {0};
  if (t->have_stats) {
    d_total = _delta(s->total_sessions, prev.total_sessions);
    d_c2r = _delta(s->relayed_bytes_c2r, prev.relayed_bytes_c2r);
    d_r2c = _delta(s->relayed_bytes_r2c, prev.relayed_bytes_r2c);
    d_aborted = _delta(s->aborted_sessions, prev.aborted_sessions);
    d_no_method = _delta(s->no_method_sessions, prev.no_method_sessions);
    d_auth_fail = _delta(s->auth_fail_sessions, prev.auth_fail_sessions);
    for (i32 i = 0; i < N_SOCKS_STATUSES; i++) {
      d_replies[i] = _delta(s->replies_by_status[i], prev.replies_by_status[i]);
    }
  }

  u64 rate_div = interval_ms > 0 ? interval_ms : 1;
  u64 c2r_rate = t->have_stats ? d_c2r * 1000 / rate_div : 0;
  u64 r2c_rate = t->have_stats ? d_r2c * 1000 / rate_div : 0;
  u64 wall_ms = timespec_to_ms(get_wall_time());
  u64 elapsed_ms =
    now_ms >= t->workload_start_ms ? now_ms - t->workload_start_ms : 0;

  FILE *f = t->csv;
  fprintf(
    f,
    "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ","
    "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ","
    "%" PRIu64 ",%" PRIu64,
    wall_ms,
    elapsed_ms,
    interval_ms,
    s->total_sessions,
    s->current_sessions,
    s->max_sessions,
    s->relayed_bytes_c2r,
    s->relayed_bytes_r2c
  );
  for (i32 i = 0; i < N_SOCKS_STATUSES; i++) {
    fprintf(f, ",%" PRIu64, s->replies_by_status[i]);
  }
  fprintf(
    f,
    ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ","
    "%" PRIu64 ",%" PRIu64 ",%" PRIu64,
    s->aborted_sessions,
    s->no_method_sessions,
    s->auth_fail_sessions,
    d_total,
    d_c2r,
    d_r2c
  );
  for (i32 i = 0; i < N_SOCKS_STATUSES; i++) {
    fprintf(f, ",%" PRIu64, d_replies[i]);
  }
  fprintf(
    f,
    ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ","
    "%" PRIu64 ",%" PRIu64 ","
    "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ","
    "%" PRIu64 ",%" PRIu64 ","
    "%" PRIu64 ",%" PRIu64 "\n",
    d_aborted,
    d_no_method,
    d_auth_fail,
    c2r_rate,
    r2c_rate,
    t->started,
    t->active,
    t->completed,
    t->errors,
    t->sent_bytes,
    t->recv_bytes,
    workload_target_ramp(t),
    workload_target_persistent(t)
  );
  fflush(f);

  t->prev_stats = *s;
  t->prev_stats_ms = now_ms;
  t->have_stats = true;
}
