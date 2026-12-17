#include <assert.h>
#include <string.h>

#include <shared/types.h>

#include "session.h"
#include "tester.h"
#include "workload.h"

static workload_controller *workload_find(tester *t, controller_kind kind) {
  for (usize i = 0; i < t->n_ctrls; i++) {
    if (t->ctrls[i].kind == kind) return &t->ctrls[i];
  }
  return NULL;
}

static const workload_controller *
workload_find_const(const tester *t, controller_kind kind) {
  for (usize i = 0; i < t->n_ctrls; i++) {
    if (t->ctrls[i].kind == kind) return &t->ctrls[i];
  }
  return NULL;
}

static void workload_add_ctrl(
  tester *t,
  controller_kind kind,
  u64 initial,
  u64 rate,
  u64 max
) {
  assert(t->n_ctrls < sizeof t->ctrls / sizeof t->ctrls[0]);
  t->ctrls[t->n_ctrls++] = (workload_controller){
    .kind = kind,
    .target = initial,
    .active = 0,
    .initial = initial,
    .rate = rate,
    .max = max,
    .next_spawn_ms = 0,
  };
}

void workload_init(tester *t) {
  t->n_ctrls = 0;
  switch (t->args.workload) {
  case WL_SHORT:
    workload_add_ctrl(
      t,
      CTRL_SHORT,
      t->args.concurrency,
      0,
      t->args.concurrency
    );
    break;
  case WL_RAMP:
    workload_add_ctrl(
      t,
      CTRL_RAMP,
      t->args.ramp_initial,
      t->args.ramp_rate,
      t->args.ramp_max
    );
    break;
  case WL_PERSISTENT:
    workload_add_ctrl(
      t,
      CTRL_PERSISTENT,
      t->args.persistent_initial,
      t->args.persistent_rate,
      t->args.persistent_max
    );
    break;
  case WL_COMBINED:
    workload_add_ctrl(
      t,
      CTRL_RAMP,
      t->args.ramp_initial,
      t->args.ramp_rate,
      t->args.ramp_max
    );
    workload_add_ctrl(
      t,
      CTRL_PERSISTENT,
      t->args.persistent_initial,
      t->args.persistent_rate,
      t->args.persistent_max
    );
    break;
  case WL_REAL_WORLD:
    workload_add_ctrl(
      t,
      CTRL_REAL,
      t->args.concurrency,
      0,
      t->args.concurrency
    );
    break;
  }
}

void workload_start(tester *t, u64 now_ms) {
  t->workload_start_ms = now_ms;
  t->hold_started = false;
  t->hold_start_ms = 0;
  t->stopping = false;
  t->next_timeout_sweep_ms = now_ms;
  for (usize i = 0; i < t->n_ctrls; i++) {
    workload_controller *c = &t->ctrls[i];
    c->active = 0;
    c->target = c->initial;
    if (c->kind == CTRL_REAL) c->next_spawn_ms = now_ms;
  }
}

void workload_session_started(tester *t, controller_kind owner) {
  workload_controller *c = workload_find(t, owner);
  if (c) c->active++;
}

void workload_session_ended(tester *t, controller_kind owner) {
  workload_controller *c = workload_find(t, owner);
  if (c) {
    assert(c->active > 0);
    c->active--;
  }
}

static u64 workload_ramp_target(const workload_controller *c, u64 elapsed_ms) {
  u64 inc;
  if (c->rate != 0 && elapsed_ms > UINT64_MAX / c->rate) {
    inc = UINT64_MAX;
  } else {
    inc = (elapsed_ms * c->rate) / 1000;
  }
  u64 target = inc > UINT64_MAX - c->initial ? UINT64_MAX : c->initial + inc;
  if (target > c->max) target = c->max;
  return target;
}

static session_kind short_pick_kind(tester *t) {
  u64 r = tester_rng_next(t) % 100;
  if (r < 55) return SK_SHORT_VALID;
  if (r < 60) return SK_SHORT_ABRUPT;
  if (r < 70) return SK_SHORT_BAD_AUTH;
  if (r < 80) return SK_SHORT_CONNECT_REFUSED;
  if (r < 84) return SK_SHORT_NO_METHODS;
  if (r < 89) return SK_SHORT_BAD_REQUEST;
  return SK_SHORT_ABORT_EARLY;
}

static void
workload_spawn_for_controller(tester *t, workload_controller *c, u64 now_ms) {
  if (c->active >= c->target) return;

  if (c->kind == CTRL_REAL) {
    if (now_ms < c->next_spawn_ms) return;
    session_kind kind = (tester_rng_next(t) & 1) ? SK_HTTP : SK_DNS;
    session_start(t, c->kind, kind);
    c->next_spawn_ms = now_ms + t->args.think_ms;
    return;
  }

  u64 needed = c->target - c->active;
  if (needed > TESTER_MAX_SPAWNS_PER_TICK) {
    needed = TESTER_MAX_SPAWNS_PER_TICK;
  }
  for (u64 i = 0; i < needed; i++) {
    session_kind kind;
    switch (c->kind) {
    case CTRL_SHORT:
      kind = short_pick_kind(t);
      break;
    case CTRL_RAMP:
      kind = SK_SHORT_VALID;
      break;
    case CTRL_PERSISTENT:
      kind = SK_PERSISTENT;
      break;
    default:
      kind = SK_SHORT_VALID;
      break;
    }
    session_start(t, c->kind, kind);
  }
}

void workload_tick(tester *t, u64 now_ms) {
  if (t->stopping) return;

  if (
    t->args.duration_ms != 0 &&
    now_ms >= t->workload_start_ms + t->args.duration_ms
  ) {
    t->stopping = true;
    return;
  }

  if (now_ms >= t->next_timeout_sweep_ms) {
    session_sweep_timeouts(t, now_ms);
    t->next_timeout_sweep_ms = now_ms + 100;
  }

  u64 elapsed = now_ms - t->workload_start_ms;
  for (usize i = 0; i < t->n_ctrls; i++) {
    workload_controller *c = &t->ctrls[i];
    if (c->kind == CTRL_RAMP || c->kind == CTRL_PERSISTENT) {
      c->target = workload_ramp_target(c, elapsed);
    }
  }

  for (usize i = 0; i < t->n_ctrls; i++) {
    workload_spawn_for_controller(t, &t->ctrls[i], now_ms);
  }

  bool any_ramping = false;
  bool all_at_max = true;
  for (usize i = 0; i < t->n_ctrls; i++) {
    workload_controller *c = &t->ctrls[i];
    if (c->kind != CTRL_RAMP && c->kind != CTRL_PERSISTENT) continue;
    any_ramping = true;
    if (c->target < c->max) all_at_max = false;
  }

  if (any_ramping && all_at_max) {
    if (!t->hold_started) {
      t->hold_started = true;
      t->hold_start_ms = now_ms;
    } else if (now_ms >= t->hold_start_ms + t->args.hold_ms) {
      t->stopping = true;
    }
  } else {
    t->hold_started = false;
    t->hold_start_ms = 0;
  }
}

u64 workload_target_ramp(const tester *t) {
  const workload_controller *c = workload_find_const(t, CTRL_RAMP);
  return c ? c->target : 0;
}

u64 workload_target_persistent(const tester *t) {
  const workload_controller *c = workload_find_const(t, CTRL_PERSISTENT);
  return c ? c->target : 0;
}
