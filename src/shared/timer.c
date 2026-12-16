#include <shared/time_utils.h>

#include "timer.h"

static struct timespec _ms_to_timespec(u64 ms) {
  return (struct timespec){
    .tv_sec = ms / 1000,
    .tv_nsec = (ms % 1000) * 1000000,
  };
}

static u64 _timespec_to_ms(struct timespec ts) {
  return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void _timespec_add(struct timespec *a, struct timespec b) {
  a->tv_sec += b.tv_sec;
  a->tv_nsec += b.tv_nsec;
  if (a->tv_nsec >= 1000000000) {
    a->tv_sec++;
    a->tv_nsec -= 1000000000;
  }
}

static void _timespec_sub(struct timespec *a, struct timespec b) {
  a->tv_sec -= b.tv_sec;
  a->tv_nsec -= b.tv_nsec;
  if (a->tv_nsec < 0) {
    a->tv_sec--;
    a->tv_nsec += 1000000000;
  }
}

static bool _timespec_gt(struct timespec a, struct timespec b) {
  if (a.tv_sec != b.tv_sec) return a.tv_sec > b.tv_sec;
  return a.tv_nsec > b.tv_nsec;
}

void timer_init(timer *t, u64 interval_ms, timer_mode mode) {
  *t = (timer){
    .interval = _ms_to_timespec(interval_ms),
    .counter = {0},
    .last_update = get_monotonic_time(),
    .mode = mode,
  };
}

void timer_set_interval(timer *t, u64 interval_ms) {
  t->interval = _ms_to_timespec(interval_ms);
}

u64 timer_get_interval(timer *t) {
  return _timespec_to_ms(t->interval);
}

void timer_set_mode(timer *t, timer_mode mode) {
  if (t->mode == TIMER_DISABLED && mode != TIMER_DISABLED) {
    t->last_update = get_monotonic_time();
  }
  t->mode = mode;
}

void timer_reset(timer *t) {
  t->counter = (struct timespec){0};
  t->last_update = get_monotonic_time();
}

bool timer_update(timer *t) {
  if (t->mode == TIMER_DISABLED) return false;

  struct timespec now = get_monotonic_time();
  struct timespec elapsed = now;
  _timespec_sub(&elapsed, t->last_update);
  t->last_update = now;

  _timespec_add(&t->counter, elapsed);

  if (_timespec_gt(t->counter, t->interval)) {
    _timespec_sub(&t->counter, t->interval);
    if (t->mode == TIMER_ONCE) {
      t->mode = TIMER_DISABLED;
      t->counter = (struct timespec){0};
    }
    return true;
  }

  return false;
}
