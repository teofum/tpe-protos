#ifndef TIMER_HEADER
#define TIMER_HEADER

#include <stdbool.h>
#include <time.h>

#include <shared/types.h>

typedef enum {
  TIMER_DISABLED,
  TIMER_ENABLED,
  TIMER_ONCE,
} timer_mode;

typedef struct {
  struct timespec interval;
  struct timespec counter;
  struct timespec last_update;
  timer_mode mode;
} timer;

/* Initializes a timer with an interval in milliseconds. */
void timer_init(timer *t, u64 interval_ms, timer_mode mode);

/* Sets the timer interval in milliseconds. */
void timer_set_interval(timer *t, u64 interval_ms);

/* Gets the timer interval in milliseconds. */
u64 timer_get_interval(timer *t);

/* Sets the timer mode. */
void timer_set_mode(timer *t, timer_mode mode);

/* Resets the elapsed time counter to zero. */
void timer_reset(timer *t);

/*
 * Advances the timer by the monotonic time elapsed since the last update.
 * Returns true when the interval is exceeded, subtracting it from the counter.
 * A ONCE timer is disabled and reset when it triggers.
 */
bool timer_update(timer *t);

#endif
