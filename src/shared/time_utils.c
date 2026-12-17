#include <assert.h>
#include <stdio.h>
#include <time.h>

#include "time_utils.h"

struct timespec ms_to_timespec(u64 ms) {
  return (struct timespec){
    .tv_sec = ms / 1000,
    .tv_nsec = (ms % 1000) * 1000000,
  };
}

u64 timespec_to_ms(struct timespec ts) {
  return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

struct timespec get_monotonic_time() {
  struct timespec ts;
  i32 res = clock_gettime(CLOCK_MONOTONIC, &ts);
  assert(res == 0); // Any clock_gettime failure indicates a bug (EINVAL/EFAULT)
  return ts;
}
struct timespec get_wall_time() {
  struct timespec ts;
  i32 res = clock_gettime(CLOCK_REALTIME, &ts);
  assert(res == 0); // Any clock_gettime failure indicates a bug (EINVAL/EFAULT)
  return ts;
}

struct timespec deadline_after(struct timespec now, u32 seconds) {
  now.tv_sec += seconds;
  return now;
}

bool deadline_is_armed(struct timespec deadline) {
  return deadline.tv_sec != 0 || deadline.tv_nsec != 0;
}

bool deadline_expired(struct timespec deadline, struct timespec now) {
  if (!deadline_is_armed(deadline)) { return false; }
  if (now.tv_sec > deadline.tv_sec) { return true; }
  if (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec) {
    return true;
  }
  return false;
}

void format_timestamp_ms(u64 ms, char *out) {
  time_t secs = (time_t) (ms / 1000);
  struct tm tm;
  localtime_r(&secs, &tm);

  sprintf(
    out,
    "%04d-%02d-%02d %02d:%02d:%02d",
    tm.tm_year + 1900,
    tm.tm_mon + 1,
    tm.tm_mday,
    tm.tm_hour,
    tm.tm_min,
    tm.tm_sec
  );
}
