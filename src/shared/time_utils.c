#include <assert.h>

#include "time_utils.h"

struct timespec get_monotonic_time() {
  struct timespec ts;
  i32 res = clock_gettime(CLOCK_MONOTONIC, &ts);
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
