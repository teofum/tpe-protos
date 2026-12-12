#include <assert.h>

#include "time_utils.h"

struct timespec get_monotonic_time() {
  struct timespec ts;
  i32 res = clock_gettime(CLOCK_MONOTONIC, &ts);
  assert(res == 0); // Any clock_gettime failure indicates a bug (EINVAL/EFAULT)
  return ts;
}
