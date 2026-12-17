#include <time.h>

#include <shared/time_utils.h>
#include <shared/types.h>

#include "tester.h"

u64 tester_now_ms(void) {
  return timespec_to_ms(get_monotonic_time());
}

u64 tester_rng_next(tester *t) {
  // splitmix64
  u64 z = (t->rng += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

u64 tester_rng_range(tester *t, u64 min, u64 max) {
  if (max <= min) return min;
  u64 span = max - min + 1;
  return min + tester_rng_next(t) % span;
}
