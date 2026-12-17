#ifndef TIME_HEADER
#define TIME_HEADER

#include <stdbool.h>
#include <stdlib.h>
#include <time.h>

#include <shared/types.h>

#define TIMESTAMP_MIN_BUF_SIZE 20

#define DEADLINE_NONE ((struct timespec) {0})

struct timespec ms_to_timespec(u64 ms);
u64 timespec_to_ms(struct timespec ts);

struct timespec get_monotonic_time();
struct timespec get_wall_time();

/** A deadline is an absolute point in time on the monotonic clock
 * The zero value {0,0} means "disarmed". */
struct timespec deadline_after(struct timespec now, u32 seconds);
bool deadline_is_armed(struct timespec deadline);
bool deadline_expired(struct timespec deadline, struct timespec now);

void format_timestamp_ms(u64 ms, char *out);

#endif
