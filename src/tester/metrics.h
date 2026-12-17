#ifndef TESTER_METRICS_HEADER
#define TESTER_METRICS_HEADER

#include <stdbool.h>

#include <client_shared/types.h>
#include <shared/types.h>

#include "tester.h"

bool metrics_open(tester *t);
void metrics_close(tester *t);
void metrics_emit(tester *t, const cs_stats_data *stats, u64 now_ms);

#endif
