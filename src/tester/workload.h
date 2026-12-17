#ifndef TESTER_WORKLOAD_HEADER
#define TESTER_WORKLOAD_HEADER

#include <shared/types.h>

#include "tester.h"

void workload_init(tester *t);
void workload_start(tester *t, u64 now_ms);
void workload_tick(tester *t, u64 now_ms);
void workload_session_started(tester *t, controller_kind owner);
void workload_session_ended(tester *t, controller_kind owner);

u64 workload_target_ramp(const tester *t);
u64 workload_target_persistent(const tester *t);

#endif
