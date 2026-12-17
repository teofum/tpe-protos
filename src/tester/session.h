#ifndef TESTER_SESSION_HEADER
#define TESTER_SESSION_HEADER

#include <shared/types.h>

#include "tester.h"

typedef enum {
  SK_SHORT_VALID,
  SK_SHORT_ABRUPT,
  SK_SHORT_BAD_AUTH,
  SK_SHORT_CONNECT_REFUSED,
  SK_SHORT_NO_METHODS,
  SK_SHORT_BAD_REQUEST,
  SK_SHORT_ABORT_EARLY,
  SK_PERSISTENT,
  SK_HTTP,
  SK_DNS,
} session_kind;

void session_start(tester *t, controller_kind owner, session_kind kind);
void session_sweep_timeouts(tester *t, u64 now_ms);

#endif
