#ifndef TESTER_BACKEND_HEADER
#define TESTER_BACKEND_HEADER

#include <stdbool.h>

#include "tester.h"

bool backend_init(tester *t);
void backend_shutdown(tester *t);

#endif
