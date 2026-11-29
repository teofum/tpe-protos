#ifndef UTILS_HEADER
#define UTILS_HEADER

#include <stdlib.h>

// Simple memory allocation helpers
#define new(T) ((T *) calloc(1, sizeof(T)))

#endif
