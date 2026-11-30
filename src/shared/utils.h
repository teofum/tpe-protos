#ifndef UTILS_HEADER
#define UTILS_HEADER

#include <stdlib.h>

#include <shared/types.h>

// Simple memory allocation helpers
#define new(T) ((T *) calloc(1, sizeof(T)))
#define new_array(T, n) ((T *) calloc(n, sizeof(T)))

// Loops
#define for_range(idx, from, to) for (usize idx = (from); idx < (to); idx++)

// Useful macros
#define map_or_null(x, f) ((x) ? f((x)) : NULL)
#define or_default(x, d) ((x) ? (x) : (d))

#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))

#endif
