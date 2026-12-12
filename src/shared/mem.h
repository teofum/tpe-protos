#ifndef MEM_HEADER
#define MEM_HEADER

#include <stdlib.h>

#include <shared/types.h>

/**
 * Memory management utils
 */

typedef void *(*malloc_t)(usize);
typedef void *(*calloc_t)(usize, usize);
typedef void (*free_t)(void *);

// Simple memory allocation helpers
#define new(T) ((T *) safe_calloc(1, sizeof(T)))
#define new_array(T, n) ((T *) safe_calloc(n, sizeof(T)))

void *safe_calloc(usize n, usize size);
char *safe_strdup(const char *value);

#endif
