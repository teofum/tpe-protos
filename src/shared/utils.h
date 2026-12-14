#ifndef UTILS_HEADER
#define UTILS_HEADER

#include <arpa/inet.h>

#include <shared/types.h>

// Loops
#define for_range(idx, from, to) for (usize idx = (from); idx < (to); idx++)

// Useful macros
#define map_or_null(x, f) ((x) ? f((x)) : NULL)
#define or_default(x, d) ((x) ? (x) : (d))

#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))

// Why no hton 64 bit, Linux??

// Source - https://stackoverflow.com/a/28592202
// Posted by deltamind106, modified by community. See post 'Timeline' for change
// history Retrieved 2026-12-13, License - CC BY-SA 4.0

#if __BIG_ENDIAN__
#define htonll(x) (x)
#define ntohll(x) (x)
#else
#define htonll(x)                                                              \
  (((uint64_t) htonl((x) & 0xFFFFFFFF) << 32) | htonl((x) >> 32))
#define ntohll(x)                                                              \
  (((uint64_t) ntohl((x) & 0xFFFFFFFF) << 32) | ntohl((x) >> 32))
#endif

#endif
