#ifndef LOG_QUERY_HEADER
#define LOG_QUERY_HEADER

#include <server/log_record.h>
#include <server/log_store.h>
#include <shared/types.h>

#define LOG_QUERY_ALL_TYPES 0u
#define LOG_QUERY_ANY_RUN 0u
#define LOG_QUERY_ANY_SESSION 0u
#define LOG_QUERY_FIRST_CURSOR 0u
#define LOG_QUERY_NO_SCAN_LIMIT 0u

typedef struct {
  u64 from_ms;
  u64 before_ms;
  u32 type_mask;
  char username[LOG_USERNAME_CAPACITY];
  u32 run_id;
  u64 session_id;
  u64 scan_limit;
} log_query_filter;

typedef struct {
  u32 count;
  u64 next_cursor;
  bool reached_end;
} log_query_page;

u32 log_query_type_bit(log_type type);

log_store_status log_query_run(
  const log_reader *reader,
  const log_query_filter *filter,
  u64 cursor,
  log_record *out,
  u32 capacity,
  log_query_page *page
);

#endif
