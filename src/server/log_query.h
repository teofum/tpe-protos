#pragma once

#include <server/log_record.h>
#include <server/log_store.h>
#include <shared/types.h>

typedef struct {
  u64 from_ms;
  u64 before_ms;
} log_query_filter;

typedef struct {
  u32 count;
} log_query_page;

log_store_status log_query_run(
  const log_reader *reader,
  const log_query_filter *filter,
  log_record *out,
  u32 capacity,
  log_query_page *page
);
