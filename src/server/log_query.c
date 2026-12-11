#include "log_query.h"

log_store_status log_query_run(
  const log_reader *reader,
  const log_query_filter *filter,
  log_record *out,
  u32 capacity,
  log_query_page *page
) {
  page->count = 0;
  u64 index;
  log_store_status status =
    log_reader_first_at_or_after(reader, filter->from_ms, &index);
  if (status != LOG_STORE_OK) return status;

  u64 total = log_reader_record_count(reader);
  for (; index < total && page->count < capacity; index++) {
    log_record rec;
    status = log_reader_read(reader, index, &rec);
    if (status != LOG_STORE_OK) return status;
    if (rec.header.timestamp_ms >= filter->before_ms) break;
    out[page->count++] = rec;
  }
  return LOG_STORE_OK;
}
