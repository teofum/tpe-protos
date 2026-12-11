#include <limits.h>

#include "log_query.h"

#define FIRST_BIT 1u
#define NO_TYPE_BITS 0u
#define TYPE_BITS_IN_MASK (sizeof(u32) * CHAR_BIT)

u32 log_query_type_bit(log_type type) {
  if (type >= TYPE_BITS_IN_MASK) return NO_TYPE_BITS;
  return FIRST_BIT << type;
}

static bool _matches_type(const log_query_filter *filter, u8 type) {
  return filter->type_mask == LOG_QUERY_ALL_TYPES ||
         (filter->type_mask & log_query_type_bit(type));
}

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
    if (_matches_type(filter, rec.header.type)) out[page->count++] = rec;
  }
  return LOG_STORE_OK;
}
