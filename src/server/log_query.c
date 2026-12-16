#include <limits.h>
#include <string.h>

#include <shared/utils.h>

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

static bool _has_username_filter(const log_query_filter *filter) {
  return filter->username[0] != '\0';
}

static bool
_matches_username(const log_query_filter *filter, const log_record *rec) {
  if (!_has_username_filter(filter)) return true;
  const char *username = log_record_username(rec);
  return username &&
         strncmp(username, filter->username, LOG_USERNAME_CAPACITY) == 0;
}

static bool _matches_run(const log_query_filter *filter, u32 run_id) {
  return filter->run_id == LOG_QUERY_ANY_RUN || filter->run_id == run_id;
}

static bool _matches_session(const log_query_filter *filter, u64 session_id) {
  return filter->session_id == LOG_QUERY_ANY_SESSION ||
         filter->session_id == session_id;
}

static bool _scan_limit_reached(const log_query_filter *filter, u64 scanned) {
  return filter->scan_limit != LOG_QUERY_NO_SCAN_LIMIT &&
         scanned >= filter->scan_limit;
}

static bool
_matches_filter(const log_query_filter *filter, const log_record *rec) {
  return _matches_type(filter, rec->header.type) &&
         _matches_username(filter, rec) &&
         _matches_run(filter, rec->header.run_id) &&
         _matches_session(filter, rec->header.session_id);
}

log_store_status log_query_run(
  const log_reader *reader,
  const log_query_filter *filter,
  u64 cursor,
  log_record *out,
  u32 capacity,
  log_query_page *page
) {
  page->count = 0;
  page->reached_end = false;
  u64 index;
  log_store_status status =
    log_reader_first_at_or_after(reader, filter->from_ms, &index);
  if (status != LOG_STORE_OK) return status;
  index = max(index, cursor);

  u64 total = log_reader_record_count(reader);
  u64 scanned = 0;
  while (index < total && page->count < capacity &&
         !_scan_limit_reached(filter, scanned)) {
    log_record rec;
    status = log_reader_read(reader, index, &rec);
    if (status != LOG_STORE_OK) return status;
    if (rec.header.timestamp_ms >= filter->before_ms) {
      page->reached_end = true;
      break;
    }
    if (_matches_filter(filter, &rec)) out[page->count++] = rec;
    index++;
    scanned++;
  }
  page->reached_end = page->reached_end || index >= total;
  page->next_cursor = index;
  return LOG_STORE_OK;
}
