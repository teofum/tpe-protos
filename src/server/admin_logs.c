#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

#include <shared/utils.h>

#include "admin_logs.h"

#define NO_UPPER_LIMIT_MS 0u
#define MIN_RECORDS 1u

typedef struct {
  const u8 *at;
} wire_reader;

static u8 _take_u8(wire_reader *r) {
  return *r->at++;
}

static u16 _take_u16(wire_reader *r) {
  u16 value;
  memcpy(&value, r->at, sizeof value);
  r->at += sizeof value;
  return ntohs(value);
}

static u32 _take_u32(wire_reader *r) {
  u32 value;
  memcpy(&value, r->at, sizeof value);
  r->at += sizeof value;
  return ntohl(value);
}

static u64 _take_u64(wire_reader *r) {
  u64 value;
  memcpy(&value, r->at, sizeof value);
  r->at += sizeof value;
  return ntohll(value);
}

static bool _is_valid_page_size(u16 max_records) {
  return max_records >= MIN_RECORDS && max_records <= ADMIN_LOGS_MAX_RECORDS;
}

admin_status
admin_logs_parse_request(const u8 *data, usize len, admin_logs_request *out) {
  if (len < ADMIN_LOGS_FIXED_REQUEST_LEN) return AR_BAD_REQUEST;

  wire_reader r = {.at = data};
  memset(out, 0, sizeof *out);
  out->filter.from_ms = _take_u64(&r);
  u64 before_ms = _take_u64(&r);
  out->filter.type_mask = _take_u8(&r);
  out->filter.run_id = _take_u32(&r);
  out->filter.session_id = _take_u64(&r);
  out->cursor = _take_u64(&r);
  out->max_records = _take_u16(&r);
  u8 username_len = _take_u8(&r);

  if (len != ADMIN_LOGS_FIXED_REQUEST_LEN + username_len) return AR_BAD_REQUEST;
  if (!_is_valid_page_size(out->max_records)) return AR_BAD_REQUEST;
  if (memchr(r.at, '\0', username_len)) return AR_BAD_REQUEST;

  if (before_ms == NO_UPPER_LIMIT_MS) {
    before_ms = UINT64_MAX;
  } else if (before_ms < out->filter.from_ms) {
    return AR_BAD_REQUEST;
  }
  out->filter.before_ms = before_ms;
  memcpy(out->filter.username, r.at, username_len);
  return AR_SUCCESS;
}
