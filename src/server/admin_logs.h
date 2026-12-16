#ifndef ADMIN_LOGS_HEADER
#define ADMIN_LOGS_HEADER

#include <server/config.h>
#include <server/log_query.h>
#include <shared/admin_types.h>
#include <shared/types.h>

// FROM + BEFORE + TYPES + RUN + SESSION + CURSOR + MAX + ULEN
#define ADMIN_LOGS_FIXED_REQUEST_LEN 40u
#define ADMIN_LOGS_MAX_RECORDS 256u
// Header 23 + CLOSE body with IPv6 client, 255 byte user and FQDN target
#define ADMIN_LOGS_MAX_ENCODED_RECORD 583u
#define ADMIN_LOGS_ABSENT_ADDRESS 0x00u
// NEXT + END + COUNT
#define ADMIN_LOGS_RESPONSE_HEADER_LEN 11u
#define ADMIN_LOGS_SCAN_LIMIT 4096u

// LAST_STATE values on the wire, independent of socks_state
typedef enum {
  ADMIN_LOGS_STATE_HELLO = 0x00,
  ADMIN_LOGS_STATE_HELLO_REPLY = 0x01,
  ADMIN_LOGS_STATE_AUTH = 0x02,
  ADMIN_LOGS_STATE_AUTH_REPLY = 0x03,
  ADMIN_LOGS_STATE_REQUEST = 0x04,
  ADMIN_LOGS_STATE_RESOLVE = 0x05,
  ADMIN_LOGS_STATE_CONNECT = 0x06,
  ADMIN_LOGS_STATE_SOCKS_REPLY = 0x07,
  ADMIN_LOGS_STATE_RELAY = 0x08,
} admin_logs_state;

typedef struct {
  log_query_filter filter;
  u64 cursor;
  u16 max_records;
} admin_logs_request;

typedef struct {
  bool enabled;
  char path[CONFIG_LOG_PATH_CAPACITY];
} admin_logs_source;

typedef struct {
  u8 *data;
  usize len;
} admin_logs_response;

admin_status
admin_logs_parse_request(const u8 *data, usize len, admin_logs_request *out);

/** Writes rec in wire format and returns its length, 0 for types not sent. */
usize admin_logs_encode_record(const log_record *rec, u8 *out);

/** Runs req against the log in source. On success out->data is heap owned by
 * the caller; on failure it is NULL. */
admin_status admin_logs_respond(
  const admin_logs_request *req,
  const admin_logs_source *source,
  admin_logs_response *out
);

#endif
