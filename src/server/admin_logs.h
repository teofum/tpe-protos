#ifndef ADMIN_LOGS_HEADER
#define ADMIN_LOGS_HEADER

#include <server/admin_session_state.h>
#include <server/config.h>
#include <server/log_query.h>
#include <shared/admin_types.h>
#include <shared/types.h>

// FROM + BEFORE + TYPES + RUN + SESSION + CURSOR + MAX + ULEN
#define ADMIN_LOGS_FIXED_REQUEST_LEN 40u
#define ADMIN_LOGS_MAX_RECORDS 256u
// TYPE + RLEN + RUN + SESSION + TIME
#define ADMIN_LOGS_RECORD_HEADER_LEN 23u
// ATYP + IPv6 address + PORT
#define ADMIN_LOGS_MAX_ENDPOINT_LEN 19u
// LEN + 255 bytes
#define ADMIN_LOGS_MAX_NAME_LEN 256u
// ATYP + FQDN name + PORT
#define ADMIN_LOGS_MAX_TARGET_LEN 259u
// Largest record: POP3_CRED with IPv6 client, FQDN target, user and password
#define ADMIN_LOGS_MAX_ENCODED_RECORD                                          \
  (ADMIN_LOGS_RECORD_HEADER_LEN + ADMIN_LOGS_MAX_ENDPOINT_LEN +                \
   ADMIN_LOGS_MAX_TARGET_LEN + 2u * ADMIN_LOGS_MAX_NAME_LEN)
#define ADMIN_LOGS_ABSENT_ADDRESS 0x00u
// NEXT + END + COUNT
#define ADMIN_LOGS_RESPONSE_HEADER_LEN 11u
#define ADMIN_LOGS_SCAN_LIMIT 4096u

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

/** Runs req against the log in source. POP3_CRED records are sent only when
 * reader_sees_credentials. On success out->data is heap owned by the caller;
 * on failure it is NULL. */
admin_status admin_logs_respond(
  const admin_logs_request *req,
  const admin_logs_source *source,
  bool reader_sees_credentials,
  admin_logs_response *out
);

#endif
