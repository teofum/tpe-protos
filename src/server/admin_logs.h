#ifndef ADMIN_LOGS_HEADER
#define ADMIN_LOGS_HEADER

#include <server/log_query.h>
#include <shared/admin_types.h>
#include <shared/types.h>

// FROM + BEFORE + TYPES + RUN + SESSION + CURSOR + MAX + ULEN
#define ADMIN_LOGS_FIXED_REQUEST_LEN 40u
#define ADMIN_LOGS_MAX_RECORDS 256u

typedef struct {
  log_query_filter filter;
  u64 cursor;
  u16 max_records;
} admin_logs_request;

admin_status
admin_logs_parse_request(const u8 *data, usize len, admin_logs_request *out);

#endif
