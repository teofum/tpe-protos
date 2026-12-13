#ifndef LOG_STORE_HEADER
#define LOG_STORE_HEADER

#include <sys/stat.h>

#include <server/log_record.h>
#include <shared/types.h>

#define LOG_FILE_MAGIC "SOCKSLOG"
#define LOG_FILE_MAGIC_LEN (sizeof LOG_FILE_MAGIC - 1)
#define LOG_FIRST_RUN_ID 1u
#define LOG_STORE_BUFFER_RECORDS 64u
#define LOG_FILE_PERMISSIONS (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH)

typedef struct {
  char magic[LOG_FILE_MAGIC_LEN];
  u32 version;
  u32 record_size;
} log_file_header_fields;

typedef union {
  log_file_header_fields fields;
  u8 bytes[LOG_RECORD_SIZE];
} log_file_header;

typedef enum {
  LOG_STORE_OK,
  LOG_STORE_IO_ERROR,
  LOG_STORE_BAD_HEADER,
  LOG_STORE_NOT_FOUND,
} log_store_status;

typedef struct log_store log_store;

const char *log_store_status_message(log_store_status status);

log_store *log_store_open(const char *path, log_store_status *status);
void log_store_close(log_store *store);

log_store_status log_store_append(log_store *store, log_record *rec);
log_store_status
log_store_read(const log_store *store, u64 index, log_record *out);
log_store_status log_store_flush(log_store *store);
u64 log_store_record_count(const log_store *store);
u32 log_store_run_id(const log_store *store);

typedef struct log_reader log_reader;

log_reader *log_reader_open(const char *path, log_store_status *status);
void log_reader_close(log_reader *reader);
u64 log_reader_record_count(const log_reader *reader);
log_store_status
log_reader_read(const log_reader *reader, u64 index, log_record *out);
log_store_status log_reader_first_at_or_after(
  const log_reader *reader,
  u64 timestamp_ms,
  u64 *index
);

#endif
