#pragma once

#include <sys/stat.h>

#include <server/log_record.h>
#include <shared/types.h>

#define LOG_FILE_MAGIC "SOCKSLOG"
#define LOG_FILE_MAGIC_LEN (sizeof LOG_FILE_MAGIC - 1)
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
} log_store_status;

typedef struct log_store log_store;

log_store *log_store_open(const char *path, log_store_status *status);
void log_store_close(log_store *store);
