#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shared/mem.h>
#include <shared/utils.h>

#include "log_store.h"

#define FILE_START 0
#define HEADER_SLOTS 1u

struct log_store {
  i32 fd;
  u64 record_count;
  u32 run_id;
  u64 last_timestamp_ms;
  u32 pending_count;
  log_record pending[LOG_STORE_BUFFER_RECORDS];
};

static bool _write_all(i32 fd, const void *data, usize size) {
  const u8 *remaining = data;
  while (size > 0) {
    isize written = write(fd, remaining, size);
    if (written == -1 && errno == EINTR) continue;
    if (written == -1) return false;
    remaining += written;
    size -= written;
  }
  return true;
}

static bool _read_all_at(i32 fd, void *out, usize size, off_t offset) {
  u8 *dst = out;
  while (size > 0) {
    isize n = pread(fd, dst, size, offset);
    if (n == -1 && errno == EINTR) continue;
    if (n <= 0) return false;
    dst += n;
    offset += n;
    size -= n;
  }
  return true;
}

static log_file_header _make_file_header(void) {
  log_file_header header;
  memset(&header, 0, sizeof header);
  memcpy(header.fields.magic, LOG_FILE_MAGIC, LOG_FILE_MAGIC_LEN);
  header.fields.version = LOG_FORMAT_VERSION;
  header.fields.record_size = LOG_RECORD_SIZE;
  return header;
}

static bool _file_starts_with(i32 fd, const void *expected, usize size) {
  u8 actual[LOG_RECORD_SIZE];
  return _read_all_at(fd, actual, size, FILE_START) &&
         memcmp(actual, expected, size) == 0;
}

static log_store_status _write_fresh_header(i32 fd) {
  log_file_header header = _make_file_header();
  if (ftruncate(fd, FILE_START) != 0) return LOG_STORE_IO_ERROR;
  return _write_all(fd, &header, sizeof header) ? LOG_STORE_OK
                                                : LOG_STORE_IO_ERROR;
}

static log_store_status _discard_trailing_partial_record(i32 fd, off_t size) {
  off_t partial_bytes = size % LOG_RECORD_SIZE;
  if (partial_bytes == 0) return LOG_STORE_OK;
  return ftruncate(fd, size - partial_bytes) == 0 ? LOG_STORE_OK
                                                  : LOG_STORE_IO_ERROR;
}

static log_store_status _prepare_file(i32 fd) {
  struct stat st;
  if (fstat(fd, &st) != 0) return LOG_STORE_IO_ERROR;

  log_file_header expected = _make_file_header();
  bool header_complete = st.st_size >= (off_t) sizeof expected;
  usize bytes_to_check = header_complete ? sizeof expected : st.st_size;

  if (!_file_starts_with(fd, &expected, bytes_to_check))
    return LOG_STORE_BAD_HEADER;
  if (!header_complete) return _write_fresh_header(fd);
  return _discard_trailing_partial_record(fd, st.st_size);
}

static off_t _record_offset(u64 index) {
  return (off_t) (index + HEADER_SLOTS) * LOG_RECORD_SIZE;
}

static bool _read_record_at(i32 fd, u64 index, log_record *out) {
  return _read_all_at(fd, out, sizeof *out, _record_offset(index));
}

static bool _count_complete_records(i32 fd, u64 *count) {
  struct stat st;
  if (fstat(fd, &st) != 0) return false;
  *count = st.st_size / LOG_RECORD_SIZE - HEADER_SLOTS;
  return true;
}

static log_store_status _load_run_state(log_store *store) {
  if (!_count_complete_records(store->fd, &store->record_count))
    return LOG_STORE_IO_ERROR;
  store->run_id = LOG_FIRST_RUN_ID;
  store->last_timestamp_ms = 0;
  if (store->record_count == 0) return LOG_STORE_OK;

  log_record last;
  if (!_read_record_at(store->fd, store->record_count - 1, &last))
    return LOG_STORE_IO_ERROR;
  store->run_id = last.header.run_id + 1;
  store->last_timestamp_ms = last.header.timestamp_ms;
  return LOG_STORE_OK;
}

log_store *log_store_open(const char *path, log_store_status *status) {
  log_store_status ignored;
  if (!status) status = &ignored;

  i32 fd = open(path, O_RDWR | O_CREAT | O_APPEND, LOG_FILE_PERMISSIONS);
  if (fd == -1) {
    *status = LOG_STORE_IO_ERROR;
    return NULL;
  }

  *status = _prepare_file(fd);
  if (*status != LOG_STORE_OK) {
    close(fd);
    return NULL;
  }

  log_store *store = new(log_store);
  store->fd = fd;
  *status = _load_run_state(store);
  if (*status != LOG_STORE_OK) {
    log_store_close(store);
    return NULL;
  }
  return store;
}

void log_store_close(log_store *store) {
  if (!store) return;
  log_store_flush(store);
  close(store->fd);
  free(store);
}

static u64 _records_on_disk(const log_store *store) {
  return store->record_count - store->pending_count;
}

static bool _is_buffer_full(const log_store *store) {
  return store->pending_count == LOG_STORE_BUFFER_RECORDS;
}

log_store_status log_store_flush(log_store *store) {
  if (store->pending_count == 0) return LOG_STORE_OK;

  usize bytes = store->pending_count * sizeof(log_record);
  if (!_write_all(store->fd, store->pending, bytes)) {
    ftruncate(store->fd, _record_offset(_records_on_disk(store)));
    return LOG_STORE_IO_ERROR;
  }
  store->pending_count = 0;
  return LOG_STORE_OK;
}

log_store_status log_store_append(log_store *store, log_record *rec) {
  if (_is_buffer_full(store)) {
    log_store_status status = log_store_flush(store);
    if (status != LOG_STORE_OK) return status;
  }

  rec->header.run_id = store->run_id;
  rec->header.timestamp_ms =
    max(rec->header.timestamp_ms, store->last_timestamp_ms);
  store->pending[store->pending_count++] = *rec;
  store->record_count++;
  store->last_timestamp_ms = rec->header.timestamp_ms;

  return _is_buffer_full(store) ? log_store_flush(store) : LOG_STORE_OK;
}

log_store_status
log_store_read(const log_store *store, u64 index, log_record *out) {
  if (index >= store->record_count) return LOG_STORE_NOT_FOUND;

  u64 on_disk = _records_on_disk(store);
  if (index >= on_disk) {
    *out = store->pending[index - on_disk];
    return LOG_STORE_OK;
  }
  return _read_record_at(store->fd, index, out) ? LOG_STORE_OK
                                                : LOG_STORE_IO_ERROR;
}

u64 log_store_record_count(const log_store *store) {
  return store->record_count;
}

u32 log_store_run_id(const log_store *store) {
  return store->run_id;
}

const char *log_store_status_message(log_store_status status) {
  switch (status) {
  case LOG_STORE_OK:
    return "ok";
  case LOG_STORE_IO_ERROR:
    return "file could not be opened or written";
  case LOG_STORE_BAD_HEADER:
    return "file exists but is not an access log";
  case LOG_STORE_NOT_FOUND:
    return "file or record not found";
  }
  return "unknown error";
}

struct log_reader {
  i32 fd;
  u64 record_count;
};

static i32
_open_validated_log_file(const char *path, log_store_status *status) {
  i32 fd = open(path, O_RDONLY);
  if (fd == -1) {
    *status = errno == ENOENT ? LOG_STORE_NOT_FOUND : LOG_STORE_IO_ERROR;
    return -1;
  }

  log_file_header expected = _make_file_header();
  if (!_file_starts_with(fd, &expected, sizeof expected)) {
    close(fd);
    *status = LOG_STORE_BAD_HEADER;
    return -1;
  }
  return fd;
}

log_reader *log_reader_open(const char *path, log_store_status *status) {
  log_store_status ignored;
  if (!status) status = &ignored;

  i32 fd = _open_validated_log_file(path, status);
  if (fd == -1) return NULL;

  u64 record_count;
  if (!_count_complete_records(fd, &record_count)) {
    close(fd);
    *status = LOG_STORE_IO_ERROR;
    return NULL;
  }

  log_reader *reader = new(log_reader);
  reader->fd = fd;
  reader->record_count = record_count;
  *status = LOG_STORE_OK;
  return reader;
}

void log_reader_close(log_reader *reader) {
  if (!reader) return;
  close(reader->fd);
  free(reader);
}

u64 log_reader_record_count(const log_reader *reader) {
  return reader->record_count;
}

log_store_status
log_reader_read(const log_reader *reader, u64 index, log_record *out) {
  if (index >= reader->record_count) return LOG_STORE_NOT_FOUND;
  return _read_record_at(reader->fd, index, out) ? LOG_STORE_OK
                                                 : LOG_STORE_IO_ERROR;
}

static u64 _midpoint(u64 low, u64 high) {
  return low + (high - low) / 2;
}

log_store_status log_reader_first_at_or_after(
  const log_reader *reader,
  u64 timestamp_ms,
  u64 *index
) {
  u64 low = 0;
  u64 high = reader->record_count;
  while (low < high) {
    u64 middle = _midpoint(low, high);
    log_record rec;
    if (!_read_record_at(reader->fd, middle, &rec)) return LOG_STORE_IO_ERROR;
    if (rec.header.timestamp_ms < timestamp_ms)
      low = middle + 1;
    else
      high = middle;
  }
  *index = low;
  return LOG_STORE_OK;
}
