#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shared/mem.h>

#include "log_store.h"

#define FILE_START 0

struct log_store {
  i32 fd;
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
  return store;
}

void log_store_close(log_store *store) {
  if (!store) return;
  close(store->fd);
  free(store);
}
