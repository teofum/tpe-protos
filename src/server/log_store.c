#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shared/mem.h>

#include "log_store.h"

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

static log_file_header _make_file_header(void) {
  log_file_header header;
  memset(&header, 0, sizeof header);
  memcpy(header.fields.magic, LOG_FILE_MAGIC, LOG_FILE_MAGIC_LEN);
  header.fields.version = LOG_FORMAT_VERSION;
  header.fields.record_size = LOG_RECORD_SIZE;
  return header;
}

static bool _is_file_empty(i32 fd) {
  struct stat st;
  return fstat(fd, &st) == 0 && st.st_size == 0;
}

static bool _write_header_if_empty(i32 fd) {
  if (!_is_file_empty(fd)) return true;
  log_file_header header = _make_file_header();
  return _write_all(fd, &header, sizeof header);
}

log_store *log_store_open(const char *path, log_store_status *status) {
  i32 fd = open(path, O_RDWR | O_CREAT | O_APPEND, LOG_FILE_PERMISSIONS);
  if (fd == -1 || !_write_header_if_empty(fd)) {
    if (fd != -1) close(fd);
    *status = LOG_STORE_IO_ERROR;
    return NULL;
  }

  log_store *store = new(log_store);
  store->fd = fd;
  *status = LOG_STORE_OK;
  return store;
}

void log_store_close(log_store *store) {
  if (!store) return;
  close(store->fd);
  free(store);
}
