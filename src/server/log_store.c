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
}

static log_file_header _make_file_header(void) {
}

static bool _is_file_empty(i32 fd) {
}

static bool _write_header_if_empty(i32 fd) {
}

log_store *log_store_open(const char *path, log_store_status *status) {
}

void log_store_close(log_store *store) {
}
