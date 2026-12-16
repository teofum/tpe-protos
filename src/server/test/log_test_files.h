#ifndef LOG_TEST_FILES_HEADER
#define LOG_TEST_FILES_HEADER

#include <check.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <server/log_store.h>

#define TEMP_DIR_TEMPLATE "/tmp/log_test_XXXXXX"
#define LOG_FILE_NAME "access.log"
#define FIRST_TIMESTAMP_MS 100u
#define SECOND_TIMESTAMP_MS 200u
#define THIRD_TIMESTAMP_MS 300u
#define BETWEEN_FIRST_AND_SECOND_MS 150u

typedef struct {
  char dir[sizeof TEMP_DIR_TEMPLATE];
  char path[sizeof TEMP_DIR_TEMPLATE + sizeof "/" LOG_FILE_NAME];
} temp_log_path;

static inline temp_log_path _make_temp_log_path(void) {
  temp_log_path t;
  strlcpy(t.dir, TEMP_DIR_TEMPLATE, sizeof t.dir);
  ck_assert_ptr_nonnull(mkdtemp(t.dir));
  snprintf(t.path, sizeof t.path, "%s/%s", t.dir, LOG_FILE_NAME);
  return t;
}

static inline void _remove_temp_log_path(const temp_log_path *t) {
  unlink(t->path);
  rmdir(t->dir);
}

static inline void
_append_record_for_session(log_store *store, u64 session_id) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.session_id = session_id;
  ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
}

static inline void _append_record_at(log_store *store, u64 timestamp_ms) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.timestamp_ms = timestamp_ms;
  ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
}

static inline void _write_records_at_three_times(const char *path) {
  log_store *store = log_store_open(path, NULL);
  _append_record_at(store, FIRST_TIMESTAMP_MS);
  _append_record_at(store, SECOND_TIMESTAMP_MS);
  _append_record_at(store, THIRD_TIMESTAMP_MS);
  log_store_close(store);
}

#endif
