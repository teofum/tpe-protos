#include <check.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../log_record.c"
#include "../log_store.c"

#define TEMP_DIR_TEMPLATE "/tmp/log_store_test_XXXXXX"
#define LOG_FILE_NAME "access.log"

typedef struct {
  char dir[sizeof TEMP_DIR_TEMPLATE];
  char path[sizeof TEMP_DIR_TEMPLATE + sizeof "/" LOG_FILE_NAME];
} temp_log_path;

static temp_log_path _make_temp_log_path(void) {
  temp_log_path t;
  strlcpy(t.dir, TEMP_DIR_TEMPLATE, sizeof t.dir);
  ck_assert_ptr_nonnull(mkdtemp(t.dir));
  snprintf(t.path, sizeof t.path, "%s/%s", t.dir, LOG_FILE_NAME);
  return t;
}

static void _remove_temp_log_path(const temp_log_path *t) {
  unlink(t->path);
  rmdir(t->dir);
}

static off_t _file_size(const char *path) {
  struct stat st;
  ck_assert_int_eq(stat(path, &st), 0);
  return st.st_size;
}

static log_file_header _read_file_header(const char *path) {
  log_file_header header;
  i32 fd = open(path, O_RDONLY);
  ck_assert_int_ne(fd, -1);
  ck_assert_int_eq(read(fd, &header, sizeof header), sizeof header);
  close(fd);
  return header;
}

static void _assert_valid_file_header(const char *path) {
  log_file_header header = _read_file_header(path);
  ck_assert_mem_eq(header.fields.magic, LOG_FILE_MAGIC, LOG_FILE_MAGIC_LEN);
  ck_assert_uint_eq(header.fields.version, LOG_FORMAT_VERSION);
  ck_assert_uint_eq(header.fields.record_size, LOG_RECORD_SIZE);
}

#define FOREIGN_FILE_CONTENT "not a socks log"
#define WRONG_VERSION (LOG_FORMAT_VERSION + 1)
#define WRONG_RECORD_SIZE (LOG_RECORD_SIZE / 2)
#define WRONG_MAGIC "BADMAGIC"
#define RECORDS_WRITTEN 2u

static void _write_file(const char *path, const void *data, usize size) {
  i32 fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, LOG_FILE_PERMISSIONS);
  ck_assert_int_ne(fd, -1);
  ck_assert_int_eq(write(fd, data, size), size);
  close(fd);
}

static void _append_file(const char *path, const void *data, usize size) {
  i32 fd = open(path, O_WRONLY | O_APPEND);
  ck_assert_int_ne(fd, -1);
  ck_assert_int_eq(write(fd, data, size), size);
  close(fd);
}

static void _append_zeroed_records(const char *path, usize count) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  for (usize i = 0; i < count; i++) _append_file(path, &rec, sizeof rec);
}

static void _assert_open_rejects_header(const log_file_header *header) {
  temp_log_path t = _make_temp_log_path();
  _write_file(t.path, header, sizeof *header);

  log_store_status status;
  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_null(store);
  ck_assert_int_eq(status, LOG_STORE_BAD_HEADER);
  log_file_header on_disk = _read_file_header(t.path);
  ck_assert_mem_eq(&on_disk, header, sizeof *header);

  _remove_temp_log_path(&t);
}

START_TEST(test_file_header_fills_one_record_slot) {
  ck_assert_uint_eq(sizeof(log_file_header), LOG_RECORD_SIZE);
}
END_TEST

START_TEST(test_open_creates_missing_file_with_header) {
  temp_log_path t = _make_temp_log_path();

  log_store_status status;
  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_nonnull(store);
  ck_assert_int_eq(status, LOG_STORE_OK);
  ck_assert_int_eq(_file_size(t.path), LOG_RECORD_SIZE);
  _assert_valid_file_header(t.path);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_open_writes_header_to_empty_file) {
  temp_log_path t = _make_temp_log_path();
  i32 fd = open(t.path, O_CREAT | O_WRONLY, LOG_FILE_PERMISSIONS);
  close(fd);

  log_store_status status;
  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_nonnull(store);
  ck_assert_int_eq(_file_size(t.path), LOG_RECORD_SIZE);
  _assert_valid_file_header(t.path);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_file_header_unused_bytes_are_zeroed) {
  temp_log_path t = _make_temp_log_path();
  log_store_status status;
  log_store_close(log_store_open(t.path, &status));

  log_file_header header = _read_file_header(t.path);
  const u8 *after_fields = header.bytes + sizeof header.fields;
  const u8 *header_end = header.bytes + sizeof header.bytes;
  for (const u8 *p = after_fields; p < header_end; p++)
    ck_assert_uint_eq(*p, 0);

  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_open_fails_when_directory_is_missing) {
  temp_log_path t = _make_temp_log_path();
  _remove_temp_log_path(&t);

  log_store_status status;
  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_null(store);
  ck_assert_int_eq(status, LOG_STORE_IO_ERROR);
}
END_TEST

START_TEST(test_reopen_valid_file_keeps_records) {
  temp_log_path t = _make_temp_log_path();
  log_store_status status;
  log_store_close(log_store_open(t.path, &status));
  _append_zeroed_records(t.path, RECORDS_WRITTEN);
  off_t size_before = _file_size(t.path);

  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_nonnull(store);
  ck_assert_int_eq(status, LOG_STORE_OK);
  ck_assert_int_eq(_file_size(t.path), size_before);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reopen_rejects_wrong_magic) {
  log_file_header header = _make_file_header();
  memcpy(header.fields.magic, WRONG_MAGIC, LOG_FILE_MAGIC_LEN);
  _assert_open_rejects_header(&header);
}
END_TEST

START_TEST(test_reopen_rejects_wrong_version) {
  log_file_header header = _make_file_header();
  header.fields.version = WRONG_VERSION;
  _assert_open_rejects_header(&header);
}
END_TEST

START_TEST(test_reopen_rejects_wrong_record_size) {
  log_file_header header = _make_file_header();
  header.fields.record_size = WRONG_RECORD_SIZE;
  _assert_open_rejects_header(&header);
}
END_TEST

START_TEST(test_reopen_rejects_short_foreign_file) {
  temp_log_path t = _make_temp_log_path();
  _write_file(t.path, FOREIGN_FILE_CONTENT, strlen(FOREIGN_FILE_CONTENT));

  log_store_status status;
  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_null(store);
  ck_assert_int_eq(status, LOG_STORE_BAD_HEADER);
  ck_assert_int_eq(_file_size(t.path), strlen(FOREIGN_FILE_CONTENT));

  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reopen_discards_trailing_partial_record) {
  temp_log_path t = _make_temp_log_path();
  log_store_status status;
  log_store_close(log_store_open(t.path, &status));
  _append_zeroed_records(t.path, RECORDS_WRITTEN);
  off_t size_with_whole_records = _file_size(t.path);
  log_record partial;
  memset(&partial, 0, sizeof partial);
  _append_file(t.path, &partial, sizeof partial / 2);

  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_nonnull(store);
  ck_assert_int_eq(_file_size(t.path), size_with_whole_records);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reopen_rewrites_interrupted_header) {
  temp_log_path t = _make_temp_log_path();
  log_file_header header = _make_file_header();
  _write_file(t.path, &header, sizeof header / 2);

  log_store_status status;
  log_store *store = log_store_open(t.path, &status);

  ck_assert_ptr_nonnull(store);
  ck_assert_int_eq(status, LOG_STORE_OK);
  ck_assert_int_eq(_file_size(t.path), LOG_RECORD_SIZE);
  _assert_valid_file_header(t.path);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_open_accepts_null_status) {
  temp_log_path t = _make_temp_log_path();

  log_store *store = log_store_open(t.path, NULL);

  ck_assert_ptr_nonnull(store);
  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST


#define SESSION_ID_FIRST 1u
#define SESSION_ID_SECOND 2u
#define TIMESTAMP_EARLY_MS 1700000000000ull
#define TIMESTAMP_LATE_MS 1700000009000ull
#define USERNAME "alice"
#define FIRST_INDEX 0u
#define SECOND_INDEX 1u

static log_record _make_record(u64 session_id, u64 timestamp_ms) {
  log_record rec;
  log_record_build_auth(
    &rec,
    session_id,
    timestamp_ms,
    NULL,
    USERNAME,
    LOG_AUTH_OK
  );
  return rec;
}

static log_store *_open_ok(const char *path) {
  log_store_status status;
  log_store *store = log_store_open(path, &status);
  ck_assert_ptr_nonnull(store);
  ck_assert_int_eq(status, LOG_STORE_OK);
  return store;
}

static void _append_ok(log_store *store, log_record *rec) {
  ck_assert_int_eq(log_store_append(store, rec), LOG_STORE_OK);
}

static log_record _read_ok(const log_store *store, u64 index) {
  log_record rec;
  ck_assert_int_eq(log_store_read(store, index, &rec), LOG_STORE_OK);
  return rec;
}

START_TEST(test_new_store_has_no_records) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);

  ck_assert_uint_eq(log_store_record_count(store), 0);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_append_then_read_returns_record) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record rec = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);

  _append_ok(store, &rec);
  log_record stored = _read_ok(store, FIRST_INDEX);

  ck_assert_uint_eq(log_store_record_count(store), 1);
  ck_assert_mem_eq(&stored, &rec, sizeof rec);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_read_returns_records_by_index) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record first = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);
  log_record second = _make_record(SESSION_ID_SECOND, TIMESTAMP_LATE_MS);

  _append_ok(store, &first);
  _append_ok(store, &second);

  ck_assert_uint_eq(
    _read_ok(store, FIRST_INDEX).header.session_id,
    SESSION_ID_FIRST
  );
  ck_assert_uint_eq(
    _read_ok(store, SECOND_INDEX).header.session_id,
    SESSION_ID_SECOND
  );

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_read_past_last_record_is_not_found) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record rec;

  ck_assert_int_eq(
    log_store_read(store, FIRST_INDEX, &rec),
    LOG_STORE_NOT_FOUND
  );

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_append_stamps_run_id) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record rec = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);

  _append_ok(store, &rec);

  ck_assert_uint_eq(log_store_run_id(store), LOG_FIRST_RUN_ID);
  ck_assert_uint_eq(
    _read_ok(store, FIRST_INDEX).header.run_id,
    LOG_FIRST_RUN_ID
  );

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_append_never_moves_time_backwards) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record late = _make_record(SESSION_ID_FIRST, TIMESTAMP_LATE_MS);
  log_record early = _make_record(SESSION_ID_SECOND, TIMESTAMP_EARLY_MS);

  _append_ok(store, &late);
  _append_ok(store, &early);

  ck_assert_uint_eq(
    _read_ok(store, SECOND_INDEX).header.timestamp_ms,
    TIMESTAMP_LATE_MS
  );

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reopen_keeps_previous_run_records) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record rec = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);
  _append_ok(store, &rec);
  log_store_close(store);

  store = _open_ok(t.path);

  ck_assert_uint_eq(log_store_record_count(store), 1);
  log_record stored = _read_ok(store, FIRST_INDEX);
  ck_assert_mem_eq(&stored, &rec, sizeof rec);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reopen_starts_next_run) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record rec = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);
  _append_ok(store, &rec);
  log_store_close(store);

  store = _open_ok(t.path);

  ck_assert_uint_eq(log_store_run_id(store), LOG_FIRST_RUN_ID + 1);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reopen_never_moves_time_backwards) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record late = _make_record(SESSION_ID_FIRST, TIMESTAMP_LATE_MS);
  _append_ok(store, &late);
  log_store_close(store);

  store = _open_ok(t.path);
  log_record early = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);
  _append_ok(store, &early);

  ck_assert_uint_eq(
    _read_ok(store, SECOND_INDEX).header.timestamp_ms,
    TIMESTAMP_LATE_MS
  );

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST


#define RECORDS_PENDING 2u
#define HEADER_SIZE ((off_t) sizeof(log_file_header))

static off_t _size_with_records(u64 count) {
  return HEADER_SIZE + (off_t) count * LOG_RECORD_SIZE;
}

static void _append_records(log_store *store, u64 count) {
  for (u64 i = 0; i < count; i++) {
    log_record rec = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);
    _append_ok(store, &rec);
  }
}

static struct rlimit _limit_file_size(off_t max_size) {
  struct rlimit previous;
  ck_assert_int_eq(getrlimit(RLIMIT_FSIZE, &previous), 0);
  struct rlimit limited = {.rlim_cur = max_size, .rlim_max = previous.rlim_max};
  ck_assert_int_eq(setrlimit(RLIMIT_FSIZE, &limited), 0);
  return previous;
}

START_TEST(test_append_keeps_record_in_memory_until_flush) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);

  _append_records(store, RECORDS_PENDING);

  ck_assert_int_eq(_file_size(t.path), HEADER_SIZE);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_flush_writes_pending_records) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  _append_records(store, RECORDS_PENDING);

  ck_assert_int_eq(log_store_flush(store), LOG_STORE_OK);

  ck_assert_int_eq(_file_size(t.path), _size_with_records(RECORDS_PENDING));

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_flush_without_pending_records_does_nothing) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);

  ck_assert_int_eq(log_store_flush(store), LOG_STORE_OK);

  ck_assert_int_eq(_file_size(t.path), HEADER_SIZE);

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_full_buffer_is_flushed_automatically) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);

  _append_records(store, LOG_STORE_BUFFER_RECORDS);

  ck_assert_int_eq(
    _file_size(t.path),
    _size_with_records(LOG_STORE_BUFFER_RECORDS)
  );

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_read_finds_records_on_disk_and_pending) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  log_record on_disk = _make_record(SESSION_ID_FIRST, TIMESTAMP_EARLY_MS);
  log_record pending = _make_record(SESSION_ID_SECOND, TIMESTAMP_LATE_MS);
  _append_ok(store, &on_disk);
  ck_assert_int_eq(log_store_flush(store), LOG_STORE_OK);
  _append_ok(store, &pending);

  ck_assert_uint_eq(
    _read_ok(store, FIRST_INDEX).header.session_id,
    SESSION_ID_FIRST
  );
  ck_assert_uint_eq(
    _read_ok(store, SECOND_INDEX).header.session_id,
    SESSION_ID_SECOND
  );

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_close_flushes_pending_records) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  _append_records(store, RECORDS_PENDING);

  log_store_close(store);

  ck_assert_int_eq(_file_size(t.path), _size_with_records(RECORDS_PENDING));
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_failed_flush_removes_partial_write_and_keeps_pending) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = _open_ok(t.path);
  _append_records(store, RECORDS_PENDING);
  signal(SIGXFSZ, SIG_IGN);
  off_t midway_through_first_record = HEADER_SIZE + LOG_RECORD_SIZE / 2;
  struct rlimit previous = _limit_file_size(midway_through_first_record);

  log_store_status status = log_store_flush(store);

  ck_assert_int_eq(status, LOG_STORE_IO_ERROR);
  ck_assert_int_eq(_file_size(t.path), HEADER_SIZE);
  ck_assert_int_eq(setrlimit(RLIMIT_FSIZE, &previous), 0);
  ck_assert_int_eq(log_store_flush(store), LOG_STORE_OK);
  ck_assert_int_eq(_file_size(t.path), _size_with_records(RECORDS_PENDING));

  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

static const log_store_status ALL_STATUSES[] = {
  LOG_STORE_OK,
  LOG_STORE_IO_ERROR,
  LOG_STORE_BAD_HEADER,
  LOG_STORE_NOT_FOUND,
};

START_TEST(test_every_status_has_a_distinct_message) {
  usize count = sizeof ALL_STATUSES / sizeof ALL_STATUSES[0];
  for (usize i = 0; i < count; i++) {
    const char *message = log_store_status_message(ALL_STATUSES[i]);
    ck_assert_ptr_nonnull(message);
    for (usize j = 0; j < i; j++)
      ck_assert_str_ne(message, log_store_status_message(ALL_STATUSES[j]));
  }
}
END_TEST

Suite *log_store_suite(void) {
  Suite *s = suite_create("log_store");
  TCase *tc = tcase_create("core");
  tcase_add_test(tc, test_file_header_fills_one_record_slot);
  tcase_add_test(tc, test_open_creates_missing_file_with_header);
  tcase_add_test(tc, test_open_writes_header_to_empty_file);
  tcase_add_test(tc, test_file_header_unused_bytes_are_zeroed);
  tcase_add_test(tc, test_open_fails_when_directory_is_missing);
  tcase_add_test(tc, test_reopen_valid_file_keeps_records);
  tcase_add_test(tc, test_reopen_rejects_wrong_magic);
  tcase_add_test(tc, test_reopen_rejects_wrong_version);
  tcase_add_test(tc, test_reopen_rejects_wrong_record_size);
  tcase_add_test(tc, test_reopen_rejects_short_foreign_file);
  tcase_add_test(tc, test_reopen_discards_trailing_partial_record);
  tcase_add_test(tc, test_reopen_rewrites_interrupted_header);
  tcase_add_test(tc, test_open_accepts_null_status);
  tcase_add_test(tc, test_new_store_has_no_records);
  tcase_add_test(tc, test_append_then_read_returns_record);
  tcase_add_test(tc, test_read_returns_records_by_index);
  tcase_add_test(tc, test_read_past_last_record_is_not_found);
  tcase_add_test(tc, test_append_stamps_run_id);
  tcase_add_test(tc, test_append_never_moves_time_backwards);
  tcase_add_test(tc, test_reopen_keeps_previous_run_records);
  tcase_add_test(tc, test_reopen_starts_next_run);
  tcase_add_test(tc, test_reopen_never_moves_time_backwards);
  tcase_add_test(tc, test_append_keeps_record_in_memory_until_flush);
  tcase_add_test(tc, test_flush_writes_pending_records);
  tcase_add_test(tc, test_flush_without_pending_records_does_nothing);
  tcase_add_test(tc, test_full_buffer_is_flushed_automatically);
  tcase_add_test(tc, test_read_finds_records_on_disk_and_pending);
  tcase_add_test(tc, test_close_flushes_pending_records);
  tcase_add_test(tc, test_failed_flush_removes_partial_write_and_keeps_pending);
  tcase_add_test(tc, test_every_status_has_a_distinct_message);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(log_store_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
