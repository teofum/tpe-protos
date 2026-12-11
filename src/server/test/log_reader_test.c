#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../log_record.c"
#include "../log_store.c"

#define TEMP_DIR_TEMPLATE "/tmp/log_reader_test_XXXXXX"
#define LOG_FILE_NAME "access.log"
#define FLUSHED_RECORDS 2u
#define PENDING_RECORDS 1u
#define FOREIGN_FILE_CONTENT "not a socks log"
#define PARTIAL_RECORD_BYTES (LOG_RECORD_SIZE / 2)
#define FIRST_SESSION_ID 10u
#define SECOND_SESSION_ID 20u
#define SECOND_INDEX 1u
#define FIRST_TIMESTAMP_MS 100u
#define SECOND_TIMESTAMP_MS 200u
#define THIRD_TIMESTAMP_MS 300u
#define BETWEEN_FIRST_AND_SECOND_MS 150u
#define AFTER_LAST_TIMESTAMP_MS 400u

typedef struct {
  char dir[sizeof TEMP_DIR_TEMPLATE];
  char path[sizeof TEMP_DIR_TEMPLATE + sizeof "/" LOG_FILE_NAME];
} temp_log_path;

static temp_log_path _make_temp_log_path(void) {
  temp_log_path t;
  strcpy(t.dir, TEMP_DIR_TEMPLATE);
  ck_assert_ptr_nonnull(mkdtemp(t.dir));
  snprintf(t.path, sizeof t.path, "%s/%s", t.dir, LOG_FILE_NAME);
  return t;
}

static void _remove_temp_log_path(const temp_log_path *t) {
  unlink(t->path);
  rmdir(t->dir);
}

static void _write_file(const char *path, const void *data, usize size) {
  i32 fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, LOG_FILE_PERMISSIONS);
  ck_assert_int_ne(fd, -1);
  ck_assert_int_eq(write(fd, data, size), size);
  close(fd);
}

static void _append_zeroed_bytes(const char *path, usize size) {
  u8 bytes[LOG_RECORD_SIZE];
  memset(bytes, 0, sizeof bytes);
  i32 fd = open(path, O_WRONLY | O_APPEND);
  ck_assert_int_ne(fd, -1);
  ck_assert_int_eq(write(fd, bytes, size), size);
  close(fd);
}

static void _append_empty_records(log_store *store, u32 count) {
  for (u32 i = 0; i < count; i++) {
    log_record rec;
    memset(&rec, 0, sizeof rec);
    ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
  }
}

static void _append_record_for_session(log_store *store, u64 session_id) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.session_id = session_id;
  ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
}

static void _append_record_at(log_store *store, u64 timestamp_ms) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.timestamp_ms = timestamp_ms;
  ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
}

static void _write_records_at_three_times(const char *path) {
  log_store *store = log_store_open(path, NULL);
  _append_record_at(store, FIRST_TIMESTAMP_MS);
  _append_record_at(store, SECOND_TIMESTAMP_MS);
  _append_record_at(store, THIRD_TIMESTAMP_MS);
  log_store_close(store);
}

static const u64 TIMES_WITH_REPEATED_SECOND[] = {
  FIRST_TIMESTAMP_MS,
  SECOND_TIMESTAMP_MS,
  SECOND_TIMESTAMP_MS,
  SECOND_TIMESTAMP_MS,
  THIRD_TIMESTAMP_MS,
};

static void _write_records_with_repeated_second_time(const char *path) {
  log_store *store = log_store_open(path, NULL);
  usize count =
    sizeof TIMES_WITH_REPEATED_SECOND / sizeof TIMES_WITH_REPEATED_SECOND[0];
  for (usize i = 0; i < count; i++)
    _append_record_at(store, TIMES_WITH_REPEATED_SECOND[i]);
  log_store_close(store);
}

START_TEST(test_reader_counts_only_flushed_records) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = log_store_open(t.path, NULL);
  _append_empty_records(store, FLUSHED_RECORDS);
  ck_assert_int_eq(log_store_flush(store), LOG_STORE_OK);
  _append_empty_records(store, PENDING_RECORDS);

  log_store_status status;
  log_reader *reader = log_reader_open(t.path, &status);

  ck_assert_int_eq(status, LOG_STORE_OK);
  ck_assert_ptr_nonnull(reader);
  ck_assert_uint_eq(log_reader_record_count(reader), FLUSHED_RECORDS);

  log_reader_close(reader);
  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reader_open_fails_when_file_is_missing) {
  temp_log_path t = _make_temp_log_path();

  log_store_status status;
  log_reader *reader = log_reader_open(t.path, &status);

  ck_assert_ptr_null(reader);
  ck_assert_int_eq(status, LOG_STORE_IO_ERROR);

  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reader_open_rejects_foreign_file) {
  temp_log_path t = _make_temp_log_path();
  _write_file(t.path, FOREIGN_FILE_CONTENT, sizeof FOREIGN_FILE_CONTENT);

  log_store_status status;
  log_reader *reader = log_reader_open(t.path, &status);

  ck_assert_ptr_null(reader);
  ck_assert_int_eq(status, LOG_STORE_BAD_HEADER);

  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reader_open_accepts_null_status) {
  temp_log_path t = _make_temp_log_path();

  ck_assert_ptr_null(log_reader_open(t.path, NULL));

  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reader_ignores_trailing_partial_record) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = log_store_open(t.path, NULL);
  _append_empty_records(store, FLUSHED_RECORDS);
  log_store_close(store);
  _append_zeroed_bytes(t.path, PARTIAL_RECORD_BYTES);

  log_reader *reader = log_reader_open(t.path, NULL);

  ck_assert_ptr_nonnull(reader);
  ck_assert_uint_eq(log_reader_record_count(reader), FLUSHED_RECORDS);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reader_reads_record_by_index) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = log_store_open(t.path, NULL);
  _append_record_for_session(store, FIRST_SESSION_ID);
  _append_record_for_session(store, SECOND_SESSION_ID);
  log_store_close(store);

  log_reader *reader = log_reader_open(t.path, NULL);
  log_record rec;

  ck_assert_int_eq(log_reader_read(reader, SECOND_INDEX, &rec), LOG_STORE_OK);
  ck_assert_uint_eq(rec.header.session_id, SECOND_SESSION_ID);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_reader_does_not_see_records_flushed_after_open) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = log_store_open(t.path, NULL);
  _append_empty_records(store, FLUSHED_RECORDS);
  ck_assert_int_eq(log_store_flush(store), LOG_STORE_OK);

  log_reader *reader = log_reader_open(t.path, NULL);
  _append_empty_records(store, PENDING_RECORDS);
  ck_assert_int_eq(log_store_flush(store), LOG_STORE_OK);
  log_record rec;

  ck_assert_int_eq(
    log_reader_read(reader, FLUSHED_RECORDS, &rec),
    LOG_STORE_NOT_FOUND
  );

  log_reader_close(reader);
  log_store_close(store);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_first_at_or_after_finds_next_record_in_time) {
  temp_log_path t = _make_temp_log_path();
  _write_records_at_three_times(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  u64 index;

  ck_assert_int_eq(
    log_reader_first_at_or_after(reader, BETWEEN_FIRST_AND_SECOND_MS, &index),
    LOG_STORE_OK
  );
  ck_assert_uint_eq(index, SECOND_INDEX);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_first_at_or_after_returns_count_when_all_are_earlier) {
  temp_log_path t = _make_temp_log_path();
  _write_records_at_three_times(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  u64 index;

  ck_assert_int_eq(
    log_reader_first_at_or_after(reader, AFTER_LAST_TIMESTAMP_MS, &index),
    LOG_STORE_OK
  );
  ck_assert_uint_eq(index, log_reader_record_count(reader));

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_first_at_or_after_includes_exact_timestamp) {
  temp_log_path t = _make_temp_log_path();
  _write_records_at_three_times(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  u64 index;

  ck_assert_int_eq(
    log_reader_first_at_or_after(reader, SECOND_TIMESTAMP_MS, &index),
    LOG_STORE_OK
  );
  ck_assert_uint_eq(index, SECOND_INDEX);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_first_at_or_after_returns_first_of_repeated_timestamps) {
  temp_log_path t = _make_temp_log_path();
  _write_records_with_repeated_second_time(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  u64 index;

  ck_assert_int_eq(
    log_reader_first_at_or_after(reader, SECOND_TIMESTAMP_MS, &index),
    LOG_STORE_OK
  );
  ck_assert_uint_eq(index, SECOND_INDEX);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_log_reader");
  TCase *tc = tcase_create("log_reader");
  tcase_add_test(tc, test_reader_counts_only_flushed_records);
  tcase_add_test(tc, test_reader_open_fails_when_file_is_missing);
  tcase_add_test(tc, test_reader_open_rejects_foreign_file);
  tcase_add_test(tc, test_reader_open_accepts_null_status);
  tcase_add_test(tc, test_reader_ignores_trailing_partial_record);
  tcase_add_test(tc, test_reader_reads_record_by_index);
  tcase_add_test(tc, test_reader_does_not_see_records_flushed_after_open);
  tcase_add_test(tc, test_first_at_or_after_finds_next_record_in_time);
  tcase_add_test(tc, test_first_at_or_after_returns_count_when_all_are_earlier);
  tcase_add_test(tc, test_first_at_or_after_includes_exact_timestamp);
  tcase_add_test(
    tc,
    test_first_at_or_after_returns_first_of_repeated_timestamps
  );
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
