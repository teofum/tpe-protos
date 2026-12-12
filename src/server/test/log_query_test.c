#include <check.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../log_query.c"
#include "../log_record.c"
#include "../log_store.c"

#define TEMP_DIR_TEMPLATE "/tmp/log_query_test_XXXXXX"
#define LOG_FILE_NAME "access.log"
#define FIRST_TIMESTAMP_MS 100u
#define SECOND_TIMESTAMP_MS 200u
#define THIRD_TIMESTAMP_MS 300u
#define BETWEEN_FIRST_AND_SECOND_MS 150u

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

static void _append_record_for_session(log_store *store, u64 session_id) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.session_id = session_id;
  ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
}

#define BETWEEN_SECOND_AND_THIRD_MS 250u
#define RESULT_CAPACITY 8u
#define ONE_RECORD 1u
#define FIRST_RESULT 0u
#define WHOLE_LOG_FROM_MS 0u
#define WHOLE_LOG_BEFORE_MS UINT64_MAX
#define NO_RECORDS 0u
#define SMALL_PAGE_CAPACITY 2u
#define THIRD_INDEX 2u
#define REPEATED_SESSION_ID 7u
#define OTHER_SESSION_ID 8u
#define SECOND_RUN_ID (LOG_FIRST_RUN_ID + 1)
#define FIRST_USERNAME "alice"
#define SECOND_USERNAME "bob"
#define TYPE_MASK_WIDTH_BITS                                                   \
  (sizeof(((log_query_filter *) NULL)->type_mask) * CHAR_BIT)
#define TYPE_ALIASING_CONNECT_BIT (TYPE_MASK_WIDTH_BITS + LOG_TYPE_CONNECT)

static void _append_record_of_type(log_store *store, log_type type) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.type = type;
  ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
}

static void _write_auth_and_connect_records(const char *path) {
  log_store *store = log_store_open(path, NULL);
  _append_record_of_type(store, LOG_TYPE_AUTH);
  _append_record_of_type(store, LOG_TYPE_CONNECT);
  log_store_close(store);
}

static void _append_auth_for_user(log_store *store, const char *username) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.type = LOG_TYPE_AUTH;
  snprintf(rec.auth.username, sizeof rec.auth.username, "%s", username);
  ck_assert_int_eq(log_store_append(store, &rec), LOG_STORE_OK);
}

static void _write_auth_for_two_users(const char *path) {
  log_store *store = log_store_open(path, NULL);
  _append_auth_for_user(store, FIRST_USERNAME);
  _append_auth_for_user(store, SECOND_USERNAME);
  log_store_close(store);
}

static void _write_same_session_id_in_two_runs(const char *path) {
  log_store *first_run = log_store_open(path, NULL);
  _append_record_for_session(first_run, REPEATED_SESSION_ID);
  log_store_close(first_run);

  log_store *second_run = log_store_open(path, NULL);
  _append_record_for_session(second_run, REPEATED_SESSION_ID);
  _append_record_for_session(second_run, OTHER_SESSION_ID);
  log_store_close(second_run);
}

static void _run_query(
  const log_reader *reader,
  const log_query_filter *filter,
  u64 cursor,
  log_record *results,
  u32 capacity,
  log_query_page *page
) {
  ck_assert_int_eq(
    log_query_run(reader, filter, cursor, results, capacity, page),
    LOG_STORE_OK
  );
}

START_TEST(test_query_returns_records_inside_time_range) {
  temp_log_path t = _make_temp_log_path();
  _write_records_at_three_times(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = BETWEEN_FIRST_AND_SECOND_MS,
    .before_ms = BETWEEN_SECOND_AND_THIRD_MS,
  };
  log_record results[RESULT_CAPACITY];
  log_query_page page;

  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    RESULT_CAPACITY,
    &page
  );
  ck_assert_uint_eq(page.count, ONE_RECORD);
  ck_assert_uint_eq(
    results[FIRST_RESULT].header.timestamp_ms,
    SECOND_TIMESTAMP_MS
  );

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_query_filters_by_record_type) {
  temp_log_path t = _make_temp_log_path();
  _write_auth_and_connect_records(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = WHOLE_LOG_FROM_MS,
    .before_ms = WHOLE_LOG_BEFORE_MS,
    .type_mask = log_query_type_bit(LOG_TYPE_CONNECT),
  };
  log_record results[RESULT_CAPACITY];
  log_query_page page;

  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    RESULT_CAPACITY,
    &page
  );
  ck_assert_uint_eq(page.count, ONE_RECORD);
  ck_assert_uint_eq(results[FIRST_RESULT].header.type, LOG_TYPE_CONNECT);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_query_type_filter_rejects_type_beyond_mask_width) {
  temp_log_path t = _make_temp_log_path();
  log_store *store = log_store_open(t.path, NULL);
  _append_record_of_type(store, TYPE_ALIASING_CONNECT_BIT);
  log_store_close(store);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = WHOLE_LOG_FROM_MS,
    .before_ms = WHOLE_LOG_BEFORE_MS,
    .type_mask = log_query_type_bit(LOG_TYPE_CONNECT),
  };
  log_record results[RESULT_CAPACITY];
  log_query_page page;

  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    RESULT_CAPACITY,
    &page
  );
  ck_assert_uint_eq(page.count, NO_RECORDS);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_query_filters_by_username) {
  temp_log_path t = _make_temp_log_path();
  _write_auth_for_two_users(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = WHOLE_LOG_FROM_MS,
    .before_ms = WHOLE_LOG_BEFORE_MS,
    .username = SECOND_USERNAME,
  };
  log_record results[RESULT_CAPACITY];
  log_query_page page;

  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    RESULT_CAPACITY,
    &page
  );
  ck_assert_uint_eq(page.count, ONE_RECORD);
  ck_assert_str_eq(results[FIRST_RESULT].auth.username, SECOND_USERNAME);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_query_filters_by_session_of_one_run) {
  temp_log_path t = _make_temp_log_path();
  _write_same_session_id_in_two_runs(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = WHOLE_LOG_FROM_MS,
    .before_ms = WHOLE_LOG_BEFORE_MS,
    .run_id = SECOND_RUN_ID,
    .session_id = REPEATED_SESSION_ID,
  };
  log_record results[RESULT_CAPACITY];
  log_query_page page;

  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    RESULT_CAPACITY,
    &page
  );
  ck_assert_uint_eq(page.count, ONE_RECORD);
  ck_assert_uint_eq(results[FIRST_RESULT].header.run_id, SECOND_RUN_ID);
  ck_assert_uint_eq(
    results[FIRST_RESULT].header.session_id,
    REPEATED_SESSION_ID
  );

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_query_stops_when_page_is_full) {
  temp_log_path t = _make_temp_log_path();
  _write_records_at_three_times(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = WHOLE_LOG_FROM_MS,
    .before_ms = WHOLE_LOG_BEFORE_MS,
  };
  log_record results[SMALL_PAGE_CAPACITY];
  log_query_page page;

  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    SMALL_PAGE_CAPACITY,
    &page
  );

  ck_assert_uint_eq(page.count, SMALL_PAGE_CAPACITY);
  ck_assert(!page.reached_end);
  ck_assert_uint_eq(page.next_cursor, THIRD_INDEX);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_query_resumes_from_cursor_until_end) {
  temp_log_path t = _make_temp_log_path();
  _write_records_at_three_times(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = WHOLE_LOG_FROM_MS,
    .before_ms = WHOLE_LOG_BEFORE_MS,
  };
  log_record results[SMALL_PAGE_CAPACITY];
  log_query_page first;
  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    SMALL_PAGE_CAPACITY,
    &first
  );
  log_query_page second;

  _run_query(
    reader,
    &filter,
    first.next_cursor,
    results,
    SMALL_PAGE_CAPACITY,
    &second
  );

  ck_assert_uint_eq(second.count, ONE_RECORD);
  ck_assert_uint_eq(
    results[FIRST_RESULT].header.timestamp_ms,
    THIRD_TIMESTAMP_MS
  );
  ck_assert(second.reached_end);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

START_TEST(test_query_reaches_end_at_range_limit) {
  temp_log_path t = _make_temp_log_path();
  _write_records_at_three_times(t.path);
  log_reader *reader = log_reader_open(t.path, NULL);
  log_query_filter filter = {
    .from_ms = WHOLE_LOG_FROM_MS,
    .before_ms = BETWEEN_SECOND_AND_THIRD_MS,
  };
  log_record results[RESULT_CAPACITY];
  log_query_page page;

  _run_query(
    reader,
    &filter,
    LOG_QUERY_FIRST_CURSOR,
    results,
    RESULT_CAPACITY,
    &page
  );

  ck_assert(page.reached_end);
  ck_assert_uint_eq(page.next_cursor, THIRD_INDEX);

  log_reader_close(reader);
  _remove_temp_log_path(&t);
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_log_query");
  TCase *tc = tcase_create("log_query");
  tcase_add_test(tc, test_query_returns_records_inside_time_range);
  tcase_add_test(tc, test_query_filters_by_record_type);
  tcase_add_test(tc, test_query_type_filter_rejects_type_beyond_mask_width);
  tcase_add_test(tc, test_query_filters_by_username);
  tcase_add_test(tc, test_query_filters_by_session_of_one_run);
  tcase_add_test(tc, test_query_stops_when_page_is_full);
  tcase_add_test(tc, test_query_resumes_from_cursor_until_end);
  tcase_add_test(tc, test_query_reaches_end_at_range_limit);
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
