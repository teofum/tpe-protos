#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../access_log.c"
#include "../config.c"
#include "../log_record.c"
#include "../log_store.c"

#define TEMP_DIR_TEMPLATE "/tmp/access_log_test_XXXXXX"
#define FIRST_LOG_NAME "first.log"
#define SECOND_LOG_NAME "second.log"
#define MISSING_DIR_PATH "/nonexistent_dir/access.log"
#define SESSION_ID 1u
#define TIMESTAMP_MS 1700000000000ull
#define USERNAME "alice"
#define HEADER_SIZE ((off_t) sizeof(log_file_header))
#define ONE_RECORD 1u
#define NO_RECORDS 0u

typedef struct {
  char dir[sizeof TEMP_DIR_TEMPLATE];
  char first[sizeof TEMP_DIR_TEMPLATE + sizeof "/" FIRST_LOG_NAME];
  char second[sizeof TEMP_DIR_TEMPLATE + sizeof "/" SECOND_LOG_NAME];
} temp_log_dir;

static temp_log_dir _make_temp_log_dir(void) {
  temp_log_dir t;
  strcpy(t.dir, TEMP_DIR_TEMPLATE);
  ck_assert_ptr_nonnull(mkdtemp(t.dir));
  snprintf(t.first, sizeof t.first, "%s/%s", t.dir, FIRST_LOG_NAME);
  snprintf(t.second, sizeof t.second, "%s/%s", t.dir, SECOND_LOG_NAME);
  return t;
}

static void _remove_temp_log_dir(const temp_log_dir *t) {
  unlink(t->first);
  unlink(t->second);
  rmdir(t->dir);
}

static bool _file_exists(const char *path) {
  return access(path, F_OK) == 0;
}

static off_t _file_size(const char *path) {
  struct stat st;
  ck_assert_int_eq(stat(path, &st), 0);
  return st.st_size;
}

static off_t _size_with_records(u64 count) {
  return HEADER_SIZE + (off_t) count * LOG_RECORD_SIZE;
}

static void _configure_log(bool enabled, const char *path) {
  server_config cfg = config_get();
  cfg.log_enabled = enabled;
  snprintf(cfg.log_path, sizeof cfg.log_path, "%s", path);
  ck_assert_int_eq(config_update(&cfg), CONFIG_SUCCESS);
}

static log_store_status _append_one(void) {
  log_record rec;
  log_record_build_auth(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    NULL,
    USERNAME,
    LOG_AUTH_OK
  );
  return access_log_append(&rec);
}

static void _setup(void) {
  config_init();
}

START_TEST(test_init_opens_configured_file) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);

  ck_assert_int_eq(access_log_init(), LOG_STORE_OK);

  ck_assert_int_eq(_file_size(t.first), HEADER_SIZE);
  access_log_shutdown();
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_append_writes_to_configured_file) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  access_log_init();

  ck_assert_int_eq(_append_one(), LOG_STORE_OK);
  ck_assert_int_eq(access_log_flush(), LOG_STORE_OK);

  ck_assert_int_eq(_file_size(t.first), _size_with_records(ONE_RECORD));
  access_log_shutdown();
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_disabled_logging_creates_no_file) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(false, t.first);

  ck_assert_int_eq(access_log_init(), LOG_STORE_OK);
  ck_assert_int_eq(_append_one(), LOG_STORE_OK);
  access_log_shutdown();

  ck_assert(!_file_exists(t.first));
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_disabling_at_runtime_drops_new_records) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  access_log_init();
  _append_one();

  _configure_log(false, t.first);
  _append_one();
  access_log_shutdown();

  ck_assert_int_eq(_file_size(t.first), _size_with_records(ONE_RECORD));
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_enabling_at_runtime_opens_file) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(false, t.first);
  access_log_init();

  _configure_log(true, t.first);
  ck_assert_int_eq(_append_one(), LOG_STORE_OK);
  access_log_shutdown();

  ck_assert_int_eq(_file_size(t.first), _size_with_records(ONE_RECORD));
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_path_change_sends_new_records_to_new_file) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  access_log_init();
  _append_one();

  _configure_log(true, t.second);
  _append_one();
  access_log_shutdown();

  ck_assert_int_eq(_file_size(t.first), _size_with_records(ONE_RECORD));
  ck_assert_int_eq(_file_size(t.second), _size_with_records(ONE_RECORD));
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_path_change_to_unusable_path_reports_error) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  access_log_init();

  _configure_log(true, MISSING_DIR_PATH);
  ck_assert_int_eq(_append_one(), LOG_STORE_IO_ERROR);

  _configure_log(true, t.first);
  ck_assert_int_eq(_append_one(), LOG_STORE_OK);
  access_log_shutdown();

  ck_assert_int_eq(_file_size(t.first), _size_with_records(ONE_RECORD));
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_shutdown_flushes_pending_records) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  access_log_init();
  _append_one();
  ck_assert_int_eq(_file_size(t.first), _size_with_records(NO_RECORDS));

  access_log_shutdown();

  ck_assert_int_eq(_file_size(t.first), _size_with_records(ONE_RECORD));
  _remove_temp_log_dir(&t);
}
END_TEST

Suite *access_log_suite(void) {
  Suite *s = suite_create("access_log");
  TCase *tc = tcase_create("core");
  tcase_add_checked_fixture(tc, _setup, NULL);
  tcase_add_test(tc, test_init_opens_configured_file);
  tcase_add_test(tc, test_append_writes_to_configured_file);
  tcase_add_test(tc, test_disabled_logging_creates_no_file);
  tcase_add_test(tc, test_disabling_at_runtime_drops_new_records);
  tcase_add_test(tc, test_enabling_at_runtime_opens_file);
  tcase_add_test(tc, test_path_change_sends_new_records_to_new_file);
  tcase_add_test(tc, test_path_change_to_unusable_path_reports_error);
  tcase_add_test(tc, test_shutdown_flushes_pending_records);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(access_log_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
