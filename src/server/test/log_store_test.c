#include <check.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../log_store.c"

#define TEMP_DIR_TEMPLATE "/tmp/log_store_test_XXXXXX"
#define LOG_FILE_NAME "access.log"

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

Suite *log_store_suite(void) {
  Suite *s = suite_create("log_store");
  TCase *tc = tcase_create("core");
  tcase_add_test(tc, test_file_header_fills_one_record_slot);
  tcase_add_test(tc, test_open_creates_missing_file_with_header);
  tcase_add_test(tc, test_open_writes_header_to_empty_file);
  tcase_add_test(tc, test_file_header_unused_bytes_are_zeroed);
  tcase_add_test(tc, test_open_fails_when_directory_is_missing);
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
