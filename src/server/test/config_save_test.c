#include <check.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <server/config_file.h>

static char directory[4096];
static char destination[4096];
static char original_directory[4096];

static void fixture_init(void) {
  auth_init();
  config_init();
  ck_assert_ptr_nonnull(getcwd(original_directory, sizeof(original_directory)));
  const char *temporary_root = getenv("TEMP");
  if (!temporary_root) temporary_root = "/tmp";
  int n = snprintf(
    directory,
    sizeof(directory),
    "%s/config-save-XXXXXX",
    temporary_root
  );
  ck_assert_int_gt(n, 0);
  ck_assert_uint_lt((usize) n, sizeof(directory));
  ck_assert_ptr_nonnull(mkdtemp(directory));
  n = snprintf(destination, sizeof(destination), "%s/server.conf", directory);
  ck_assert_int_gt(n, 0);
  ck_assert_uint_lt((usize) n, sizeof(destination));
}

static void remove_directory(const char *path) {
  chmod(path, 0700);
  DIR *dir = opendir(path);
  if (!dir) return;
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
      continue;
    char child[4096];
    snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
    struct stat info;
    if (lstat(child, &info) == 0 && S_ISDIR(info.st_mode))
      remove_directory(child);
    else
      unlink(child);
  }
  closedir(dir);
  rmdir(path);
}

static void fixture_destroy(void) {
  chdir(original_directory);
  remove_directory(directory);
  auth_shutdown();
}

static usize entry_count(void) {
  DIR *dir = opendir(directory);
  ck_assert_ptr_nonnull(dir);
  usize count = 0;
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
      count++;
  }
  ck_assert_int_eq(closedir(dir), 0);
  return count;
}

static void write_original(void) {
  FILE *file = fopen(destination, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_int_ge(fputs("original contents\n", file), 0);
  ck_assert_int_eq(fclose(file), 0);
}

static void assert_original(void) {
  FILE *file = fopen(destination, "rb");
  ck_assert_ptr_nonnull(file);
  char contents[128] = {0};
  usize n = fread(contents, 1, sizeof(contents) - 1, file);
  ck_assert_uint_eq(n, strlen("original contents\n"));
  ck_assert_str_eq(contents, "original contents\n");
  ck_assert_int_eq(fclose(file), 0);
  ck_assert_uint_eq(entry_count(), 1);
}

static config_file_data load_saved(const char *path) {
  server_config base = config_get();
  config_file_data loaded = {0};
  config_file_error error;
  ck_assert_int_eq(
    config_load_file(path, &base, &loaded, &error),
    CONFIG_FILE_SUCCESS
  );
  return loaded;
}

static void assert_settings_eq(const server_config *a, const server_config *b) {
  ck_assert_str_eq(a->socks_address, b->socks_address);
  ck_assert_str_eq(a->admin_address, b->admin_address);
  ck_assert_uint_eq(a->socks_port, b->socks_port);
  ck_assert_uint_eq(a->admin_port, b->admin_port);
  ck_assert_uint_eq(a->handshake_buffer_size, b->handshake_buffer_size);
  ck_assert_uint_eq(a->relay_buffer_size, b->relay_buffer_size);
  ck_assert_uint_eq(a->handshake_timeout_seconds, b->handshake_timeout_seconds);
  ck_assert_uint_eq(a->connect_timeout_seconds, b->connect_timeout_seconds);
  ck_assert_uint_eq(a->relay_timeout_seconds, b->relay_timeout_seconds);
  ck_assert_int_eq(a->log_enabled, b->log_enabled);
  ck_assert_str_eq(a->log_path, b->log_path);
}

static void
assert_data_eq(const config_file_data *a, const config_file_data *b) {
  assert_settings_eq(&a->settings, &b->settings);
  ck_assert_uint_eq(a->users.count, b->users.count);
  for (usize i = 0; i < a->users.count; i++) {
    ck_assert_str_eq(a->users.users[i].username, b->users.users[i].username);
    ck_assert_str_eq(a->users.users[i].password, b->users.users[i].password);
  }
}

START_TEST(test_capture_and_round_trip_all_settings) {
  server_config settings = config_get();
  strcpy(settings.socks_address, "::1");
  strcpy(settings.admin_address, "192.0.2.10");
  settings.socks_port = 1085;
  settings.admin_port = 8090;
  settings.handshake_buffer_size = 2048;
  settings.relay_buffer_size = 32768;
  settings.handshake_timeout_seconds = 45;
  settings.connect_timeout_seconds = 60;
  settings.relay_timeout_seconds = 600;
  settings.log_enabled = false;
  strcpy(settings.log_path, "  logs/#=\"access\"\\latest.log \t ");
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  ck_assert_int_eq(
    config_add_user(" alice:one ", " secret:#=\\\"\n\r\t "),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(config_add_user("bob", "second"), AUTH_SUCCESS);
  config_file_data captured = config_file_capture();
  config_file_error error = {.line = 10, .key = "stale", .system_errno = EIO};

  ck_assert_int_eq(
    config_save_file(destination, &captured, &error),
    CONFIG_FILE_SUCCESS
  );
  ck_assert_uint_eq(error.line, 0);
  ck_assert_str_eq(error.key, "");
  ck_assert_int_eq(error.system_errno, 0);
  config_file_data loaded = load_saved(destination);
  assert_data_eq(&captured, &loaded);
  ck_assert_uint_eq(entry_count(), 1);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_empty_user_store_round_trip) {
  config_file_data captured = config_file_capture();
  ck_assert_uint_eq(captured.users.count, 0);
  ck_assert_ptr_null(captured.users.users);
  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  config_file_data loaded = load_saved(destination);
  assert_data_eq(&captured, &loaded);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_capture_is_independent_of_live_changes_and_shutdown) {
  ck_assert_int_eq(config_add_user("alice", "original"), AUTH_SUCCESS);
  config_file_data captured = config_file_capture();
  server_config settings = config_get();
  settings.relay_timeout_seconds++;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  ck_assert_int_eq(
    config_update_user_password("alice", "replacement"),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(config_add_user("bob", "new"), AUTH_SUCCESS);
  auth_shutdown();
  auth_init();

  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  config_file_data loaded = load_saved(destination);
  assert_data_eq(&captured, &loaded);
  ck_assert_str_eq(loaded.users.users[0].password, "original");
  ck_assert_uint_eq(loaded.users.count, 1);
  ck_assert_uint_eq(
    loaded.settings.relay_timeout_seconds,
    CONFIG_DEFAULT_RELAY_TIMEOUT_SECONDS
  );
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_runtime_updates_require_explicit_save) {
  ck_assert_int_eq(config_add_user("alice", "original"), AUTH_SUCCESS);
  config_file_data first = config_file_capture();
  ck_assert_int_eq(
    config_save_file(destination, &first, NULL),
    CONFIG_FILE_SUCCESS
  );
  config_finish_startup();
  server_config settings = config_get();
  settings.relay_buffer_size *= 2;
  settings.log_enabled = false;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  ck_assert_int_eq(
    config_update_user_password("alice", "replacement"),
    AUTH_SUCCESS
  );

  config_file_data loaded = load_saved(destination);
  assert_data_eq(&first, &loaded);
  config_file_free(&loaded);
  config_file_data second = config_file_capture();
  ck_assert_int_eq(
    config_save_file(destination, &second, NULL),
    CONFIG_FILE_SUCCESS
  );
  loaded = load_saved(destination);
  assert_data_eq(&second, &loaded);
  ck_assert_uint_eq(
    loaded.settings.relay_buffer_size,
    settings.relay_buffer_size
  );
  config_file_free(&loaded);
  config_file_free(&second);
  config_file_free(&first);
}
END_TEST

START_TEST(test_atomic_replacement_preserves_old_open_file) {
  write_original();
  FILE *old = fopen(destination, "rb");
  ck_assert_ptr_nonnull(old);
  config_file_data captured = config_file_capture();
  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  char text[128] = {0};
  ck_assert_uint_eq(
    fread(text, 1, sizeof(text) - 1, old),
    strlen("original contents\n")
  );
  ck_assert_str_eq(text, "original contents\n");
  struct stat old_info, new_info;
  ck_assert_int_eq(fstat(fileno(old), &old_info), 0);
  ck_assert_int_eq(stat(destination, &new_info), 0);
  ck_assert(old_info.st_ino != new_info.st_ino);
  ck_assert_int_eq(fclose(old), 0);
  config_file_data loaded = load_saved(destination);
  assert_data_eq(&captured, &loaded);
  ck_assert_uint_eq(entry_count(), 1);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_owner_only_permissions_ignore_umask) {
  write_original();
  ck_assert_int_eq(chmod(destination, 0644), 0);
  config_file_data captured = config_file_capture();
  mode_t old_mask = umask(0777);
  config_file_status status = config_save_file(destination, &captured, NULL);
  umask(old_mask);
  ck_assert_int_eq(status, CONFIG_FILE_SUCCESS);
  struct stat info;
  ck_assert_int_eq(stat(destination, &info), 0);
  ck_assert_uint_eq(info.st_mode & 0777, 0600);
  config_file_data loaded = load_saved(destination);
  assert_data_eq(&captured, &loaded);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_every_nonzero_byte_and_maximum_lengths_round_trip) {
  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  for (unsigned i = 0; i < AUTH_MAX_CREDENTIAL_LENGTH; i++) {
    username[i] = (char) (i + 1);
    password[i] = (char) (AUTH_MAX_CREDENTIAL_LENGTH - i);
  }
  username[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  password[AUTH_MAX_CREDENTIAL_LENGTH] = '\0';
  ck_assert_int_eq(config_add_user(username, password), AUTH_SUCCESS);
  server_config settings = config_get();
  memset(settings.log_path, ' ', sizeof(settings.log_path) - 1);
  settings.log_path[sizeof(settings.log_path) - 1] = '\0';
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  config_file_data captured = config_file_capture();
  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  config_file_data loaded = load_saved(destination);
  assert_data_eq(&captured, &loaded);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_saves_sorted_users_without_reordering_input) {
  ck_assert_int_eq(config_add_user("alice", "a-pass"), AUTH_SUCCESS);
  ck_assert_int_eq(config_add_user("bob", "b-pass"), AUTH_SUCCESS);
  ck_assert_int_eq(config_add_user("charlie", "c-pass"), AUTH_SUCCESS);
  config_file_data captured = config_file_capture();
  auth_user first = captured.users.users[0];
  captured.users.users[0] = captured.users.users[2];
  captured.users.users[2] = first;

  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  ck_assert_str_eq(captured.users.users[0].username, "charlie");
  ck_assert_str_eq(captured.users.users[2].username, "alice");
  FILE *file = fopen(destination, "rb");
  ck_assert_ptr_nonnull(file);
  char text[4096] = {0};
  ck_assert_uint_gt(fread(text, 1, sizeof(text) - 1, file), 0);
  ck_assert_int_eq(fclose(file), 0);
  char *alice = strstr(text, "user=alice:a-pass\n");
  char *bob = strstr(text, "user=bob:b-pass\n");
  char *charlie = strstr(text, "user=charlie:c-pass\n");
  ck_assert_ptr_nonnull(alice);
  ck_assert_ptr_nonnull(bob);
  ck_assert_ptr_nonnull(charlie);
  ck_assert(alice < bob && bob < charlie);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_invalid_snapshot_preserves_destination) {
  write_original();
  ck_assert_int_eq(config_add_user("alice", "secret"), AUTH_SUCCESS);
  ck_assert_int_eq(config_add_user("bob", "other"), AUTH_SUCCESS);
  config_file_data captured = config_file_capture();
  config_file_status expected = CONFIG_FILE_INVALID_VALUE;
  switch (_i) {
  case 0:
    captured.settings.socks_port = 0;
    break;
  case 1:
    captured.users.users[0].username[0] = '\0';
    break;
  case 2:
    captured.users.users[0].password[0] = '\0';
    break;
  case 3:
    memset(
      captured.users.users[0].username,
      'a',
      sizeof(captured.users.users[0].username)
    );
    break;
  case 4:
    memset(
      captured.users.users[0].password,
      'a',
      sizeof(captured.users.users[0].password)
    );
    break;
  case 5:
    strcpy(captured.users.users[1].username, captured.users.users[0].username);
    expected = CONFIG_FILE_DUPLICATE_USER;
    break;
  }
  config_file_error error;
  ck_assert_int_eq(config_save_file(destination, &captured, &error), expected);
  ck_assert_uint_eq(error.line, 0);
  ck_assert_int_eq(error.system_errno, 0);
  if (_i > 0) ck_assert_str_eq(error.key, "user");
  assert_original();
  config_file_free(&captured);
}
END_TEST

START_TEST(test_invalid_arguments_preserve_destination) {
  write_original();
  config_file_data captured = config_file_capture();
  config_file_error error = {.line = 1, .key = "stale", .system_errno = EIO};
  ck_assert_int_eq(
    config_save_file(NULL, &captured, &error),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  ck_assert_uint_eq(error.line, 0);
  ck_assert_str_eq(error.key, "");
  ck_assert_int_eq(error.system_errno, 0);
  ck_assert_int_eq(
    config_save_file("", &captured, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  ck_assert_int_eq(
    config_save_file(destination, NULL, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  captured.users.count = 1;
  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  captured.users.count = SIZE_MAX;
  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_INVALID_ARGUMENT
  );
  captured.users.count = 0;
  assert_original();
  config_file_free(&captured);
}
END_TEST

START_TEST(test_missing_parent_directory) {
  char path[4096];
  snprintf(path, sizeof(path), "%s/missing/server.conf", directory);
  config_file_data captured = config_file_capture();
  config_file_error error;
  ck_assert_int_eq(
    config_save_file(path, &captured, &error),
    CONFIG_FILE_IO_ERROR
  );
  ck_assert_int_eq(error.system_errno, ENOENT);
  ck_assert_uint_eq(error.line, 0);
  ck_assert_uint_eq(entry_count(), 0);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_rename_failure_cleans_temporary_file) {
  ck_assert_int_eq(mkdir(destination, 0700), 0);
  config_file_data captured = config_file_capture();
  config_file_error error;
  ck_assert_int_eq(
    config_save_file(destination, &captured, &error),
    CONFIG_FILE_IO_ERROR
  );
  ck_assert_int_ne(error.system_errno, 0);
  struct stat info;
  ck_assert_int_eq(stat(destination, &info), 0);
  ck_assert(S_ISDIR(info.st_mode));
  ck_assert_uint_eq(entry_count(), 1);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_unwritable_directory_preserves_destination) {
  // Root bypasses discretionary directory permissions.
  if (geteuid() == 0) return;
  write_original();
  config_file_data captured = config_file_capture();
  ck_assert_int_eq(chmod(directory, 0500), 0);
  config_file_error error;
  config_file_status status = config_save_file(destination, &captured, &error);
  ck_assert_int_eq(chmod(directory, 0700), 0);
  ck_assert_int_eq(status, CONFIG_FILE_IO_ERROR);
  ck_assert_int_eq(error.system_errno, EACCES);
  assert_original();
  config_file_free(&captured);
}
END_TEST

START_TEST(test_write_failure_preserves_destination_and_cleans_temporary_file) {
  write_original();
  config_file_data captured = config_file_capture();
  struct rlimit original_limit;
  ck_assert_int_eq(getrlimit(RLIMIT_FSIZE, &original_limit), 0);
  struct rlimit limited = original_limit;
  limited.rlim_cur = 1;
  void (*original_handler)(int) = signal(SIGXFSZ, SIG_IGN);
  ck_assert(original_handler != SIG_ERR);
  int changed = setrlimit(RLIMIT_FSIZE, &limited);
  if (changed != 0) {
    signal(SIGXFSZ, original_handler);
    ck_abort_msg("could not set file size limit");
  }
  config_file_error error;
  config_file_status status = config_save_file(destination, &captured, &error);
  int restored = setrlimit(RLIMIT_FSIZE, &original_limit);
  signal(SIGXFSZ, original_handler);

  ck_assert_int_eq(restored, 0);
  ck_assert_int_eq(status, CONFIG_FILE_IO_ERROR);
  ck_assert_int_eq(error.system_errno, EFBIG);
  assert_original();
  config_file_free(&captured);
}
END_TEST

START_TEST(test_symlink_replacement_leaves_referent_unchanged) {
  char referent[4096];
  snprintf(referent, sizeof(referent), "%s/referent.conf", directory);
  FILE *file = fopen(referent, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_int_ge(fputs("referent contents\n", file), 0);
  ck_assert_int_eq(fclose(file), 0);
  ck_assert_int_eq(symlink(referent, destination), 0);
  config_file_data captured = config_file_capture();
  ck_assert_int_eq(
    config_save_file(destination, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );

  struct stat info;
  ck_assert_int_eq(lstat(destination, &info), 0);
  ck_assert(S_ISREG(info.st_mode));
  file = fopen(referent, "rb");
  ck_assert_ptr_nonnull(file);
  char text[128] = {0};
  ck_assert_uint_gt(fread(text, 1, sizeof(text) - 1, file), 0);
  ck_assert_str_eq(text, "referent contents\n");
  ck_assert_int_eq(fclose(file), 0);
  config_file_data loaded = load_saved(destination);
  assert_data_eq(&captured, &loaded);
  ck_assert_uint_eq(entry_count(), 2);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_relative_destination) {
  ck_assert_int_eq(chdir(directory), 0);
  config_file_data captured = config_file_capture();
  ck_assert_int_eq(
    config_save_file("relative.conf", &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  config_file_data loaded = load_saved("relative.conf");
  assert_data_eq(&captured, &loaded);
  ck_assert_uint_eq(entry_count(), 1);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_hidden_destination) {
  char path[4096];
  snprintf(path, sizeof(path), "%s/.socks-config-ABCDEF", directory);
  config_file_data captured = config_file_capture();
  ck_assert_int_eq(
    config_save_file(path, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  config_file_data loaded = load_saved(path);
  assert_data_eq(&captured, &loaded);
  ck_assert_uint_eq(entry_count(), 1);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

START_TEST(test_maximum_destination_basename) {
  long maximum = pathconf(directory, _PC_NAME_MAX);
  ck_assert_int_gt(maximum, 0);
  char path[4096];
  usize prefix = strlen(directory);
  ck_assert_uint_lt(prefix + 1 + (usize) maximum, sizeof(path));
  memcpy(path, directory, prefix);
  path[prefix++] = '/';
  memset(path + prefix, 'a', (usize) maximum);
  path[prefix + (usize) maximum] = '\0';
  config_file_data captured = config_file_capture();
  ck_assert_int_eq(
    config_save_file(path, &captured, NULL),
    CONFIG_FILE_SUCCESS
  );
  config_file_data loaded = load_saved(path);
  assert_data_eq(&captured, &loaded);
  ck_assert_uint_eq(entry_count(), 1);
  config_file_free(&loaded);
  config_file_free(&captured);
}
END_TEST

static Suite *config_save_suite(void) {
  Suite *s = suite_create("server_config_save");
  TCase *tc = tcase_create("explicit_save");
  tcase_add_checked_fixture(tc, fixture_init, fixture_destroy);
  tcase_add_test(tc, test_capture_and_round_trip_all_settings);
  tcase_add_test(tc, test_empty_user_store_round_trip);
  tcase_add_test(tc, test_capture_is_independent_of_live_changes_and_shutdown);
  tcase_add_test(tc, test_runtime_updates_require_explicit_save);
  tcase_add_test(tc, test_atomic_replacement_preserves_old_open_file);
  tcase_add_test(tc, test_owner_only_permissions_ignore_umask);
  tcase_add_test(tc, test_every_nonzero_byte_and_maximum_lengths_round_trip);
  tcase_add_test(tc, test_saves_sorted_users_without_reordering_input);
  tcase_add_loop_test(tc, test_invalid_snapshot_preserves_destination, 0, 6);
  tcase_add_test(tc, test_invalid_arguments_preserve_destination);
  tcase_add_test(tc, test_missing_parent_directory);
  tcase_add_test(tc, test_rename_failure_cleans_temporary_file);
  tcase_add_test(tc, test_unwritable_directory_preserves_destination);
  tcase_add_test(
    tc,
    test_write_failure_preserves_destination_and_cleans_temporary_file
  );
  tcase_add_test(tc, test_symlink_replacement_leaves_referent_unchanged);
  tcase_add_test(tc, test_relative_destination);
  tcase_add_test(tc, test_hidden_destination);
  tcase_add_test(tc, test_maximum_destination_basename);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(config_save_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
