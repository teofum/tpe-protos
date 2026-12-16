#include <arpa/inet.h>
#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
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
#define FIRST_INDEX 0u
#define FIRST_CASE 0
#define INET_PTON_SUCCESS 1
#define CLIENT_IPV4 "10.0.0.7"
#define CLIENT_PORT 51000u
#define TARGET_FQDN "example.com"
#define TARGET_IPV4 "93.184.216.34"
#define TARGET_PORT 443u
#define POP3_PORT 110u
#define POP3_USER "pop3user"
#define POP3_PASS "pop3pass"
#define BYTES_SENT_TO_REMOTE 1200u
#define BYTES_SENT_TO_CLIENT 34000u
#define SESSION_DURATION_MS 2500u

typedef struct {
  char dir[sizeof TEMP_DIR_TEMPLATE];
  char first[sizeof TEMP_DIR_TEMPLATE + sizeof "/" FIRST_LOG_NAME];
  char second[sizeof TEMP_DIR_TEMPLATE + sizeof "/" SECOND_LOG_NAME];
} temp_log_dir;

static temp_log_dir _make_temp_log_dir(void) {
  temp_log_dir t;
  strlcpy(t.dir, TEMP_DIR_TEMPLATE, sizeof t.dir);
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

static socks_address _make_ipv4_address(const char *ip, u16 port) {
  socks_address a = {.type = S5ADDR_IPV4};
  a.ipv4.sin_family = AF_INET;
  a.ipv4.sin_port = htons(port);
  ck_assert_int_eq(inet_pton(AF_INET, ip, &a.ipv4.sin_addr), INET_PTON_SUCCESS);
  return a;
}

static socks_access_info _make_access(auth_result result) {
  socks_access_info access;
  memset(&access, 0, sizeof access);
  access.session_id = SESSION_ID;
  access.client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  snprintf(access.username, sizeof access.username, "%s", USERNAME);
  access.auth_result = result;
  return access;
}

static log_record _read_single_record(const char *path) {
  log_store *store = log_store_open(path, NULL);
  ck_assert_ptr_nonnull(store);
  ck_assert_uint_eq(log_store_record_count(store), ONE_RECORD);
  log_record rec;
  ck_assert_int_eq(log_store_read(store, FIRST_INDEX, &rec), LOG_STORE_OK);
  log_store_close(store);
  return rec;
}

START_TEST(test_auth_event_records_session_user_and_client) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_access(AUTH_SUCCESS);

  ck_assert_int_eq(access_log_auth(&access), LOG_STORE_OK);
  access_log_shutdown();

  log_record rec = _read_single_record(t.first);
  ck_assert_uint_eq(rec.header.type, LOG_TYPE_AUTH);
  ck_assert_uint_eq(rec.header.session_id, SESSION_ID);
  ck_assert_str_eq(rec.auth.username, USERNAME);
  ck_assert_uint_eq(rec.auth.client.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.auth.client.port, CLIENT_PORT);
  ck_assert_uint_eq(rec.auth.result, LOG_AUTH_OK);
  _remove_temp_log_dir(&t);
}
END_TEST

static const auth_result AUTH_RESULTS[] = {
  AUTH_SUCCESS,
  AUTH_USER_NOT_FOUND,
  AUTH_PASSWD_INCORRECT,
  AUTH_INVALID_CREDENTIAL,
};

static const log_auth_result EXPECTED_LOG_RESULTS[] = {
  LOG_AUTH_OK,
  LOG_AUTH_UNKNOWN_USER,
  LOG_AUTH_BAD_PASSWORD,
  LOG_AUTH_INVALID_CREDENTIAL,
};

#define AUTH_RESULT_CASES (sizeof AUTH_RESULTS / sizeof *AUTH_RESULTS)

START_TEST(test_auth_event_maps_auth_result) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_access(AUTH_RESULTS[_i]);

  access_log_auth(&access);
  access_log_shutdown();

  ck_assert_uint_eq(
    _read_single_record(t.first).auth.result,
    EXPECTED_LOG_RESULTS[_i]
  );
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_auth_event_uses_current_time) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_access(AUTH_SUCCESS);

  u64 before = _wall_clock_ms();
  access_log_auth(&access);
  u64 after = _wall_clock_ms();
  access_log_shutdown();

  u64 logged = _read_single_record(t.first).header.timestamp_ms;
  ck_assert_uint_ge(logged, before);
  ck_assert_uint_le(logged, after);
  _remove_temp_log_dir(&t);
}
END_TEST

static socks_access_info _make_fqdn_request_access(void) {
  socks_access_info access = _make_access(AUTH_SUCCESS);
  access.requested_addr.type = S5ADDR_DNAME;
  snprintf(
    access.requested_fqdn,
    sizeof access.requested_fqdn,
    "%s",
    TARGET_FQDN
  );
  access.requested_port = TARGET_PORT;
  return access;
}

START_TEST(test_connect_event_records_requested_fqdn_and_connected_ip) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_fqdn_request_access();
  socks_address connected = _make_ipv4_address(TARGET_IPV4, TARGET_PORT);

  ck_assert_int_eq(
    access_log_connect(&access, &connected, S5R_SUCCESS),
    LOG_STORE_OK
  );
  access_log_shutdown();

  log_record rec = _read_single_record(t.first);
  ck_assert_uint_eq(rec.header.type, LOG_TYPE_CONNECT);
  ck_assert_uint_eq(rec.header.session_id, SESSION_ID);
  ck_assert_str_eq(rec.connect.username, USERNAME);
  ck_assert_uint_eq(rec.connect.status, S5R_SUCCESS);
  ck_assert_uint_eq(rec.connect.target.atype, S5ADDR_DNAME);
  ck_assert_str_eq(rec.connect.target.fqdn, TARGET_FQDN);
  ck_assert_uint_eq(rec.connect.target.port, TARGET_PORT);
  ck_assert_uint_eq(rec.connect.connected.atype, S5ADDR_IPV4);
  ck_assert_mem_eq(
    rec.connect.connected.addr,
    &connected.ipv4.sin_addr,
    IPV4_LEN
  );
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_pop3_cred_event_records_sniffed_credentials) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_access(AUTH_SUCCESS);
  access.requested_addr = _make_ipv4_address(TARGET_IPV4, POP3_PORT);
  access.requested_port = POP3_PORT;

  ck_assert_int_eq(
    access_log_pop3_cred(&access, POP3_USER, POP3_PASS),
    LOG_STORE_OK
  );
  access_log_shutdown();

  log_record rec = _read_single_record(t.first);
  ck_assert_uint_eq(rec.header.type, LOG_TYPE_POP3_CRED);
  ck_assert_uint_eq(rec.pop3_cred.target.port, POP3_PORT);
  ck_assert_str_eq(rec.pop3_cred.username, POP3_USER);
  ck_assert_str_eq(rec.pop3_cred.password, POP3_PASS);
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_connect_event_records_requested_ip_target) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_access(AUTH_SUCCESS);
  access.requested_addr = _make_ipv4_address(TARGET_IPV4, TARGET_PORT);
  access.requested_port = TARGET_PORT;

  access_log_connect(&access, &access.requested_addr, S5R_SUCCESS);
  access_log_shutdown();

  log_record rec = _read_single_record(t.first);
  ck_assert_uint_eq(rec.connect.target.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.connect.target.port, TARGET_PORT);
  ck_assert_mem_eq(
    rec.connect.target.ip,
    &access.requested_addr.ipv4.sin_addr,
    IPV4_LEN
  );
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_connect_event_failure_has_no_connected_address) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_fqdn_request_access();

  access_log_connect(&access, NULL, S5R_UNREACHABLE_HOST);
  access_log_shutdown();

  log_record rec = _read_single_record(t.first);
  ck_assert_uint_eq(rec.connect.status, S5R_UNREACHABLE_HOST);
  ck_assert_str_eq(rec.connect.target.fqdn, TARGET_FQDN);
  log_endpoint empty;
  memset(&empty, 0, sizeof empty);
  ck_assert_mem_eq(&rec.connect.connected, &empty, sizeof empty);
  _remove_temp_log_dir(&t);
}
END_TEST

START_TEST(test_close_event_records_session_reason_and_transfer) {
  temp_log_dir t = _make_temp_log_dir();
  _configure_log(true, t.first);
  socks_access_info access = _make_fqdn_request_access();
  access.last_state = ST_RELAY;
  access.bytes_client_to_remote = BYTES_SENT_TO_REMOTE;
  access.bytes_remote_to_client = BYTES_SENT_TO_CLIENT;

  ck_assert_int_eq(
    access_log_close(&access, LOG_CLOSE_REMOTE_CLOSED, SESSION_DURATION_MS),
    LOG_STORE_OK
  );
  access_log_shutdown();

  log_record rec = _read_single_record(t.first);
  ck_assert_uint_eq(rec.header.type, LOG_TYPE_CLOSE);
  ck_assert_uint_eq(rec.header.session_id, SESSION_ID);
  ck_assert_str_eq(rec.close.username, USERNAME);
  ck_assert_str_eq(rec.close.target.fqdn, TARGET_FQDN);
  ck_assert_uint_eq(rec.close.last_state, ST_RELAY);
  ck_assert_uint_eq(rec.close.reason, LOG_CLOSE_REMOTE_CLOSED);
  ck_assert_uint_eq(
    rec.close.transfer.bytes_client_to_remote,
    BYTES_SENT_TO_REMOTE
  );
  ck_assert_uint_eq(
    rec.close.transfer.bytes_remote_to_client,
    BYTES_SENT_TO_CLIENT
  );
  ck_assert_uint_eq(rec.close.transfer.duration_ms, SESSION_DURATION_MS);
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
  tcase_add_test(tc, test_auth_event_records_session_user_and_client);
  tcase_add_loop_test(
    tc,
    test_auth_event_maps_auth_result,
    0,
    AUTH_RESULT_CASES
  );
  tcase_add_test(tc, test_auth_event_uses_current_time);
  tcase_add_test(
    tc,
    test_connect_event_records_requested_fqdn_and_connected_ip
  );
  tcase_add_test(tc, test_pop3_cred_event_records_sniffed_credentials);
  tcase_add_test(tc, test_connect_event_records_requested_ip_target);
  tcase_add_test(tc, test_connect_event_failure_has_no_connected_address);
  tcase_add_test(tc, test_close_event_records_session_reason_and_transfer);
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
