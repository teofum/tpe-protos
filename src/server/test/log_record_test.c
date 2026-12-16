#include <check.h>
#include <stdlib.h>
#include <string.h>

#include "../log_record.c"

#define INET_PTON_SUCCESS 1
#define GARBAGE_BYTE 0xAB

#define SESSION_ID 42u
#define TIMESTAMP_MS 1700000000123ull

#define CLIENT_IPV4 "10.0.0.7"
#define CLIENT_IPV6 "::1"
#define CLIENT_PORT 51000u

#define TARGET_IPV4 "93.184.216.34"
#define TARGET_IPV6 "2001:db8::1"
#define TARGET_FQDN "example.com"
#define TARGET_PORT 443u

#define USERNAME "alice"
#define POP3_PORT 110u
#define POP3_USERNAME "pop3user"
#define POP3_PASSWORD "pop3pass"

#define BYTES_CLIENT_TO_REMOTE 1234u
#define BYTES_REMOTE_TO_CLIENT 567890u
#define DURATION_MS 4321u

static socks_address _make_ipv4_address(const char *ip, u16 port) {
  socks_address a = {.type = S5ADDR_IPV4};
  a.ipv4.sin_family = AF_INET;
  a.ipv4.sin_port = htons(port);
  ck_assert_int_eq(inet_pton(AF_INET, ip, &a.ipv4.sin_addr), INET_PTON_SUCCESS);
  return a;
}

static socks_address _make_ipv6_address(const char *ip, u16 port) {
  socks_address a = {.type = S5ADDR_IPV6};
  a.ipv6.sin6_family = AF_INET6;
  a.ipv6.sin6_port = htons(port);
  ck_assert_int_eq(
    inet_pton(AF_INET6, ip, &a.ipv6.sin6_addr),
    INET_PTON_SUCCESS
  );
  return a;
}

static bool _is_all_zeroes(const u8 *p, usize n) {
  for (usize i = 0; i < n; i++)
    if (p[i] != 0) return false;
  return true;
}

static bool _is_zeroed_after_string(const char *field, usize capacity) {
  usize used = strlen(field);
  return _is_all_zeroes((const u8 *) field + used, capacity - used);
}

static bool _is_zeroed_after(const void *field_end, const log_record *rec) {
  const u8 *start = field_end;
  const u8 *record_end = (const u8 *) (rec + 1);
  return _is_all_zeroes(start, record_end - start);
}

START_TEST(test_record_has_fixed_size) {
  ck_assert_uint_eq(sizeof(log_record), LOG_RECORD_SIZE);
}
END_TEST

START_TEST(test_auth_record_sets_header) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_record rec;
  log_record_build_auth(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    LOG_AUTH_OK
  );

  ck_assert_uint_eq(rec.header.type, LOG_TYPE_AUTH);
  ck_assert_uint_eq(rec.header.version, LOG_FORMAT_VERSION);
  ck_assert_uint_eq(rec.header.session_id, SESSION_ID);
  ck_assert_uint_eq(rec.header.timestamp_ms, TIMESTAMP_MS);
}
END_TEST

START_TEST(test_auth_record_stores_ipv4_client) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_record rec;
  log_record_build_auth(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    LOG_AUTH_BAD_PASSWORD
  );

  ck_assert_uint_eq(rec.auth.client.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.auth.client.port, CLIENT_PORT);
  ck_assert_mem_eq(rec.auth.client.addr, &client.ipv4.sin_addr, IPV4_LEN);
  ck_assert_str_eq(rec.auth.username, USERNAME);
  ck_assert_uint_eq(rec.auth.result, LOG_AUTH_BAD_PASSWORD);
}
END_TEST

START_TEST(test_auth_record_stores_ipv6_client) {
  socks_address client = _make_ipv6_address(CLIENT_IPV6, CLIENT_PORT);
  log_record rec;
  log_record_build_auth(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    LOG_AUTH_UNKNOWN_USER
  );

  ck_assert_uint_eq(rec.auth.client.atype, S5ADDR_IPV6);
  ck_assert_uint_eq(rec.auth.client.port, CLIENT_PORT);
  ck_assert_mem_eq(rec.auth.client.addr, &client.ipv6.sin6_addr, IPV6_LEN);
}
END_TEST

START_TEST(test_auth_record_leaves_unused_bytes_zeroed) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_record rec;
  memset(&rec, GARBAGE_BYTE, sizeof rec);
  log_record_build_auth(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    LOG_AUTH_OK
  );

  ck_assert(
    _is_zeroed_after_string(rec.auth.username, sizeof rec.auth.username)
  );
  ck_assert(
    _is_all_zeroes(rec.auth.client.addr + IPV4_LEN, IPV6_LEN - IPV4_LEN)
  );
  ck_assert(_is_zeroed_after(&rec.auth + 1, &rec));
}
END_TEST

START_TEST(test_target_from_ipv4_address) {
  socks_address addr = _make_ipv4_address(TARGET_IPV4, TARGET_PORT);
  log_target target = log_target_from_address(&addr);

  ck_assert_uint_eq(target.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(target.port, TARGET_PORT);
  ck_assert_mem_eq(target.ip, &addr.ipv4.sin_addr, IPV4_LEN);
}
END_TEST

START_TEST(test_target_from_ipv6_address) {
  socks_address addr = _make_ipv6_address(TARGET_IPV6, TARGET_PORT);
  log_target target = log_target_from_address(&addr);

  ck_assert_uint_eq(target.atype, S5ADDR_IPV6);
  ck_assert_uint_eq(target.port, TARGET_PORT);
  ck_assert_mem_eq(target.ip, &addr.ipv6.sin6_addr, IPV6_LEN);
}
END_TEST

START_TEST(test_target_from_fqdn) {
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);

  ck_assert_uint_eq(target.atype, S5ADDR_DNAME);
  ck_assert_uint_eq(target.port, TARGET_PORT);
  ck_assert_str_eq(target.fqdn, TARGET_FQDN);
  ck_assert(_is_zeroed_after_string(target.fqdn, sizeof target.fqdn));
}
END_TEST

START_TEST(test_connect_record_sets_header_and_status) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  log_record_build_connect(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    NULL,
    S5R_UNREACHABLE_HOST
  );

  ck_assert_uint_eq(rec.header.type, LOG_TYPE_CONNECT);
  ck_assert_uint_eq(rec.header.version, LOG_FORMAT_VERSION);
  ck_assert_uint_eq(rec.header.session_id, SESSION_ID);
  ck_assert_uint_eq(rec.header.timestamp_ms, TIMESTAMP_MS);
  ck_assert_uint_eq(rec.connect.status, S5R_UNREACHABLE_HOST);
}
END_TEST

START_TEST(test_connect_record_stores_client_user_and_target) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  log_record_build_connect(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    NULL,
    S5R_SUCCESS
  );

  ck_assert_uint_eq(rec.connect.client.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.connect.client.port, CLIENT_PORT);
  ck_assert_str_eq(rec.connect.username, USERNAME);
  ck_assert_mem_eq(&rec.connect.target, &target, sizeof target);
}
END_TEST

START_TEST(test_connect_record_stores_connected_address) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  socks_address connected = _make_ipv6_address(TARGET_IPV6, TARGET_PORT);
  log_record rec;
  log_record_build_connect(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    &connected,
    S5R_SUCCESS
  );

  ck_assert_uint_eq(rec.connect.connected.atype, S5ADDR_IPV6);
  ck_assert_uint_eq(rec.connect.connected.port, TARGET_PORT);
  ck_assert_mem_eq(
    rec.connect.connected.addr,
    &connected.ipv6.sin6_addr,
    IPV6_LEN
  );
}
END_TEST

START_TEST(test_connect_record_without_connected_address_leaves_it_empty) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  memset(&rec, GARBAGE_BYTE, sizeof rec);
  log_record_build_connect(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    NULL,
    S5R_CONN_REFUSED
  );

  ck_assert(
    _is_all_zeroes((const u8 *) &rec.connect.connected, sizeof(log_endpoint))
  );
}
END_TEST

START_TEST(test_connect_record_leaves_unused_bytes_zeroed) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  memset(&rec, GARBAGE_BYTE, sizeof rec);
  log_record_build_connect(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    NULL,
    S5R_SUCCESS
  );

  ck_assert(
    _is_zeroed_after_string(rec.connect.username, sizeof rec.connect.username)
  );
  ck_assert(_is_zeroed_after(&rec.connect + 1, &rec));
}
END_TEST

static const log_transfer TRANSFER = {
  .bytes_client_to_remote = BYTES_CLIENT_TO_REMOTE,
  .bytes_remote_to_client = BYTES_REMOTE_TO_CLIENT,
  .duration_ms = DURATION_MS,
};

START_TEST(test_close_record_sets_header_and_reason) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    ST_RELAY,
    LOG_CLOSE_REMOTE_CLOSED,
    &TRANSFER
  );

  ck_assert_uint_eq(rec.header.type, LOG_TYPE_CLOSE);
  ck_assert_uint_eq(rec.header.version, LOG_FORMAT_VERSION);
  ck_assert_uint_eq(rec.header.session_id, SESSION_ID);
  ck_assert_uint_eq(rec.header.timestamp_ms, TIMESTAMP_MS);
  ck_assert_uint_eq(rec.close.reason, LOG_CLOSE_REMOTE_CLOSED);
}
END_TEST

START_TEST(test_close_record_stores_session_context) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    ST_RELAY,
    LOG_CLOSE_CLIENT_CLOSED,
    &TRANSFER
  );

  ck_assert_uint_eq(rec.close.client.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.close.client.port, CLIENT_PORT);
  ck_assert_str_eq(rec.close.username, USERNAME);
  ck_assert_mem_eq(&rec.close.target, &target, sizeof target);
  ck_assert_uint_eq(rec.close.last_state, ST_RELAY);
}
END_TEST

START_TEST(test_close_record_stores_transfer) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    ST_RELAY,
    LOG_CLOSE_RELAY_IDLE_TIMEOUT,
    &TRANSFER
  );

  ck_assert_uint_eq(
    rec.close.transfer.bytes_client_to_remote,
    BYTES_CLIENT_TO_REMOTE
  );
  ck_assert_uint_eq(
    rec.close.transfer.bytes_remote_to_client,
    BYTES_REMOTE_TO_CLIENT
  );
  ck_assert_uint_eq(rec.close.transfer.duration_ms, DURATION_MS);
}
END_TEST

START_TEST(test_close_record_before_auth_leaves_user_and_target_empty) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_record rec;
  memset(&rec, GARBAGE_BYTE, sizeof rec);
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    NULL,
    NULL,
    ST_HELLO,
    LOG_CLOSE_PROTOCOL_ERROR,
    &TRANSFER
  );

  ck_assert(
    _is_all_zeroes((const u8 *) rec.close.username, sizeof rec.close.username)
  );
  ck_assert(
    _is_all_zeroes((const u8 *) &rec.close.target, sizeof rec.close.target)
  );
}
END_TEST

START_TEST(test_close_record_leaves_unused_bytes_zeroed) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  memset(&rec, GARBAGE_BYTE, sizeof rec);
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    ST_RELAY,
    LOG_CLOSE_CLIENT_CLOSED,
    &TRANSFER
  );

  ck_assert(
    _is_zeroed_after_string(rec.close.username, sizeof rec.close.username)
  );
  ck_assert(_is_zeroed_after(&rec.close + 1, &rec));
}
END_TEST

START_TEST(test_pop3_cred_record_stores_credentials) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  socks_address target_addr = _make_ipv4_address(TARGET_IPV4, POP3_PORT);
  log_target target = log_target_from_address(&target_addr);
  log_record rec;
  log_record_build_pop3_cred(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    &target,
    POP3_USERNAME,
    POP3_PASSWORD
  );

  ck_assert_uint_eq(rec.header.type, LOG_TYPE_POP3_CRED);
  ck_assert_uint_eq(rec.pop3_cred.client.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.pop3_cred.client.port, CLIENT_PORT);
  ck_assert_mem_eq(&rec.pop3_cred.target, &target, sizeof target);
  ck_assert_str_eq(rec.pop3_cred.username, POP3_USERNAME);
  ck_assert_str_eq(rec.pop3_cred.password, POP3_PASSWORD);
}
END_TEST

START_TEST(test_pop3_cred_record_username_is_sniffed_user) {
  log_target target = log_target_from_fqdn(TARGET_FQDN, POP3_PORT);
  log_record rec;
  log_record_build_pop3_cred(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    NULL,
    &target,
    POP3_USERNAME,
    POP3_PASSWORD
  );

  ck_assert_str_eq(log_record_username(&rec), POP3_USERNAME);
}
END_TEST

START_TEST(test_username_of_connect_record) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  log_record_build_connect(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    NULL,
    S5R_UNREACHABLE_HOST
  );

  ck_assert_ptr_eq(log_record_username(&rec), rec.connect.username);
}
END_TEST

START_TEST(test_username_of_close_record) {
  socks_address client = _make_ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_record rec;
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    &target,
    ST_RELAY,
    LOG_CLOSE_REMOTE_CLOSED,
    &TRANSFER
  );

  ck_assert_ptr_eq(log_record_username(&rec), rec.close.username);
}
END_TEST

START_TEST(test_username_of_record_without_user_is_null) {
  log_record rec;
  memset(&rec, 0, sizeof rec);
  rec.header.type = LOG_TYPE_ADMIN;

  ck_assert_ptr_null(log_record_username(&rec));
}
END_TEST

Suite *log_record_suite(void) {
  Suite *s = suite_create("log_record");
  TCase *tc = tcase_create("core");
  tcase_add_test(tc, test_record_has_fixed_size);
  tcase_add_test(tc, test_auth_record_sets_header);
  tcase_add_test(tc, test_auth_record_stores_ipv4_client);
  tcase_add_test(tc, test_auth_record_stores_ipv6_client);
  tcase_add_test(tc, test_auth_record_leaves_unused_bytes_zeroed);
  tcase_add_test(tc, test_target_from_ipv4_address);
  tcase_add_test(tc, test_target_from_ipv6_address);
  tcase_add_test(tc, test_target_from_fqdn);
  tcase_add_test(tc, test_connect_record_sets_header_and_status);
  tcase_add_test(tc, test_connect_record_stores_client_user_and_target);
  tcase_add_test(tc, test_connect_record_stores_connected_address);
  tcase_add_test(
    tc,
    test_connect_record_without_connected_address_leaves_it_empty
  );
  tcase_add_test(tc, test_connect_record_leaves_unused_bytes_zeroed);
  tcase_add_test(tc, test_close_record_sets_header_and_reason);
  tcase_add_test(tc, test_close_record_stores_session_context);
  tcase_add_test(tc, test_close_record_stores_transfer);
  tcase_add_test(
    tc,
    test_close_record_before_auth_leaves_user_and_target_empty
  );
  tcase_add_test(tc, test_close_record_leaves_unused_bytes_zeroed);
  tcase_add_test(tc, test_pop3_cred_record_stores_credentials);
  tcase_add_test(tc, test_pop3_cred_record_username_is_sniffed_user);
  tcase_add_test(tc, test_username_of_connect_record);
  tcase_add_test(tc, test_username_of_close_record);
  tcase_add_test(tc, test_username_of_record_without_user_is_null);
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(log_record_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
