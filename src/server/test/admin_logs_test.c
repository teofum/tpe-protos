#include <arpa/inet.h>
#include <check.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../admin_logs.c"
#include "../log_query.c"
#include "../log_record.c"
#include "../log_store.c"

#include <shared/utils.h>

#define REQUEST_CAPACITY (ADMIN_LOGS_FIXED_REQUEST_LEN + UINT8_MAX)
#define FROM_MS 1000u
#define BEFORE_MS 2000u
#define RUN_ID 3u
#define SESSION_ID 9u
#define CURSOR 42u
#define PAGE_SIZE 10u
#define NO_LIMIT_MS 0u
#define USERNAME "alice"
#define USERNAME_WITH_NUL "al\0ce"
#define USERNAME_WITH_NUL_LEN (sizeof USERNAME_WITH_NUL - 1)
#define EMPTY_USERNAME ""
#define EXTRA_BYTE 1u
#define TIMESTAMP_MS 1700000000123ull
#define CLIENT_IPV4 "10.0.0.7"
#define CLIENT_PORT 50000u
#define CONNECTED_IPV6 "2001:db8::1"
#define TARGET_FQDN "example.org"
#define TARGET_PORT 443u
#define BYTES_C2R 1234u
#define BYTES_R2C 56789u
#define DURATION_MS 4321u
#define UNKNOWN_TYPE 0x7Fu
#define NOTHING_ENCODED 0u
#define LONGEST_NAME_LEN UINT8_MAX
#define NAME_FILL_CHAR 'a'
#define INET_PTON_SUCCESS 1
#define RECORD_HEADER_LEN 23u
#define RLEN_OFFSET 1u

typedef struct {
  u64 from_ms, before_ms;
  u8 types;
  u32 run_id;
  u64 session_id, cursor;
  u16 max_records;
  const char *username;
  usize username_len;
} wire_request;

static wire_request _valid_request(void) {
  return (wire_request){
    .from_ms = FROM_MS,
    .before_ms = BEFORE_MS,
    .types = 1u << LOG_TYPE_CLOSE,
    .run_id = RUN_ID,
    .session_id = SESSION_ID,
    .cursor = CURSOR,
    .max_records = PAGE_SIZE,
    .username = USERNAME,
    .username_len = sizeof USERNAME - 1,
  };
}

static u8 *_put(u8 *at, const void *value, usize len) {
  memcpy(at, value, len);
  return at + len;
}

static usize _encode_request(const wire_request *req, u8 *out) {
  u64 from = htonll(req->from_ms), before = htonll(req->before_ms);
  u32 run = htonl(req->run_id);
  u64 session = htonll(req->session_id), cursor = htonll(req->cursor);
  u16 max_records = htons(req->max_records);
  u8 ulen = (u8) req->username_len;

  u8 *at = out;
  at = _put(at, &from, sizeof from);
  at = _put(at, &before, sizeof before);
  at = _put(at, &req->types, sizeof req->types);
  at = _put(at, &run, sizeof run);
  at = _put(at, &session, sizeof session);
  at = _put(at, &cursor, sizeof cursor);
  at = _put(at, &max_records, sizeof max_records);
  at = _put(at, &ulen, sizeof ulen);
  at = _put(at, req->username, req->username_len);
  return (usize) (at - out);
}

static admin_status _parse(const wire_request *req, admin_logs_request *out) {
  u8 data[REQUEST_CAPACITY];
  usize len = _encode_request(req, data);
  return admin_logs_parse_request(data, len, out);
}

/* -- Request parsing ------------------------------------------------------- */

START_TEST(test_request_fields_are_decoded_from_network_order) {
  wire_request req = _valid_request();
  admin_logs_request parsed;

  ck_assert_int_eq(_parse(&req, &parsed), AR_SUCCESS);
  ck_assert_uint_eq(parsed.filter.from_ms, FROM_MS);
  ck_assert_uint_eq(parsed.filter.before_ms, BEFORE_MS);
  ck_assert_uint_eq(
    parsed.filter.type_mask,
    log_query_type_bit(LOG_TYPE_CLOSE)
  );
  ck_assert_uint_eq(parsed.filter.run_id, RUN_ID);
  ck_assert_uint_eq(parsed.filter.session_id, SESSION_ID);
  ck_assert_str_eq(parsed.filter.username, USERNAME);
  ck_assert_uint_eq(parsed.cursor, CURSOR);
  ck_assert_uint_eq(parsed.max_records, PAGE_SIZE);
}
END_TEST

START_TEST(test_zero_before_means_no_upper_limit) {
  wire_request req = _valid_request();
  req.before_ms = NO_LIMIT_MS;
  admin_logs_request parsed;

  ck_assert_int_eq(_parse(&req, &parsed), AR_SUCCESS);
  ck_assert_uint_eq(parsed.filter.before_ms, UINT64_MAX);
}
END_TEST

START_TEST(test_empty_username_matches_any_user) {
  wire_request req = _valid_request();
  req.username = EMPTY_USERNAME;
  req.username_len = 0;
  admin_logs_request parsed;

  ck_assert_int_eq(_parse(&req, &parsed), AR_SUCCESS);
  ck_assert_str_eq(parsed.filter.username, EMPTY_USERNAME);
}
END_TEST

START_TEST(test_length_not_matching_username_is_bad_request) {
  wire_request req = _valid_request();
  u8 data[REQUEST_CAPACITY];
  usize len = _encode_request(&req, data);
  admin_logs_request parsed;

  ck_assert_int_eq(
    admin_logs_parse_request(data, len - EXTRA_BYTE, &parsed),
    AR_BAD_REQUEST
  );
  ck_assert_int_eq(
    admin_logs_parse_request(data, len + EXTRA_BYTE, &parsed),
    AR_BAD_REQUEST
  );
}
END_TEST

START_TEST(test_request_shorter_than_fixed_part_is_bad_request) {
  u8 data[ADMIN_LOGS_FIXED_REQUEST_LEN] = {0};
  admin_logs_request parsed;

  ck_assert_int_eq(
    admin_logs_parse_request(data, sizeof data - EXTRA_BYTE, &parsed),
    AR_BAD_REQUEST
  );
}
END_TEST

START_TEST(test_max_records_out_of_range_is_bad_request) {
  wire_request req = _valid_request();
  admin_logs_request parsed;

  req.max_records = 0;
  ck_assert_int_eq(_parse(&req, &parsed), AR_BAD_REQUEST);
  req.max_records = ADMIN_LOGS_MAX_RECORDS + 1;
  ck_assert_int_eq(_parse(&req, &parsed), AR_BAD_REQUEST);
  req.max_records = ADMIN_LOGS_MAX_RECORDS;
  ck_assert_int_eq(_parse(&req, &parsed), AR_SUCCESS);
}
END_TEST

START_TEST(test_username_with_nul_is_bad_request) {
  wire_request req = _valid_request();
  req.username = USERNAME_WITH_NUL;
  req.username_len = USERNAME_WITH_NUL_LEN;
  admin_logs_request parsed;

  ck_assert_int_eq(_parse(&req, &parsed), AR_BAD_REQUEST);
}
END_TEST

START_TEST(test_before_earlier_than_from_is_bad_request) {
  wire_request req = _valid_request();
  req.from_ms = BEFORE_MS;
  req.before_ms = FROM_MS;
  admin_logs_request parsed;

  ck_assert_int_eq(_parse(&req, &parsed), AR_BAD_REQUEST);
}
END_TEST

/* -- Record encoding ------------------------------------------------------ */

static socks_address _ipv4_address(const char *ip, u16 port) {
  socks_address a = {.type = S5ADDR_IPV4};
  a.ipv4.sin_family = AF_INET;
  a.ipv4.sin_port = htons(port);
  ck_assert_int_eq(inet_pton(AF_INET, ip, &a.ipv4.sin_addr), INET_PTON_SUCCESS);
  return a;
}

static socks_address _ipv6_address(const char *ip, u16 port) {
  socks_address a = {.type = S5ADDR_IPV6};
  a.ipv6.sin6_family = AF_INET6;
  a.ipv6.sin6_port = htons(port);
  ck_assert_int_eq(
    inet_pton(AF_INET6, ip, &a.ipv6.sin6_addr),
    INET_PTON_SUCCESS
  );
  return a;
}

static u8 *_put_u8(u8 *at, u8 value) {
  return _put(at, &value, sizeof value);
}

static u8 *_put_u16(u8 *at, u16 value) {
  u16 net = htons(value);
  return _put(at, &net, sizeof net);
}

static u8 *_put_u64(u8 *at, u64 value) {
  u64 net = htonll(value);
  return _put(at, &net, sizeof net);
}

static u8 *_put_record_header(u8 *at, u8 type, u16 body_len) {
  u32 run = htonl(RUN_ID);
  at = _put_u8(at, type);
  at = _put_u16(at, body_len);
  at = _put(at, &run, sizeof run);
  at = _put_u64(at, SESSION_ID);
  return _put_u64(at, TIMESTAMP_MS);
}

static u8 *_put_ipv4_endpoint(u8 *at, const char *ip, u16 port) {
  struct in_addr addr;
  inet_pton(AF_INET, ip, &addr);
  at = _put_u8(at, S5ADDR_IPV4);
  at = _put(at, &addr, sizeof addr);
  return _put_u16(at, port);
}

static u8 *_put_ipv6_endpoint(u8 *at, const char *ip, u16 port) {
  struct in6_addr addr;
  inet_pton(AF_INET6, ip, &addr);
  at = _put_u8(at, S5ADDR_IPV6);
  at = _put(at, &addr, sizeof addr);
  return _put_u16(at, port);
}

static u8 *_put_name(u8 *at, const char *name) {
  usize len = strlen(name);
  at = _put_u8(at, (u8) len);
  return _put(at, name, len);
}

static u8 *_put_fqdn_target(u8 *at, const char *fqdn, u16 port) {
  at = _put_u8(at, S5ADDR_DNAME);
  at = _put_name(at, fqdn);
  return _put_u16(at, port);
}

static void _stamp(log_record *rec) {
  rec->header.run_id = RUN_ID;
}

static void _assert_encodes_to(
  const log_record *rec,
  const u8 *expected,
  usize expected_len
) {
  u8 encoded[ADMIN_LOGS_MAX_ENCODED_RECORD];
  ck_assert_uint_eq(admin_logs_encode_record(rec, encoded), expected_len);
  ck_assert_mem_eq(encoded, expected, expected_len);
}

static void _assert_body_length_matches(const u8 *encoded, usize total) {
  u16 rlen;
  memcpy(&rlen, encoded + RLEN_OFFSET, sizeof rlen);
  ck_assert_uint_eq(ntohs(rlen), total - RECORD_HEADER_LEN);
}

START_TEST(test_auth_record_is_encoded) {
  socks_address client = _ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  log_record rec;
  log_record_build_auth(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    USERNAME,
    LOG_AUTH_BAD_PASSWORD
  );
  _stamp(&rec);

  u8 body[ADMIN_LOGS_MAX_ENCODED_RECORD];
  u8 *end = _put_u8(body, LOG_AUTH_BAD_PASSWORD);
  end = _put_ipv4_endpoint(end, CLIENT_IPV4, CLIENT_PORT);
  end = _put_name(end, USERNAME);
  u16 body_len = (u16) (end - body);

  u8 expected[ADMIN_LOGS_MAX_ENCODED_RECORD];
  u8 *at = _put_record_header(expected, LOG_TYPE_AUTH, body_len);
  at = _put(at, body, body_len);
  _assert_encodes_to(&rec, expected, (usize) (at - expected));
}
END_TEST

START_TEST(test_connect_record_with_fqdn_target_is_encoded) {
  socks_address client = _ipv4_address(CLIENT_IPV4, CLIENT_PORT);
  socks_address connected = _ipv6_address(CONNECTED_IPV6, TARGET_PORT);
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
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
  _stamp(&rec);

  u8 body[ADMIN_LOGS_MAX_ENCODED_RECORD];
  u8 *end = _put_u8(body, S5R_SUCCESS);
  end = _put_ipv4_endpoint(end, CLIENT_IPV4, CLIENT_PORT);
  end = _put_name(end, USERNAME);
  end = _put_fqdn_target(end, TARGET_FQDN, TARGET_PORT);
  end = _put_ipv6_endpoint(end, CONNECTED_IPV6, TARGET_PORT);
  u16 body_len = (u16) (end - body);

  u8 expected[ADMIN_LOGS_MAX_ENCODED_RECORD];
  u8 *at = _put_record_header(expected, LOG_TYPE_CONNECT, body_len);
  at = _put(at, body, body_len);
  _assert_encodes_to(&rec, expected, (usize) (at - expected));
}
END_TEST

START_TEST(test_close_record_without_client_or_user_is_encoded) {
  log_target target = log_target_from_fqdn(TARGET_FQDN, TARGET_PORT);
  log_transfer transfer = {
    .bytes_client_to_remote = BYTES_C2R,
    .bytes_remote_to_client = BYTES_R2C,
    .duration_ms = DURATION_MS,
  };
  log_record rec;
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    NULL,
    NULL,
    &target,
    ST_RELAY,
    LOG_CLOSE_REMOTE_CLOSED,
    &transfer
  );
  _stamp(&rec);

  u8 body[ADMIN_LOGS_MAX_ENCODED_RECORD];
  u8 *end = _put_u8(body, LOG_CLOSE_REMOTE_CLOSED);
  end = _put_u8(end, ADMIN_LOGS_STATE_RELAY);
  end = _put_u8(end, ADMIN_LOGS_ABSENT_ADDRESS);
  end = _put_name(end, EMPTY_USERNAME);
  end = _put_fqdn_target(end, TARGET_FQDN, TARGET_PORT);
  end = _put_u64(end, BYTES_C2R);
  end = _put_u64(end, BYTES_R2C);
  end = _put_u64(end, DURATION_MS);
  u16 body_len = (u16) (end - body);

  u8 expected[ADMIN_LOGS_MAX_ENCODED_RECORD];
  u8 *at = _put_record_header(expected, LOG_TYPE_CLOSE, body_len);
  at = _put(at, body, body_len);
  _assert_encodes_to(&rec, expected, (usize) (at - expected));
}
END_TEST

START_TEST(test_largest_close_record_fits_encoded_bound) {
  char longest[LONGEST_NAME_LEN + 1];
  memset(longest, NAME_FILL_CHAR, LONGEST_NAME_LEN);
  longest[LONGEST_NAME_LEN] = '\0';
  socks_address client = _ipv6_address(CONNECTED_IPV6, CLIENT_PORT);
  log_target target = log_target_from_fqdn(longest, TARGET_PORT);
  log_record rec;
  log_record_build_close(
    &rec,
    SESSION_ID,
    TIMESTAMP_MS,
    &client,
    longest,
    &target,
    ST_RELAY,
    LOG_CLOSE_CLIENT_CLOSED,
    NULL
  );

  u8 encoded[ADMIN_LOGS_MAX_ENCODED_RECORD];
  usize len = admin_logs_encode_record(&rec, encoded);
  ck_assert_uint_eq(len, ADMIN_LOGS_MAX_ENCODED_RECORD);
  _assert_body_length_matches(encoded, len);
}
END_TEST

START_TEST(test_unknown_record_type_is_not_encoded) {
  log_record rec = {0};
  rec.header.type = UNKNOWN_TYPE;
  u8 encoded[ADMIN_LOGS_MAX_ENCODED_RECORD];

  ck_assert_uint_eq(admin_logs_encode_record(&rec, encoded), NOTHING_ENCODED);
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_admin_logs");
  TCase *tc = tcase_create("request");
  tcase_add_test(tc, test_request_fields_are_decoded_from_network_order);
  tcase_add_test(tc, test_zero_before_means_no_upper_limit);
  tcase_add_test(tc, test_empty_username_matches_any_user);
  tcase_add_test(tc, test_length_not_matching_username_is_bad_request);
  tcase_add_test(tc, test_request_shorter_than_fixed_part_is_bad_request);
  tcase_add_test(tc, test_max_records_out_of_range_is_bad_request);
  tcase_add_test(tc, test_username_with_nul_is_bad_request);
  tcase_add_test(tc, test_before_earlier_than_from_is_bad_request);
  suite_add_tcase(s, tc);

  TCase *records = tcase_create("record");
  tcase_add_test(records, test_auth_record_is_encoded);
  tcase_add_test(records, test_connect_record_with_fqdn_target_is_encoded);
  tcase_add_test(records, test_close_record_without_client_or_user_is_encoded);
  tcase_add_test(records, test_largest_close_record_fits_encoded_bound);
  tcase_add_test(records, test_unknown_record_type_is_not_encoded);
  suite_add_tcase(s, records);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
