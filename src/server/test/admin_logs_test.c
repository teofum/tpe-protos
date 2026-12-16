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
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
