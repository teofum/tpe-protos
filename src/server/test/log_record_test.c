#include <check.h>
#include <stdlib.h>
#include <string.h>

#include "../log_record.c"

static socks_address _make_ipv4_address(const char *ip, u16 port) {
  socks_address a = {.type = S5ADDR_IPV4};
  a.ipv4.sin_family = AF_INET;
  a.ipv4.sin_port = htons(port);
  ck_assert_int_eq(inet_pton(AF_INET, ip, &a.ipv4.sin_addr), 1);
  return a;
}

static socks_address _make_ipv6_address(const char *ip, u16 port) {
  socks_address a = {.type = S5ADDR_IPV6};
  a.ipv6.sin6_family = AF_INET6;
  a.ipv6.sin6_port = htons(port);
  ck_assert_int_eq(inet_pton(AF_INET6, ip, &a.ipv6.sin6_addr), 1);
  return a;
}

static bool _is_all_zeroes(const u8 *p, usize n) {
  for (usize i = 0; i < n; i++)
    if (p[i] != 0) return false;
  return true;
}

START_TEST(test_record_has_fixed_size) {
  ck_assert_uint_eq(sizeof(log_record), LOG_RECORD_SIZE);
}
END_TEST

START_TEST(test_auth_record_sets_header) {
  socks_address client = _make_ipv4_address("10.0.0.7", 51000);
  log_record rec;
  log_record_build_auth(
    &rec,
    42,
    1700000000123ull,
    &client,
    "alice",
    LOG_AUTH_OK
  );

  ck_assert_uint_eq(rec.header.type, LOG_TYPE_AUTH);
  ck_assert_uint_eq(rec.header.version, LOG_FORMAT_VERSION);
  ck_assert_uint_eq(rec.header.session_id, 42);
  ck_assert_uint_eq(rec.header.timestamp_ms, 1700000000123ull);
}
END_TEST

START_TEST(test_auth_record_stores_ipv4_client) {
  socks_address client = _make_ipv4_address("10.0.0.7", 51000);
  log_record rec;
  log_record_build_auth(&rec, 1, 0, &client, "alice", LOG_AUTH_BAD_PASSWORD);

  const u8 expected[IPV4_LEN] = {10, 0, 0, 7};
  ck_assert_uint_eq(rec.auth.client.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.auth.client.port, 51000);
  ck_assert_mem_eq(rec.auth.client.addr, expected, IPV4_LEN);
  ck_assert_str_eq(rec.auth.username, "alice");
  ck_assert_uint_eq(rec.auth.result, LOG_AUTH_BAD_PASSWORD);
}
END_TEST

START_TEST(test_auth_record_stores_ipv6_client) {
  socks_address client = _make_ipv6_address("::1", 443);
  log_record rec;
  log_record_build_auth(&rec, 1, 0, &client, "bob", LOG_AUTH_UNKNOWN_USER);

  u8 expected[IPV6_LEN] = {0};
  expected[IPV6_LEN - 1] = 1;
  ck_assert_uint_eq(rec.auth.client.atype, S5ADDR_IPV6);
  ck_assert_uint_eq(rec.auth.client.port, 443);
  ck_assert_mem_eq(rec.auth.client.addr, expected, IPV6_LEN);
}
END_TEST

START_TEST(test_auth_record_leaves_unused_bytes_zeroed) {
  socks_address client = _make_ipv4_address("10.0.0.7", 51000);
  log_record rec;
  memset(&rec, 0xAB, sizeof rec);
  log_record_build_auth(&rec, 1, 0, &client, "al", LOG_AUTH_OK);

  const u8 *name = (const u8 *) rec.auth.username;
  ck_assert(_is_all_zeroes(name + 2, sizeof rec.auth.username - 2));
  ck_assert(
    _is_all_zeroes(rec.auth.client.addr + IPV4_LEN, IPV6_LEN - IPV4_LEN)
  );
  const u8 *tail = (const u8 *) &rec.auth + sizeof rec.auth;
  ck_assert(_is_all_zeroes(tail, (const u8 *) (&rec + 1) - tail));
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
