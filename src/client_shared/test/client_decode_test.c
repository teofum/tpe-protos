#include <arpa/inet.h>
#include <check.h>
#include <stdlib.h>
#include <string.h>

#include <client_shared/response.h>
#include <shared/admin_types.h>
#include <shared/log_types.h>
#include <shared/utils.h>

static void put_u8(u8 **p, u8 v) { *(*p)++ = v; }

static void put_u16(u8 **p, u16 v) {
  v = htons(v);
  memcpy(*p, &v, sizeof v);
  *p += sizeof v;
}

static void put_u32(u8 **p, u32 v) {
  v = htonl(v);
  memcpy(*p, &v, sizeof v);
  *p += sizeof v;
}

static void put_u64(u8 **p, u64 v) {
  v = htonll(v);
  memcpy(*p, &v, sizeof v);
  *p += sizeof v;
}

START_TEST(test_decode_stats) {
  u8 storage[ADMIN_STATS_WIRE_SIZE + 1];
  memset(storage, 0, sizeof storage);
  u64 fields[ADMIN_STATS_FIELD_COUNT] = {0};
  fields[ADMIN_STATS_TOTAL_SESSIONS] = 7;
  fields[ADMIN_STATS_CURRENT_SESSIONS] = 3;
  fields[ADMIN_STATS_RELAYED_BYTES_R2C] = 12345;
  fields[ADMIN_STATS_REPLIES + S5R_CONN_REFUSED] = 9;
  fields[ADMIN_STATS_AUTH_FAIL_SESSIONS] = 2;
  for (usize i = 0; i < ADMIN_STATS_FIELD_COUNT; i++) {
    u64 network = htonll(fields[i]);
    memcpy(storage + 1 + i * sizeof network, &network, sizeof network);
  }

  client_response res = {
    .method = AM_STATS,
    .status = AR_SUCCESS,
    .dlen = ADMIN_STATS_WIRE_SIZE,
    .data = storage + 1,
  };
  cs_stats_data stats;
  ck_assert(res_decode_stats(&res, &stats));
  ck_assert_uint_eq(stats.total_sessions, 7);
  ck_assert_uint_eq(stats.current_sessions, 3);
  ck_assert_uint_eq(stats.relayed_bytes_r2c, 12345);
  ck_assert_uint_eq(stats.replies_by_status[S5R_CONN_REFUSED], 9);
  ck_assert_uint_eq(stats.auth_fail_sessions, 2);

  res.dlen--;
  ck_assert(!res_decode_stats(&res, &stats));
}
END_TEST

START_TEST(test_decode_list_users) {
  u8 body[64];
  u8 *p = body;
  put_u32(&p, 2);
  put_u8(&p, 5);
  memcpy(p, "alice", 5);
  p += 5;
  put_u8(&p, ROLE_MONITOR);
  put_u8(&p, 3);
  memcpy(p, "bob", 3);
  p += 3;
  put_u8(&p, ROLE_USER);

  client_response res = {
    .method = AM_LIST_USERS,
    .status = AR_SUCCESS,
    .dlen = (u32) (p - body),
    .data = body,
  };
  cs_users users = {0};
  ck_assert(res_decode_list_users(&res, &users));
  ck_assert_uint_eq(da_size(&users.records), 2);
  cs_user *first = da_get(&users.records, 0);
  ck_assert_str_eq(first->username, "alice");
  ck_assert_int_eq(first->role, ROLE_MONITOR);
  cs_user *second = da_get(&users.records, 1);
  ck_assert_str_eq(second->username, "bob");
  ck_assert_int_eq(second->role, ROLE_USER);
  da_free(&users.records);

  body[p - body] = 0;
  res.dlen++;
  ck_assert(!res_decode_list_users(&res, &users));
}
END_TEST

START_TEST(test_decode_logs_skips_unknown_record) {
  u8 body[128];
  u8 *p = body;
  put_u64(&p, 42);
  put_u8(&p, 0);
  put_u16(&p, 2);

  put_u8(&p, LOG_TYPE_AUTH);
  put_u16(&p, 8);
  put_u32(&p, 5);
  put_u64(&p, 9);
  put_u64(&p, 1000);
  put_u8(&p, LOG_AUTH_OK);
  put_u8(&p, 0); // absent endpoint
  put_u8(&p, 5);
  memcpy(p, "alice", 5);
  p += 5;

  put_u8(&p, 0x7F);
  put_u16(&p, 1);
  put_u32(&p, 6);
  put_u64(&p, 10);
  put_u64(&p, 2000);
  put_u8(&p, 0xAA);

  client_response res = {
    .method = AM_LOGS,
    .status = AR_SUCCESS,
    .dlen = (u32) (p - body),
    .data = body,
  };
  cs_log_record records[LOGS_MAX];
  usize count = 0;
  u64 next_cursor = 0;
  bool reached_end = true;
  ck_assert(
    res_decode_logs(&res, records, &count, &next_cursor, &reached_end)
  );
  ck_assert_uint_eq(next_cursor, 42);
  ck_assert_uint_eq(count, 1);
  ck_assert(!reached_end);
  ck_assert_int_eq(records[0].type, LOG_TYPE_AUTH);
  ck_assert_int_eq(records[0].auth.result, LOG_AUTH_OK);
  ck_assert_str_eq(records[0].auth.uname, "alice");

  res.dlen = (u32) (p - body) - 1;
  ck_assert(
    !res_decode_logs(&res, records, &count, &next_cursor, &reached_end)
  );
}
END_TEST

static Suite *client_decode_suite() {
  Suite *s = suite_create("client_decode");
  TCase *tc = tcase_create("decode");

  tcase_add_test(tc, test_decode_stats);
  tcase_add_test(tc, test_decode_list_users);
  tcase_add_test(tc, test_decode_logs_skips_unknown_record);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  SRunner *sr = srunner_create(client_decode_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
