#include <check.h>
#include <inttypes.h>

#include <server/metrics_store.h>
#include <server/socks.h>

#include "config_test_utils.h"

#define _assert_metric_eq(actual, expected)                                    \
  ck_assert_msg(                                                               \
    (u64) (actual) == (u64) (expected),                                        \
    "expected %" PRIu64 ", got %" PRIu64,                                      \
    (u64) (expected),                                                          \
    (u64) (actual)                                                             \
  )

static void _fixture_init() {
  met_reset();
}

static void _create_sessions(usize count) {
  for (usize i = 0; i < count; i++) { met_session_created(); }
}

static void
_destroy_session(socks_session_outcome outcome, socks_status status) {
  socks_session session = {
    .request_status = status,
    .outcome = outcome,
  };
  met_session_destroyed(&session);
}

static void _assert_empty_snapshot(metrics_snapshot snapshot) {
  _assert_metric_eq(snapshot.total_sessions, 0);
  _assert_metric_eq(snapshot.current_sessions, 0);
  _assert_metric_eq(snapshot.max_sessions, 0);
  _assert_metric_eq(snapshot.relayed_bytes_c2r, 0);
  _assert_metric_eq(snapshot.relayed_bytes_r2c, 0);
  for (usize i = 0; i < (usize) N_SOCKS_STATUSES; i++) {
    _assert_metric_eq(snapshot.replies_by_status[i], 0);
  }
  _assert_metric_eq(snapshot.aborted_sessions, 0);
  _assert_metric_eq(snapshot.no_method_sessions, 0);
  _assert_metric_eq(snapshot.auth_fail_sessions, 0);
}

START_TEST(test_empty_snapshot) {
  _assert_empty_snapshot(met_get());
}
END_TEST

START_TEST(test_session_lifecycle) {
  _create_sessions(2);
  metrics_snapshot snapshot = met_get();
  _assert_metric_eq(snapshot.total_sessions, 2);
  _assert_metric_eq(snapshot.current_sessions, 2);
  _assert_metric_eq(snapshot.max_sessions, 2);

  _destroy_session(SES_ABORTED, S5R_SUCCESS);
  snapshot = met_get();
  _assert_metric_eq(snapshot.total_sessions, 2);
  _assert_metric_eq(snapshot.current_sessions, 1);
  _assert_metric_eq(snapshot.max_sessions, 2);
  _assert_metric_eq(snapshot.aborted_sessions, 1);

  // The peak stays at two even though three sessions are current afterwards.
  _create_sessions(2);
  snapshot = met_get();
  _assert_metric_eq(snapshot.total_sessions, 4);
  _assert_metric_eq(snapshot.current_sessions, 3);
  _assert_metric_eq(snapshot.max_sessions, 3);

  _destroy_session(SES_ABORTED, S5R_SUCCESS);
  _destroy_session(SES_ABORTED, S5R_SUCCESS);
  _destroy_session(SES_ABORTED, S5R_SUCCESS);
  snapshot = met_get();
  _assert_metric_eq(snapshot.total_sessions, 4);
  _assert_metric_eq(snapshot.current_sessions, 0);
  _assert_metric_eq(snapshot.max_sessions, 3);
  _assert_metric_eq(snapshot.aborted_sessions, 4);
}
END_TEST

START_TEST(test_replied_sessions_are_counted_by_status) {
  for (usize i = 0; i < (usize) N_SOCKS_STATUSES; i++) {
    _create_sessions(1);
    _destroy_session(SES_REPLIED, (socks_status) i);
  }

  metrics_snapshot snapshot = met_get();
  _assert_metric_eq(snapshot.total_sessions, N_SOCKS_STATUSES);
  _assert_metric_eq(snapshot.current_sessions, 0);
  _assert_metric_eq(snapshot.max_sessions, 1);
  for (usize i = 0; i < (usize) N_SOCKS_STATUSES; i++) {
    _assert_metric_eq(snapshot.replies_by_status[i], 1);
  }
  _assert_metric_eq(snapshot.aborted_sessions, 0);
  _assert_metric_eq(snapshot.no_method_sessions, 0);
  _assert_metric_eq(snapshot.auth_fail_sessions, 0);
}
END_TEST

START_TEST(test_non_reply_outcomes_are_separate) {
  _create_sessions(3);
  _destroy_session(SES_ABORTED, S5R_SUCCESS);
  _destroy_session(SES_NO_METHODS, S5R_CONN_REFUSED);
  _destroy_session(SES_AUTH_FAIL, S5R_SUCCESS);

  metrics_snapshot snapshot = met_get();
  _assert_metric_eq(snapshot.total_sessions, 3);
  _assert_metric_eq(snapshot.current_sessions, 0);
  _assert_metric_eq(snapshot.aborted_sessions, 1);
  _assert_metric_eq(snapshot.no_method_sessions, 1);
  _assert_metric_eq(snapshot.auth_fail_sessions, 1);
  for (usize i = 0; i < (usize) N_SOCKS_STATUSES; i++) {
    _assert_metric_eq(snapshot.replies_by_status[i], 0);
  }
}
END_TEST

START_TEST(test_relayed_bytes_are_independent) {
  met_data_relayed_c2r(1);
  met_data_relayed_c2r(4096);
  met_data_relayed_c2r(0);
  met_data_relayed_r2c(7);
  met_data_relayed_r2c(8192);

  metrics_snapshot snapshot = met_get();
  _assert_metric_eq(snapshot.relayed_bytes_c2r, 4097);
  _assert_metric_eq(snapshot.relayed_bytes_r2c, 8199);
  _assert_metric_eq(snapshot.total_sessions, 0);
  _assert_metric_eq(snapshot.current_sessions, 0);
}
END_TEST

START_TEST(test_snapshot_is_independent) {
  _create_sessions(1);
  met_data_relayed_c2r(3);

  metrics_snapshot snapshot = met_get();
  snapshot.total_sessions = 100;
  snapshot.current_sessions = 100;
  snapshot.max_sessions = 100;
  snapshot.relayed_bytes_c2r = 100;
  snapshot.relayed_bytes_r2c = 100;
  snapshot.replies_by_status[S5R_SUCCESS] = 100;
  snapshot.aborted_sessions = 100;
  snapshot.no_method_sessions = 100;
  snapshot.auth_fail_sessions = 100;

  snapshot = met_get();
  _assert_metric_eq(snapshot.total_sessions, 1);
  _assert_metric_eq(snapshot.current_sessions, 1);
  _assert_metric_eq(snapshot.max_sessions, 1);
  _assert_metric_eq(snapshot.relayed_bytes_c2r, 3);
  _assert_metric_eq(snapshot.relayed_bytes_r2c, 0);
  _assert_metric_eq(snapshot.replies_by_status[S5R_SUCCESS], 0);
  _assert_metric_eq(snapshot.aborted_sessions, 0);
  _assert_metric_eq(snapshot.no_method_sessions, 0);
  _assert_metric_eq(snapshot.auth_fail_sessions, 0);
}
END_TEST

START_TEST(test_reset_clears_all_metrics) {
  _create_sessions(2);
  met_data_relayed_c2r(11);
  met_data_relayed_r2c(13);
  _destroy_session(SES_REPLIED, S5R_CONN_REFUSED);
  _destroy_session(SES_AUTH_FAIL, S5R_SUCCESS);

  met_reset();
  _assert_empty_snapshot(met_get());
}
END_TEST

static Suite *_metrics_store_suite() {
  Suite *s = suite_create("server_metrics_store");
  TCase *tc = tcase_create("metrics");
  tcase_add_checked_fixture(tc, _fixture_init, NULL);

  tcase_add_test(tc, test_empty_snapshot);
  tcase_add_test(tc, test_session_lifecycle);
  tcase_add_test(tc, test_replied_sessions_are_counted_by_status);
  tcase_add_test(tc, test_non_reply_outcomes_are_separate);
  tcase_add_test(tc, test_relayed_bytes_are_independent);
  tcase_add_test(tc, test_snapshot_is_independent);
  tcase_add_test(tc, test_reset_clears_all_metrics);

  suite_add_tcase(s, tc);
  return s;
}

int main() {
  return _run_tests(_metrics_store_suite());
}
