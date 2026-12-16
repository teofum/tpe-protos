#include <check.h>
#include <stdlib.h>
#include <string.h>

#include "../session_close.c"

static socks_session _session_with_outcome(socks_session_outcome outcome) {
  socks_session session;
  memset(&session, 0, sizeof session);
  session.outcome = outcome;
  session.request_status = S5R_SUCCESS;
  return session;
}

START_TEST(test_shutdown_wins_over_any_outcome) {
  socks_session session = _session_with_outcome(SES_REPLIED);

  ck_assert_int_eq(
    session_close_reason(&session, ST_DONE, true),
    LOG_CLOSE_SERVER_SHUTDOWN
  );
}
END_TEST

START_TEST(test_no_methods_closes_as_no_acceptable_auth_method) {
  socks_session session = _session_with_outcome(SES_NO_METHODS);

  ck_assert_int_eq(
    session_close_reason(&session, ST_DONE, false),
    LOG_CLOSE_NO_ACCEPTABLE_AUTH_METHOD
  );
}
END_TEST

START_TEST(test_auth_fail_closes_as_auth_failed) {
  socks_session session = _session_with_outcome(SES_AUTH_FAIL);

  ck_assert_int_eq(
    session_close_reason(&session, ST_DONE, false),
    LOG_CLOSE_AUTH_FAILED
  );
}
END_TEST

START_TEST(test_replied_error_status_closes_as_request_failed) {
  socks_session session = _session_with_outcome(SES_REPLIED);
  session.request_status = S5R_CONN_REFUSED;

  ck_assert_int_eq(
    session_close_reason(&session, ST_DONE, false),
    LOG_CLOSE_REQUEST_FAILED
  );
}
END_TEST

START_TEST(test_relay_done_closes_as_side_that_ended_it) {
  socks_session session = _session_with_outcome(SES_REPLIED);
  session.access.end_cause = SES_END_CLIENT_CLOSED;

  ck_assert_int_eq(
    session_close_reason(&session, ST_DONE, false),
    LOG_CLOSE_CLIENT_CLOSED
  );
}
END_TEST

START_TEST(test_relay_done_by_remote_closes_as_remote_closed) {
  socks_session session = _session_with_outcome(SES_REPLIED);
  session.access.end_cause = SES_END_REMOTE_CLOSED;

  ck_assert_int_eq(
    session_close_reason(&session, ST_DONE, false),
    LOG_CLOSE_REMOTE_CLOSED
  );
}
END_TEST

START_TEST(test_relay_error_closes_as_io_error_even_after_eof) {
  socks_session session = _session_with_outcome(SES_REPLIED);
  session.access.end_cause = SES_END_CLIENT_CLOSED;

  ck_assert_int_eq(
    session_close_reason(&session, ST_ERROR, false),
    LOG_CLOSE_IO_ERROR
  );
}
END_TEST

START_TEST(test_aborted_closes_as_marked_end_cause) {
  socks_session session = _session_with_outcome(SES_ABORTED);
  session.access.end_cause = SES_END_PROTOCOL_ERROR;

  ck_assert_int_eq(
    session_close_reason(&session, ST_ERROR, false),
    LOG_CLOSE_PROTOCOL_ERROR
  );
}
END_TEST

START_TEST(test_aborted_without_end_cause_closes_as_io_error) {
  socks_session session = _session_with_outcome(SES_ABORTED);

  ck_assert_int_eq(
    session_close_reason(&session, ST_ERROR, false),
    LOG_CLOSE_IO_ERROR
  );
}
END_TEST

START_TEST(test_killed_session_closes_as_killed_even_after_success) {
  socks_session session = _session_with_outcome(SES_REPLIED);
  session.access.end_cause = SES_END_KILLED;

  ck_assert_int_eq(
    session_close_reason(&session, ST_RELAY, false),
    LOG_CLOSE_KILLED_BY_ADMIN
  );
}
END_TEST

START_TEST(test_handshake_timeout_closes_as_handshake_timeout) {
  socks_session session = _session_with_outcome(SES_ABORTED);
  session.access.end_cause = SES_END_HANDSHAKE_TIMEOUT;

  ck_assert_int_eq(
    session_close_reason(&session, ST_ERROR, false),
    LOG_CLOSE_HANDSHAKE_TIMEOUT
  );
}
END_TEST

START_TEST(test_connect_timeout_wins_over_failed_reply) {
  socks_session session = _session_with_outcome(SES_REPLIED);
  session.request_status = S5R_TTL_EXPIRED;
  session.access.end_cause = SES_END_CONNECT_TIMEOUT;

  ck_assert_int_eq(
    session_close_reason(&session, ST_DONE, false),
    LOG_CLOSE_CONNECT_TIMEOUT
  );
}
END_TEST

START_TEST(test_relay_timeout_closes_as_relay_idle_timeout) {
  socks_session session = _session_with_outcome(SES_REPLIED);
  session.access.end_cause = SES_END_RELAY_TIMEOUT;

  ck_assert_int_eq(
    session_close_reason(&session, ST_ERROR, false),
    LOG_CLOSE_RELAY_IDLE_TIMEOUT
  );
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_session_close");
  TCase *tc = tcase_create("session_close");
  tcase_add_test(tc, test_shutdown_wins_over_any_outcome);
  tcase_add_test(tc, test_no_methods_closes_as_no_acceptable_auth_method);
  tcase_add_test(tc, test_auth_fail_closes_as_auth_failed);
  tcase_add_test(tc, test_replied_error_status_closes_as_request_failed);
  tcase_add_test(tc, test_relay_done_closes_as_side_that_ended_it);
  tcase_add_test(tc, test_relay_done_by_remote_closes_as_remote_closed);
  tcase_add_test(tc, test_relay_error_closes_as_io_error_even_after_eof);
  tcase_add_test(tc, test_aborted_closes_as_marked_end_cause);
  tcase_add_test(tc, test_aborted_without_end_cause_closes_as_io_error);
  tcase_add_test(tc, test_killed_session_closes_as_killed_even_after_success);
  tcase_add_test(tc, test_handshake_timeout_closes_as_handshake_timeout);
  tcase_add_test(tc, test_connect_timeout_wins_over_failed_reply);
  tcase_add_test(tc, test_relay_timeout_closes_as_relay_idle_timeout);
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
