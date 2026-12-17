#include <check.h>
#include <stdlib.h>
#include <string.h>

#include "../pop3_sniffer.c"

static void feed_str(pop3_sniffer *s, const char *text) {
  pop3_sniffer_feed(s, (const u8 *) text, strlen(text));
}

START_TEST(test_user_then_pass_is_captured) {
  pop3_sniffer sniffer;
  pop3_sniffer_init(&sniffer);

  feed_str(&sniffer, "USER alice\r\n");
  ck_assert(!pop3_sniffer_ready(&sniffer));
  feed_str(&sniffer, "PASS secret\r\n");

  ck_assert(pop3_sniffer_ready(&sniffer));
  ck_assert_str_eq(pop3_sniffer_username(&sniffer), "alice");
  ck_assert_str_eq(pop3_sniffer_password(&sniffer), "secret");
}
END_TEST

START_TEST(test_commands_split_across_feeds) {
  pop3_sniffer sniffer;
  pop3_sniffer_init(&sniffer);

  feed_str(&sniffer, "US");
  feed_str(&sniffer, "ER al");
  feed_str(&sniffer, "ice\r\nPA");
  feed_str(&sniffer, "SS secret\r\n");

  ck_assert(pop3_sniffer_ready(&sniffer));
  ck_assert_str_eq(pop3_sniffer_username(&sniffer), "alice");
  ck_assert_str_eq(pop3_sniffer_password(&sniffer), "secret");
}
END_TEST

START_TEST(test_command_without_argument_is_ignored) {
  pop3_sniffer sniffer;
  pop3_sniffer_init(&sniffer);

  feed_str(&sniffer, "USER\r\n");
  feed_str(&sniffer, "PASS secret\r\n");

  ck_assert(!pop3_sniffer_ready(&sniffer));
}
END_TEST

START_TEST(test_repeated_user_replaces_username) {
  pop3_sniffer sniffer;
  pop3_sniffer_init(&sniffer);

  feed_str(&sniffer, "USER alice\r\nUSER bob\r\nPASS secret\r\n");

  ck_assert(pop3_sniffer_ready(&sniffer));
  ck_assert_str_eq(pop3_sniffer_username(&sniffer), "bob");
}
END_TEST

#define LOGIN_COMMANDS "USER alice\r\nPASS secret\r\n"
#define NEXT_COMMAND "STAT\r\n"

START_TEST(test_feed_stops_after_completed_pair) {
  pop3_sniffer sniffer;
  pop3_sniffer_init(&sniffer);
  const char *text = LOGIN_COMMANDS NEXT_COMMAND;

  usize consumed = pop3_sniffer_feed(&sniffer, (const u8 *) text, strlen(text));

  ck_assert(pop3_sniffer_ready(&sniffer));
  ck_assert_uint_eq(consumed, strlen(LOGIN_COMMANDS));
}
END_TEST

Suite *suite() {
  Suite *s = suite_create("pop3_sniffer");
  TCase *tc = tcase_create("pop3_sniffer");
  tcase_add_test(tc, test_user_then_pass_is_captured);
  tcase_add_test(tc, test_commands_split_across_feeds);
  tcase_add_test(tc, test_command_without_argument_is_ignored);
  tcase_add_test(tc, test_repeated_user_replaces_username);
  tcase_add_test(tc, test_feed_stops_after_completed_pair);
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
