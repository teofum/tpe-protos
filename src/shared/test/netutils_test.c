#include <check.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/un.h>

#include <shared/netutils.h>

#define COPY_TEST_PORT 1080
#define COPY_TEST_IPV4 0x0A000007
#define COPY_TEST_IPV6_BYTE 0xAB

START_TEST(test_copy_inet_sockaddr_ipv4) {
  struct sockaddr_in src = {
    .sin_family = AF_INET,
    .sin_port = htons(COPY_TEST_PORT),
  };
  src.sin_addr.s_addr = htonl(COPY_TEST_IPV4);
  struct sockaddr_storage dst = {0};

  ck_assert(
    copy_inet_sockaddr((struct sockaddr *) &dst, (struct sockaddr *) &src)
  );
  ck_assert_mem_eq(&dst, &src, sizeof src);
}
END_TEST

START_TEST(test_copy_inet_sockaddr_ipv6) {
  struct sockaddr_in6 src = {
    .sin6_family = AF_INET6,
    .sin6_port = htons(COPY_TEST_PORT),
  };
  memset(&src.sin6_addr, COPY_TEST_IPV6_BYTE, sizeof src.sin6_addr);
  struct sockaddr_storage dst = {0};

  ck_assert(
    copy_inet_sockaddr((struct sockaddr *) &dst, (struct sockaddr *) &src)
  );
  ck_assert_mem_eq(&dst, &src, sizeof src);
}
END_TEST

START_TEST(test_copy_inet_sockaddr_rejects_other_families) {
  struct sockaddr_un src = {.sun_family = AF_UNIX};
  struct sockaddr_storage dst = {0};
  struct sockaddr_storage untouched = {0};

  ck_assert(
    !copy_inet_sockaddr((struct sockaddr *) &dst, (struct sockaddr *) &src)
  );
  ck_assert_mem_eq(&dst, &untouched, sizeof dst);
}
END_TEST

Suite *hello_suite() {
  Suite *s;
  TCase *tc;

  s = suite_create("socks");

  /* Core test case */
  tc = tcase_create("netutils");

  tcase_add_test(tc, test_copy_inet_sockaddr_ipv4);
  tcase_add_test(tc, test_copy_inet_sockaddr_ipv6);
  tcase_add_test(tc, test_copy_inet_sockaddr_rejects_other_families);
  suite_add_tcase(s, tc);

  return s;
}

int main() {
  int number_failed;
  Suite *s;
  SRunner *sr;

  s = hello_suite();
  sr = srunner_create(s);

  srunner_run_all(sr, CK_NORMAL);
  number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
