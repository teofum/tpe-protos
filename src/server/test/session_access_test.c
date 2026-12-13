#include <check.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "../session_access.c"

#define INET_PTON_SUCCESS 1
#define CLIENT_IPV4 "10.0.0.7"
#define CLIENT_IPV6 "2001:db8::7"
#define CLIENT_PORT 51000u
#define GARBAGE_BYTE 0xAB
#define NO_BYTES 0u
#define SESSION_ID_STEP 1u

static struct sockaddr_storage _make_ipv4_sockaddr(const char *ip, u16 port) {
  struct sockaddr_storage storage;
  memset(&storage, 0, sizeof storage);
  struct sockaddr_in *sin = (struct sockaddr_in *) &storage;
  sin->sin_family = AF_INET;
  sin->sin_port = htons(port);
  ck_assert_int_eq(inet_pton(AF_INET, ip, &sin->sin_addr), INET_PTON_SUCCESS);
  return storage;
}

static struct sockaddr_storage _make_ipv6_sockaddr(const char *ip, u16 port) {
  struct sockaddr_storage storage;
  memset(&storage, 0, sizeof storage);
  struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &storage;
  sin6->sin6_family = AF_INET6;
  sin6->sin6_port = htons(port);
  ck_assert_int_eq(
    inet_pton(AF_INET6, ip, &sin6->sin6_addr),
    INET_PTON_SUCCESS
  );
  return storage;
}

START_TEST(test_first_init_gets_first_session_id) {
  struct sockaddr_storage client =
    _make_ipv4_sockaddr(CLIENT_IPV4, CLIENT_PORT);
  socks_access_info access;

  session_access_init(&access, (struct sockaddr *) &client);

  ck_assert_uint_eq(access.session_id, SESSION_FIRST_ID);
}
END_TEST

START_TEST(test_consecutive_inits_get_consecutive_ids) {
  struct sockaddr_storage client =
    _make_ipv4_sockaddr(CLIENT_IPV4, CLIENT_PORT);
  socks_access_info first, second;

  session_access_init(&first, (struct sockaddr *) &client);
  session_access_init(&second, (struct sockaddr *) &client);

  ck_assert_uint_eq(second.session_id, first.session_id + SESSION_ID_STEP);
}
END_TEST

START_TEST(test_init_starts_unauthenticated) {
  struct sockaddr_storage client =
    _make_ipv4_sockaddr(CLIENT_IPV4, CLIENT_PORT);
  socks_access_info access;

  session_access_init(&access, (struct sockaddr *) &client);

  ck_assert_int_ne(access.auth_result, AUTH_SUCCESS);
}
END_TEST

START_TEST(test_init_stores_ipv4_client) {
  struct sockaddr_storage client =
    _make_ipv4_sockaddr(CLIENT_IPV4, CLIENT_PORT);
  socks_access_info access;

  session_access_init(&access, (struct sockaddr *) &client);

  const struct sockaddr_in *expected = (const struct sockaddr_in *) &client;
  ck_assert_int_eq(access.client.type, S5ADDR_IPV4);
  ck_assert_uint_eq(ntohs(access.client.ipv4.sin_port), CLIENT_PORT);
  ck_assert_mem_eq(&access.client.ipv4.sin_addr, &expected->sin_addr, IPV4_LEN);
}
END_TEST

START_TEST(test_init_stores_ipv6_client) {
  struct sockaddr_storage client =
    _make_ipv6_sockaddr(CLIENT_IPV6, CLIENT_PORT);
  socks_access_info access;

  session_access_init(&access, (struct sockaddr *) &client);

  const struct sockaddr_in6 *expected = (const struct sockaddr_in6 *) &client;
  ck_assert_int_eq(access.client.type, S5ADDR_IPV6);
  ck_assert_uint_eq(ntohs(access.client.ipv6.sin6_port), CLIENT_PORT);
  ck_assert_mem_eq(
    &access.client.ipv6.sin6_addr,
    &expected->sin6_addr,
    IPV6_LEN
  );
}
END_TEST

START_TEST(test_init_leaves_unsupported_family_empty) {
  struct sockaddr_storage client;
  memset(&client, 0, sizeof client);
  client.ss_family = AF_UNIX;
  socks_access_info access;

  session_access_init(&access, (struct sockaddr *) &client);

  socks_address empty;
  memset(&empty, 0, sizeof empty);
  ck_assert_mem_eq(&access.client, &empty, sizeof empty);
}
END_TEST

START_TEST(test_init_clears_previous_access_data) {
  struct sockaddr_storage client =
    _make_ipv4_sockaddr(CLIENT_IPV4, CLIENT_PORT);
  socks_access_info access;
  memset(&access, GARBAGE_BYTE, sizeof access);

  session_access_init(&access, (struct sockaddr *) &client);

  ck_assert_str_eq(access.username, "");
  ck_assert_uint_eq(access.bytes_client_to_remote, NO_BYTES);
  ck_assert_uint_eq(access.bytes_remote_to_client, NO_BYTES);
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_session_access");
  TCase *tc = tcase_create("session_access");
  tcase_add_test(tc, test_first_init_gets_first_session_id);
  tcase_add_test(tc, test_consecutive_inits_get_consecutive_ids);
  tcase_add_test(tc, test_init_starts_unauthenticated);
  tcase_add_test(tc, test_init_stores_ipv4_client);
  tcase_add_test(tc, test_init_stores_ipv6_client);
  tcase_add_test(tc, test_init_leaves_unsupported_family_empty);
  tcase_add_test(tc, test_init_clears_previous_access_data);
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
