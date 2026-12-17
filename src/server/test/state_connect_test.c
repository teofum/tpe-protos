#include <arpa/inet.h>
#include <assert.h>
#include <check.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation so the generic server test rule can build it on
// its own (server state tests only link the shared sources).
#include "../state_connect.c"

#define N(x) (sizeof(x) / sizeof((x)[0]))

/* -- Test doubles ---------------------------------------------------------- */

static fd_handler dummy_handler = {0};
static bool fail_add_remote = false;

/**
 * Test-local implementation of the socks.c helper, so the state can be tested
 * without pulling in the whole server. Mirrors the real implementation, with a
 * switch to force selector registration failures.
 */
bool session_add_remote(
  socks_session *session,
  fd_selector s,
  i32 remote_fd,
  fd_interest interest
) {
  if (fail_add_remote) {
    close(remote_fd);
    return false;
  }

  selector_status ss =
    selector_register(s, remote_fd, &dummy_handler, interest, session);
  if (ss != SELECTOR_SUCCESS) {
    close(remote_fd);
    return false;
  }

  session->remote_fd = remote_fd;
  return true;
}

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  socks_session session;
  selector_key client_key;
  fd_selector selector;
  i32 client_fd;
  i32 peer_fd;
  bool ended;
} connect_fixture;

static void fixture_init(connect_fixture *f, u32 addr_count) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  f->client_fd = sv[0];
  f->peer_fd = sv[1];

  f->selector = selector_new(0);
  assert(f->selector != NULL);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = f->client_fd;
  f->session.remote_fd = -1;
  f->session.request_status = S5R_SUCCESS;
  f->ended = false;

  if (addr_count > 0) {
    f->session.addr_count = addr_count;
    f->session.addrs = new_array(socks_address, addr_count);
  }

  f->client_key = (selector_key){
    .s = f->selector,
    .fd = f->client_fd,
    .data = &f->session,
  };

  assert(
    selector_register(
      f->selector,
      f->client_fd,
      &dummy_handler,
      OP_READ,
      &f->session
    ) == SELECTOR_SUCCESS
  );

  fail_add_remote = false;
}

static void fixture_destroy(connect_fixture *f) {
  if (f->session.remote_fd != -1) {
    selector_unregister_fd(f->selector, f->session.remote_fd);
    close(f->session.remote_fd);
    f->session.remote_fd = -1;
  }

  if (!f->ended) {
    _sd_destroy(f->session.state_data.connect);
    f->session.state_data.connect = NULL;
  }

  free(f->session.addrs);
  f->session.addrs = NULL;

  selector_destroy(f->selector);
  close(f->client_fd);
  close(f->peer_fd);
}

static socks_state fixture_start(connect_fixture *f) {
  sh_connect_begin(0, &f->client_key);
  ck_assert_ptr_nonnull(f->session.state_data.connect);

  return sh_connect_write(&f->client_key);
}

static socks_state fixture_confirm(connect_fixture *f) {
  ck_assert_int_ne(f->session.remote_fd, -1);

  struct pollfd pfd = {
    .fd = f->session.remote_fd,
    .events = POLLOUT,
  };
  int ret = poll(&pfd, 1, 2000);
  ck_assert_int_eq(ret, 1);
  ck_assert(pfd.revents & (POLLOUT | POLLERR | POLLHUP));

  selector_key key = {
    .s = f->selector,
    .fd = f->session.remote_fd,
    .data = &f->session,
  };

  return sh_connect_write(&key);
}

static void fixture_end(connect_fixture *f) {
  assert(!f->ended);

  sh_connect_end(0, &f->client_key);
  f->ended = true;

  ck_assert_ptr_null(f->session.state_data.connect);
}

/** Checks that the reply address is the local endpoint of the remote socket. */
static void check_reply_address(connect_fixture *f) {
  struct sockaddr_storage local;
  socklen_t len = sizeof local;
  ck_assert_int_eq(
    getsockname(f->session.remote_fd, (struct sockaddr *) &local, &len),
    0
  );

  ck_assert_uint_eq(f->session.addr_count, 1);
  ck_assert_ptr_nonnull(f->session.addrs);

  if (f->session.addrs[0].type == S5ADDR_IPV4) {
    struct sockaddr_in *l = (struct sockaddr_in *) &local;
    ck_assert_int_eq(l->sin_family, AF_INET);
    ck_assert_mem_eq(
      &f->session.addrs[0].ipv4.sin_addr,
      &l->sin_addr,
      IPV4_LEN
    );
    ck_assert_uint_eq(f->session.addrs[0].ipv4.sin_port, l->sin_port);
  } else {
    ck_assert_int_eq(f->session.addrs[0].type, S5ADDR_IPV6);
    struct sockaddr_in6 *l = (struct sockaddr_in6 *) &local;
    ck_assert_int_eq(l->sin6_family, AF_INET6);
    ck_assert_mem_eq(
      &f->session.addrs[0].ipv6.sin6_addr,
      &l->sin6_addr,
      IPV6_LEN
    );
    ck_assert_uint_eq(f->session.addrs[0].ipv6.sin6_port, l->sin6_port);
  }
}

/** Creates a listening socket on the loopback address. Returns -1 on failure.
 */
static i32 make_listener(i32 family, socks_address *out) {
  i32 fd = socket(family, SOCK_STREAM, 0);
  if (fd == -1) return -1;

  int yes = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

  memset(out, 0, sizeof *out);

  if (family == AF_INET) {
    struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = 0,
    };
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) goto on_error;
    if (bind(fd, (struct sockaddr *) &addr, sizeof addr) != 0) goto on_error;

    socklen_t len = sizeof addr;
    if (getsockname(fd, (struct sockaddr *) &addr, &len) != 0) goto on_error;
    if (listen(fd, 4) != 0) goto on_error;

    out->type = S5ADDR_IPV4;
    out->ipv4 = addr;
  } else {
    struct sockaddr_in6 addr = {
      .sin6_family = AF_INET6,
      .sin6_port = 0,
    };
    if (inet_pton(AF_INET6, "::1", &addr.sin6_addr) != 1) goto on_error;
    if (bind(fd, (struct sockaddr *) &addr, sizeof addr) != 0) goto on_error;

    socklen_t len = sizeof addr;
    if (getsockname(fd, (struct sockaddr *) &addr, &len) != 0) goto on_error;
    if (listen(fd, 4) != 0) goto on_error;

    out->type = S5ADDR_IPV6;
    out->ipv6 = addr;
  }

  return fd;

on_error:
  close(fd);
  return -1;
}

/** Returns an address pointing at a loopback port with nothing listening. */
static socks_address make_closed_ipv4(void) {
  i32 fd = socket(AF_INET, SOCK_STREAM, 0);
  assert(fd != -1);

  struct sockaddr_in addr = {
    .sin_family = AF_INET,
    .sin_port = 0,
  };
  assert(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
  assert(bind(fd, (struct sockaddr *) &addr, sizeof addr) == 0);

  socklen_t len = sizeof addr;
  assert(getsockname(fd, (struct sockaddr *) &addr, &len) == 0);
  assert(close(fd) == 0);

  socks_address out = {0};
  out.type = S5ADDR_IPV4;
  out.ipv4 = addr;
  return out;
}

/* -- Tests ----------------------------------------------------------------- */

START_TEST(test_connect_success_ipv4) {
  socks_address target;
  i32 listener = make_listener(AF_INET, &target);
  assert(listener != -1);

  connect_fixture f;
  fixture_init(&f, 1);
  f.session.addrs[0] = target;

  socks_state st = fixture_start(&f);
  if (st == ST_CONNECT) st = fixture_confirm(&f);

  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_int_ne(f.session.remote_fd, -1);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_int_eq(f.session.addrs[0].type, S5ADDR_IPV4);
  check_reply_address(&f);

  close(listener);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_success_ipv6) {
  socks_address target;
  i32 listener = make_listener(AF_INET6, &target);
  if (listener == -1) return; // IPv6 loopback not available

  connect_fixture f;
  fixture_init(&f, 1);
  f.session.addrs[0] = target;

  socks_state st = fixture_start(&f);
  if (st == ST_CONNECT) st = fixture_confirm(&f);

  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_int_ne(f.session.remote_fd, -1);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_int_eq(f.session.addrs[0].type, S5ADDR_IPV6);
  check_reply_address(&f);

  close(listener);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_refused_ipv4) {
  connect_fixture f;
  fixture_init(&f, 1);
  f.session.addrs[0] = make_closed_ipv4();

  socks_state st = fixture_start(&f);
  if (st == ST_CONNECT) st = fixture_confirm(&f);

  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_CONN_REFUSED);
  ck_assert_int_eq(f.session.remote_fd, -1);

  fixture_end(&f);
  ck_assert_uint_eq(f.session.addr_count, 0);
  ck_assert_ptr_null(f.session.addrs);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_retries_after_confirm_failure) {
  socks_address good;
  i32 listener = make_listener(AF_INET, &good);
  assert(listener != -1);
  socks_address bad = make_closed_ipv4();

  connect_fixture f;
  fixture_init(&f, 2);
  f.session.addrs[0] = bad;
  f.session.addrs[1] = good;

  // First address starts connecting, but fails on confirmation.
  socks_state st = fixture_start(&f);
  ck_assert_int_eq(st, ST_CONNECT);
  ck_assert_int_ne(f.session.remote_fd, -1);

  st = fixture_confirm(&f);
  ck_assert_int_eq(st, ST_CONNECT);
  ck_assert_int_eq(f.session.remote_fd, -1);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);

  // Kick the client fd again to try the next address.
  st = sh_connect_write(&f.client_key);
  ck_assert_int_eq(st, ST_CONNECT);
  ck_assert_int_ne(f.session.remote_fd, -1);

  st = fixture_confirm(&f);
  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_int_eq(f.session.addrs[0].type, S5ADDR_IPV4);
  check_reply_address(&f);

  close(listener);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_timeout_tries_next_address) {
  socks_address good;
  i32 listener = make_listener(AF_INET, &good);
  assert(listener != -1);

  connect_fixture f;
  fixture_init(&f, 2);
  f.session.addrs[0] = make_closed_ipv4();
  f.session.addrs[1] = good;

  // First attempt is in flight and asks for a fresh connect deadline
  socks_state st = fixture_start(&f);
  ck_assert_int_eq(st, ST_CONNECT);
  ck_assert_int_ne(f.session.remote_fd, -1);
  ck_assert(f.session.timeout_restart);

  // Timeout: abort it and stay in CONNECT to try the next address
  f.session.timeout_restart = false;
  st = sh_connect_timeout(&f.client_key);
  ck_assert_int_eq(st, ST_CONNECT);
  ck_assert_int_eq(f.session.remote_fd, -1);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);

  // Next client writable event starts the second attempt
  st = sh_connect_write(&f.client_key);
  ck_assert_int_eq(st, ST_CONNECT);
  ck_assert_int_ne(f.session.remote_fd, -1);
  ck_assert(f.session.timeout_restart);

  st = fixture_confirm(&f);
  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);

  fixture_end(&f);
  close(listener);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_timeout_last_address_replies_ttl_expired) {
  connect_fixture f;
  fixture_init(&f, 1);
  f.session.addrs[0] = make_closed_ipv4();

  socks_state st = fixture_start(&f);
  ck_assert_int_eq(st, ST_CONNECT);
  ck_assert_int_ne(f.session.remote_fd, -1);

  // No more addresses: reply 0x06 and drop the address list
  st = sh_connect_timeout(&f.client_key);
  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_TTL_EXPIRED);
  ck_assert_int_eq(f.session.remote_fd, -1);
  ck_assert_uint_eq(f.session.addr_count, 0);
  ck_assert_ptr_null(f.session.addrs);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_register_failure_replies_servfail) {
  socks_address target;
  i32 listener = make_listener(AF_INET, &target);
  assert(listener != -1);

  connect_fixture f;
  fixture_init(&f, 1);
  f.session.addrs[0] = target;
  fail_add_remote = true;

  socks_state st = fixture_start(&f);

  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_SERVFAIL);
  ck_assert_int_eq(f.session.remote_fd, -1);

  fixture_end(&f);
  ck_assert_uint_eq(f.session.addr_count, 0);
  ck_assert_ptr_null(f.session.addrs);

  close(listener);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_records_address_that_connected) {
  socks_address good;
  i32 listener = make_listener(AF_INET, &good);
  assert(listener != -1);
  socks_address bad = make_closed_ipv4();

  connect_fixture f;
  fixture_init(&f, 2);
  f.session.addrs[0] = bad;
  f.session.addrs[1] = good;

  socks_state st = fixture_start(&f);
  if (st == ST_CONNECT) st = fixture_confirm(&f);
  if (st == ST_CONNECT) st = sh_connect_write(&f.client_key);
  if (st == ST_CONNECT) st = fixture_confirm(&f);

  ck_assert_int_eq(st, ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.access.connected_addr.type, S5ADDR_IPV4);
  ck_assert_mem_eq(
    &f.session.access.connected_addr.ipv4,
    &good.ipv4,
    sizeof good.ipv4
  );

  fixture_end(&f);
  close(listener);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_connect_end_without_remote_fd_is_safe) {
  connect_fixture f;
  fixture_init(&f, 1);
  f.session.request_status = S5R_SUCCESS;
  f.session.remote_fd = -1;

  sh_connect_begin(0, &f.client_key);
  ck_assert_ptr_nonnull(f.session.state_data.connect);

  // Closing/killing while waiting for the client write event must not abort.
  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

Suite *suite(void) {
  Suite *s = suite_create("server_state_connect");
  TCase *tc = tcase_create("state_connect");

  tcase_add_test(tc, test_connect_success_ipv4);
  tcase_add_test(tc, test_connect_success_ipv6);
  tcase_add_test(tc, test_connect_refused_ipv4);
  tcase_add_test(tc, test_connect_retries_after_confirm_failure);
  tcase_add_test(tc, test_connect_register_failure_replies_servfail);
  tcase_add_test(tc, test_connect_records_address_that_connected);
  tcase_add_test(tc, test_connect_timeout_tries_next_address);
  tcase_add_test(tc, test_connect_timeout_last_address_replies_ttl_expired);
  tcase_add_test(tc, test_connect_end_without_remote_fd_is_safe);
  suite_add_tcase(s, tc);

  return s;
}

int main(void) {
  SRunner *sr = srunner_create(suite());
  int number_failed;

  srunner_run_all(sr, CK_NORMAL);
  number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
