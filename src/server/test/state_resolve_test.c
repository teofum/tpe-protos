#include <arpa/inet.h>
#include <assert.h>
#include <check.h>
#include <netdb.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation so the generic server test rule can build it on
// its own (server state tests only link the shared sources).
#include "../state_resolve.c"

#define NODE_NAME "example.test"
#define TEST_PORT 8080

/* -- getaddrinfo mock ------------------------------------------------------ */

/** Canned getaddrinfo result, so no real name resolution is involved. */
static struct {
  i32 result;
  struct addrinfo *result_list;
  struct addrinfo *pending;

  // Optional gate: when `hold` is set, getaddrinfo waits until it is cleared,
  // to simulate a resolve that outlives the session.
  pthread_mutex_t lock;
  pthread_cond_t cond;
  bool hold, waiting;
} mock = {
  .lock = PTHREAD_MUTEX_INITIALIZER,
  .cond = PTHREAD_COND_INITIALIZER,
};

static void mock_hold(void) {
  pthread_mutex_lock(&mock.lock);
  mock.hold = true;
  mock.waiting = false;
  pthread_mutex_unlock(&mock.lock);
}

/** Waits until the worker is blocked inside getaddrinfo. */
static void mock_wait_for_worker(void) {
  pthread_mutex_lock(&mock.lock);
  while (!mock.waiting) pthread_cond_wait(&mock.cond, &mock.lock);
  pthread_mutex_unlock(&mock.lock);
}

static void mock_release(void) {
  pthread_mutex_lock(&mock.lock);
  mock.hold = false;
  pthread_cond_broadcast(&mock.cond);
  pthread_mutex_unlock(&mock.lock);
}

static void mock_free_chain(struct addrinfo *ai) {
  while (ai != NULL) {
    struct addrinfo *next = ai->ai_next;
    free(ai->ai_addr);
    free(ai);
    ai = next;
  }
}

int getaddrinfo(
  const char *node,
  const char *service,
  const struct addrinfo *hints,
  struct addrinfo **res
) {
  (void) node;
  (void) service;
  (void) hints;
  pthread_mutex_lock(&mock.lock);
  mock.waiting = true;
  pthread_cond_broadcast(&mock.cond);
  while (mock.hold) pthread_cond_wait(&mock.cond, &mock.lock);
  pthread_mutex_unlock(&mock.lock);

  *res = mock.result_list;
  mock.pending = mock.result_list;
  return mock.result;
}

void freeaddrinfo(struct addrinfo *res) {
  mock.pending = NULL;
  mock_free_chain(res);
}

/* -- Canned address helpers ------------------------------------------------ */

static struct addrinfo *mock_ai_new(i32 family, socklen_t addrlen) {
  struct addrinfo *ai = calloc(1, sizeof *ai);
  assert(ai != NULL);
  ai->ai_family = family;
  ai->ai_socktype = SOCK_STREAM;
  ai->ai_protocol = IPPROTO_TCP;
  ai->ai_addrlen = addrlen;
  ai->ai_addr = calloc(1, addrlen);
  assert(ai->ai_addr != NULL);
  return ai;
}

static struct addrinfo *mock_ai4(const char *ip) {
  struct addrinfo *ai = mock_ai_new(AF_INET, sizeof(struct sockaddr_in));
  struct sockaddr_in *sin = (struct sockaddr_in *) ai->ai_addr;
  sin->sin_family = AF_INET;
  sin->sin_port = htons(1234); // Overwritten with TEST_PORT by the state
  assert(inet_pton(AF_INET, ip, &sin->sin_addr) == 1);
  return ai;
}

static struct addrinfo *mock_ai6(const char *ip, u32 scope_id) {
  struct addrinfo *ai = mock_ai_new(AF_INET6, sizeof(struct sockaddr_in6));
  struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) ai->ai_addr;
  sin6->sin6_family = AF_INET6;
  sin6->sin6_port = htons(4321); // Overwritten with TEST_PORT by the state
  sin6->sin6_scope_id = scope_id;
  assert(inet_pton(AF_INET6, ip, &sin6->sin6_addr) == 1);
  return ai;
}

/** An address of an unsupported family, which must be ignored. */
static struct addrinfo *mock_ai_other(i32 family) {
  struct addrinfo *ai = mock_ai_new(family, sizeof(struct sockaddr));
  ((struct sockaddr *) ai->ai_addr)->sa_family = family;
  return ai;
}

/* -- Fixture --------------------------------------------------------------- */

typedef struct {
  socks_session session;
  fd_selector selector;
  selector_key key;
  i32 client_fd, peer_fd;
  bool done;
  socks_state block_state;
  bool begun;
  bool ended;
  u32 late_blocks;
} resolve_fixture;

static resolve_fixture *current_fixture = NULL;

static void fixture_handle_read(selector_key *key) {
  (void) key;
}
static void fixture_handle_write(selector_key *key) {
  (void) key;
}

static void fixture_handle_block(selector_key *key) {
  assert(current_fixture != NULL);
  // Mirrors socks.c: only a session still in RESOLVE handles block events
  if (current_fixture->ended) {
    current_fixture->late_blocks++;
    return;
  }
  current_fixture->block_state = sh_resolve_block(key);
  current_fixture->done = true;
}

static fd_handler fixture_handler = {
  .handle_read = fixture_handle_read,
  .handle_write = fixture_handle_write,
  .handle_block = fixture_handle_block,
};

static void mock_reset(void) {
  assert(mock.pending == NULL);
  mock.result = 0;
  mock.result_list = NULL;
}

static void mock_set_result(i32 result, struct addrinfo *list) {
  mock.result = result;
  mock.result_list = list;
}

static void fixture_init(resolve_fixture *f) {
  struct selector_init init = {
    .signal = SIGUSR1,
    .select_timeout = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000},
  };
  assert(selector_init(&init) == SELECTOR_SUCCESS);

  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  f->client_fd = sv[0];
  f->peer_fd = sv[1];

  assert(selector_fd_set_nio(f->client_fd) == 0);
  assert(selector_fd_set_nio(f->peer_fd) == 0);

  f->selector = selector_new(0);
  assert(f->selector != NULL);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = f->client_fd;
  f->session.remote_fd = -1;
  f->session.port = TEST_PORT;
  f->session.fqdn = strdup(NODE_NAME);
  assert(f->session.fqdn != NULL);

  f->key = (selector_key){
    .s = f->selector,
    .fd = f->client_fd,
    .data = &f->session,
  };
  f->done = false;
  f->block_state = ST_HELLO;
  f->begun = false;
  f->ended = false;
  f->late_blocks = 0;

  assert(
    selector_register(
      f->selector,
      f->client_fd,
      &fixture_handler,
      OP_NOOP,
      &f->session
    ) == SELECTOR_SUCCESS
  );

  current_fixture = f;
  mock_reset();

  // Initialise selector_thread so the worker's notify can signal it.
  assert(selector_select(f->selector) == SELECTOR_SUCCESS);
}

static void fixture_begin(resolve_fixture *f) {
  sh_resolve_begin(0, &f->key);
  f->begun = true;
}

/** Runs the resolve and waits for the state to produce a final transition. */
static socks_state fixture_start(resolve_fixture *f) {
  (void) sh_resolve_write(&f->key);

  // The result is produced asynchronously; keep driving the selector and
  // polling completed jobs, bounded so a broken implementation fails the
  // behavioural assertion below instead of hanging.
  for (i32 i = 0; i < 500 && !f->done; i++) {
    assert(selector_select(f->selector) == SELECTOR_SUCCESS);
    socks_state st = sh_resolve_block(&f->key);
    if (st != ST_RESOLVE) {
      f->block_state = st;
      f->done = true;
    }
  }

  return f->block_state;
}

static void fixture_end(resolve_fixture *f) {
  sh_resolve_end(0, &f->key);
  f->ended = true;
}

static void fixture_destroy(resolve_fixture *f) {
  if (f->begun && !f->ended) fixture_end(f);
  if (f->session.addr_count > 0) {
    free(f->session.addrs);
    f->session.addrs = NULL;
  } else {
    free(f->session.fqdn);
    f->session.fqdn = NULL;
  }

  assert(selector_unregister_fd(f->selector, f->client_fd) == SELECTOR_SUCCESS);
  selector_destroy(f->selector);
  close(f->client_fd);
  close(f->peer_fd);

  current_fixture = NULL;
}

static void *wait_workers_thread(void *arg) {
  resolve_wait_workers();
  *(atomic_bool *) arg = true;
  return NULL;
}

/* -- Tests -----------------------------------------------------------------
 */

START_TEST(test_resolve_ipv4_and_ipv6) {
  resolve_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  struct addrinfo *list = mock_ai6("2001:db8::1", 7);
  list->ai_next = mock_ai4("192.0.2.10");
  mock_set_result(0, list);

  ck_assert_int_eq(fixture_start(&f), ST_CONNECT);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_int_eq(f.session.addr_count, 2);
  ck_assert_ptr_nonnull(f.session.addrs);

  // Result order is preserved: IPv6 first.
  ck_assert_int_eq(f.session.addrs[0].type, S5ADDR_IPV6);
  ck_assert_uint_eq(f.session.addrs[0].ipv6.sin6_scope_id, 7);
  ck_assert_uint_eq(f.session.addrs[0].ipv6.sin6_port, htons(TEST_PORT));
  struct in6_addr expected6;
  assert(inet_pton(AF_INET6, "2001:db8::1", &expected6) == 1);
  ck_assert_mem_eq(
    &f.session.addrs[0].ipv6.sin6_addr,
    &expected6,
    sizeof expected6
  );

  ck_assert_int_eq(f.session.addrs[1].type, S5ADDR_IPV4);
  ck_assert_uint_eq(f.session.addrs[1].ipv4.sin_port, htons(TEST_PORT));
  struct in_addr expected4;
  assert(inet_pton(AF_INET, "192.0.2.10", &expected4) == 1);
  ck_assert_mem_eq(
    &f.session.addrs[1].ipv4.sin_addr,
    &expected4,
    sizeof expected4
  );

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_resolve_ignores_unsupported_families) {
  resolve_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  struct addrinfo *list = mock_ai_other(AF_UNIX);
  list->ai_next = mock_ai4("198.51.100.7");
  mock_set_result(0, list);

  ck_assert_int_eq(fixture_start(&f), ST_CONNECT);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_int_eq(f.session.addr_count, 1);
  ck_assert_ptr_nonnull(f.session.addrs);

  ck_assert_int_eq(f.session.addrs[0].type, S5ADDR_IPV4);
  ck_assert_uint_eq(f.session.addrs[0].ipv4.sin_port, htons(TEST_PORT));
  struct in_addr expected;
  assert(inet_pton(AF_INET, "198.51.100.7", &expected) == 1);
  ck_assert_mem_eq(
    &f.session.addrs[0].ipv4.sin_addr,
    &expected,
    sizeof expected
  );

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_resolve_nxdomain_is_host_unreachable) {
  resolve_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  mock_set_result(EAI_NONAME, NULL);

  ck_assert_int_eq(fixture_start(&f), ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_UNREACHABLE_HOST);
  ck_assert_uint_eq(f.session.addr_count, 0);
  ck_assert_ptr_null(f.session.addrs);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_resolve_resolver_errors_are_servfail) {
  const i32 errors[] = {EAI_AGAIN, EAI_FAIL, EAI_MEMORY, EAI_SYSTEM};

  for (usize i = 0; i < sizeof errors / sizeof errors[0]; i++) {
    resolve_fixture f;
    fixture_init(&f);
    fixture_begin(&f);

    mock_set_result(errors[i], NULL);

    ck_assert_int_eq(fixture_start(&f), ST_SOCKS_REPLY);
    ck_assert_int_eq(f.session.request_status, S5R_SERVFAIL);
    ck_assert_uint_eq(f.session.addr_count, 0);
    ck_assert_ptr_null(f.session.addrs);

    fixture_destroy(&f);
  }
}
END_TEST

START_TEST(test_resolve_no_usable_addresses_is_servfail) {
  resolve_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  mock_set_result(0, mock_ai_other(AF_UNIX));

  ck_assert_int_eq(fixture_start(&f), ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_SERVFAIL);
  ck_assert_uint_eq(f.session.addr_count, 0);
  ck_assert_ptr_null(f.session.addrs);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_resolve_session_leaves_while_worker_runs) {
  resolve_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  mock_set_result(0, mock_ai4("192.0.2.10"));
  mock_hold();

  // Worker is stuck inside getaddrinfo...
  ck_assert_int_eq(sh_resolve_write(&f.key), ST_RESOLVE);
  mock_wait_for_worker();

  // ...when the session leaves RESOLVE (e.g. timeout). The session must not
  // receive any result: the worker owns the job and frees it on its own.
  fixture_end(&f);
  mock_release();

  for (i32 i = 0; i < 50; i++) {
    assert(selector_select(f.selector) == SELECTOR_SUCCESS);
  }
  ck_assert_uint_eq(f.late_blocks, 0);
  ck_assert_uint_eq(f.session.addr_count, 0);
  ck_assert_ptr_nonnull(f.session.fqdn); // Still owned by the session

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_resolve_timeout_replies_ttl_expired) {
  resolve_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  mock_set_result(0, mock_ai4("192.0.2.10"));
  mock_hold();

  ck_assert_int_eq(sh_resolve_write(&f.key), ST_RESOLVE);
  mock_wait_for_worker();

  // Deadline expired while the worker is still resolving
  ck_assert_int_eq(sh_resolve_timeout(&f.key), ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.request_status, S5R_TTL_EXPIRED);

  // Leaving RESOLVE drops the session's reference; the late result is ignored
  fixture_end(&f);
  mock_release();
  for (i32 i = 0; i < 50; i++) {
    assert(selector_select(f.selector) == SELECTOR_SUCCESS);
  }
  ck_assert_uint_eq(f.late_blocks, 0);
  ck_assert_uint_eq(f.session.addr_count, 0);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_resolve_wait_workers_blocks_until_worker_ends) {
  resolve_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  mock_set_result(0, mock_ai4("192.0.2.10"));
  mock_hold();
  ck_assert_int_eq(sh_resolve_write(&f.key), ST_RESOLVE);
  mock_wait_for_worker();
  fixture_end(&f); // Like shutdown: the session is gone first

  // While the worker is stuck, waiting must not return
  atomic_bool returned;
  atomic_init(&returned, false);
  pthread_t waiter;
  assert(pthread_create(&waiter, NULL, wait_workers_thread, &returned) == 0);
  usleep(100 * 1000);
  ck_assert(!atomic_load(&returned));

  // Once the worker ends, it returns
  mock_release();
  assert(pthread_join(waiter, NULL) == 0);
  ck_assert(atomic_load(&returned));

  fixture_destroy(&f);
}
END_TEST

/* -- Suite -----------------------------------------------------------------
 */

Suite *suite(void) {
  Suite *s = suite_create("server_state_resolve");
  TCase *tc = tcase_create("state_resolve");

  tcase_add_test(tc, test_resolve_ipv4_and_ipv6);
  tcase_add_test(tc, test_resolve_ignores_unsupported_families);
  tcase_add_test(tc, test_resolve_nxdomain_is_host_unreachable);
  tcase_add_test(tc, test_resolve_resolver_errors_are_servfail);
  tcase_add_test(tc, test_resolve_no_usable_addresses_is_servfail);
  tcase_add_test(tc, test_resolve_session_leaves_while_worker_runs);
  tcase_add_test(tc, test_resolve_timeout_replies_ttl_expired);
  tcase_add_test(tc, test_resolve_wait_workers_blocks_until_worker_ends);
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
