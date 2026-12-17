#include <assert.h>
#include <check.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation so the generic server test rule can build it on
// its own (server state tests only link the shared sources).
#include "../pop3_sniffer.c"
#include "../session_buffers.c"
#include "../state_relay.c"

// Test doubles for the metrics functions called by the relay state. They let
// each test assert what the relay reported without linking the metrics store.
static u64 relayed_c2r, relayed_r2c;

void met_data_relayed_c2r(usize bytes) {
  relayed_c2r += bytes;
}

void met_data_relayed_r2c(usize bytes) {
  relayed_r2c += bytes;
}

// Test double for the access log: captures the sniffed POP3 credentials instead
// of writing a record, so the relay wiring can be asserted in isolation.
static u32 logged_pop3_creds;
static char logged_pop3_user[POP3_SNIFFER_FIELD_CAPACITY];
static char logged_pop3_pass[POP3_SNIFFER_FIELD_CAPACITY];

log_store_status access_log_pop3_cred(
  const socks_access_info *access,
  const char *username,
  const char *password
) {
  (void) access;
  logged_pop3_creds++;
  strlcpy(logged_pop3_user, username, sizeof logged_pop3_user);
  strlcpy(logged_pop3_pass, password, sizeof logged_pop3_pass);
  return LOG_STORE_OK;
}

// Test double for the config store: lets a test choose whether dissectors run
// without pulling in the real config store.
static bool dissectors_on = true;
static usize relay_buffer_size = CONFIG_DEFAULT_RELAY_BUFFER_SIZE;

server_config config_get(void) {
  server_config cfg = {0};
  cfg.dissectors_enabled = dissectors_on;
  cfg.relay_buffer_size = relay_buffer_size;
  return cfg;
}

/* -- Test doubles ---------------------------------------------------------- */

static fd_handler dummy_handler = {0};

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  socks_session session;
  fd_selector selector;
  selector_key client_key;
  selector_key remote_key;
  i32 client_fd, client_peer;
  i32 remote_fd, remote_peer;
  bool began, ended;
} relay_fixture;

static void fixture_init(relay_fixture *f) {
  relayed_c2r = 0;
  relayed_r2c = 0;
  logged_pop3_creds = 0;
  logged_pop3_user[0] = '\0';
  logged_pop3_pass[0] = '\0';
  dissectors_on = true;
  relay_buffer_size = CONFIG_DEFAULT_RELAY_BUFFER_SIZE;

  i32 client[2], remote[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, client) == 0);
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, remote) == 0);

  f->client_fd = client[0];
  f->client_peer = client[1];
  f->remote_fd = remote[0];
  f->remote_peer = remote[1];

  assert(selector_fd_set_nio(f->client_fd) == 0);
  assert(selector_fd_set_nio(f->remote_fd) == 0);
  assert(selector_fd_set_nio(f->client_peer) == 0);
  assert(selector_fd_set_nio(f->remote_peer) == 0);

  f->selector = selector_new(0);
  assert(f->selector != NULL);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = f->client_fd;
  f->session.remote_fd = f->remote_fd;

  f->client_key = (selector_key){
    .s = f->selector,
    .fd = f->client_fd,
    .data = &f->session,
  };
  f->remote_key = (selector_key){
    .s = f->selector,
    .fd = f->remote_fd,
    .data = &f->session,
  };

  assert(
    selector_register(
      f->selector,
      f->client_fd,
      &dummy_handler,
      OP_NOOP,
      &f->session
    ) == SELECTOR_SUCCESS
  );
  assert(
    selector_register(
      f->selector,
      f->remote_fd,
      &dummy_handler,
      OP_NOOP,
      &f->session
    ) == SELECTOR_SUCCESS
  );

  f->began = false;
  f->ended = false;
}

static void fixture_begin(relay_fixture *f) {
  sh_relay_begin(0, &f->client_key);
  f->began = true;

  ck_assert_ptr_nonnull(f->session.state_data.relay);
}

static void fixture_end(relay_fixture *f) {
  assert(f->began && !f->ended);

  sh_relay_end(0, &f->client_key);
  f->ended = true;

  ck_assert_ptr_null(f->session.state_data.relay);
}

static void fixture_destroy(relay_fixture *f) {
  if (f->began && !f->ended) {
    sh_relay_end(0, &f->client_key);
    f->ended = true;
  }

  assert(selector_unregister_fd(f->selector, f->client_fd) == SELECTOR_SUCCESS);
  assert(selector_unregister_fd(f->selector, f->remote_fd) == SELECTOR_SUCCESS);

  selector_destroy(f->selector);
  close(f->client_fd);
  close(f->client_peer);
  close(f->remote_fd);
  close(f->remote_peer);
}

/** Sends test data into one of the peers. Failure here is a test bug. */
static void fixture_send(i32 fd, const void *data, usize n) {
  const u8 *ptr = data;
  usize sent = 0;

  while (sent < n) {
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    assert(poll(&pfd, 1, 2000) == 1);

    isize res = send(fd, ptr + sent, n - sent, MSG_NOSIGNAL);
    assert(res > 0);
    sent += (usize) res;
  }
}

/** Asserts that exactly `n` bytes are received on `fd`. */
static void expect_bytes(i32 fd, const void *expected, usize n) {
  u8 *received = malloc(n);
  assert(received != NULL);

  usize total = 0;
  while (total < n) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int ready = poll(&pfd, 1, 2000);
    ck_assert_msg(ready == 1, "timed out after %zu/%zu bytes", total, n);
    if (ready != 1) {
      free(received);
      return;
    }

    isize res = recv(fd, received + total, n - total, 0);
    ck_assert_msg(res > 0, "recv failed: %s", strerror(errno));
    if (res <= 0) {
      free(received);
      return;
    }

    total += (usize) res;
  }

  ck_assert_mem_eq(received, expected, n);
  free(received);
}

/** Asserts that the peer sees end-of-stream on `fd`. */
static void expect_eof(i32 fd) {
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  int ready = poll(&pfd, 1, 2000);
  ck_assert_msg(ready == 1, "timed out waiting for EOF");
  if (ready != 1) return;

  u8 byte;
  isize res = recv(fd, &byte, sizeof byte, 0);
  ck_assert_msg(res == 0, "expected EOF, got %zd", res);
}

/** Asserts that nothing arrives on `fd` (not even EOF). */
static void expect_no_data(i32 fd) {
  u8 byte;
  isize res = recv(fd, &byte, sizeof byte, MSG_DONTWAIT);

  ck_assert_msg(
    res == -1 && (errno == EAGAIN || errno == EWOULDBLOCK),
    "expected no data, got %zd",
    res
  );
}

/* -- Tests ----------------------------------------------------------------- */

START_TEST(test_relay_client_to_remote) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  fixture_send(f.client_peer, "hello", 5);

  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.remote_key), ST_RELAY);

  expect_bytes(f.remote_peer, "hello", 5);
  expect_no_data(f.client_peer);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_remote_to_client) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  fixture_send(f.remote_peer, "world", 5);

  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.client_key), ST_RELAY);

  expect_bytes(f.client_peer, "world", 5);
  expect_no_data(f.remote_peer);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_sniffs_pop3_credentials) {
  relay_fixture f;
  fixture_init(&f);
  f.session.access.requested_port = POP3_PORT;
  fixture_begin(&f);

  const char *login = "USER bob\r\nPASS hunter2\r\n";
  fixture_send(f.client_peer, login, strlen(login));
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);

  ck_assert_uint_eq(logged_pop3_creds, 1);
  ck_assert_str_eq(logged_pop3_user, "bob");
  ck_assert_str_eq(logged_pop3_pass, "hunter2");

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

#define POP3_USER "bob"
#define POP3_RIGHT_PASS "hunter2"
#define FAILED_LOGIN "USER " POP3_USER "\r\nPASS wrong\r\n"
#define RETRIED_LOGIN "USER " POP3_USER "\r\nPASS " POP3_RIGHT_PASS "\r\n"
#define TWO_LOGIN_ATTEMPTS 2u

START_TEST(test_relay_logs_every_pop3_login_attempt) {
  relay_fixture f;
  fixture_init(&f);
  f.session.access.requested_port = POP3_PORT;
  fixture_begin(&f);

  const char *attempts = FAILED_LOGIN RETRIED_LOGIN;
  fixture_send(f.client_peer, attempts, strlen(attempts));
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);

  ck_assert_uint_eq(logged_pop3_creds, TWO_LOGIN_ATTEMPTS);
  ck_assert_str_eq(logged_pop3_user, POP3_USER);
  ck_assert_str_eq(logged_pop3_pass, POP3_RIGHT_PASS);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_does_not_sniff_non_pop3_sessions) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  const char *login = "USER bob\r\nPASS hunter2\r\n";
  fixture_send(f.client_peer, login, strlen(login));
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);

  ck_assert_uint_eq(logged_pop3_creds, 0);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_does_not_sniff_when_dissectors_disabled) {
  relay_fixture f;
  fixture_init(&f);
  dissectors_on = false;
  f.session.access.requested_port = POP3_PORT;
  fixture_begin(&f);

  const char *login = "USER bob\r\nPASS hunter2\r\n";
  fixture_send(f.client_peer, login, strlen(login));
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);

  ck_assert_uint_eq(logged_pop3_creds, 0);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_directions_stay_independent) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  fixture_send(f.client_peer, "from-client", 11);
  fixture_send(f.remote_peer, "from-remote", 11);

  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.remote_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.client_key), ST_RELAY);

  expect_bytes(f.remote_peer, "from-client", 11);
  expect_bytes(f.client_peer, "from-remote", 11);
  expect_no_data(f.client_peer);
  expect_no_data(f.remote_peer);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_read_without_data_keeps_session) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  // A read on a nonblocking fd with no data is not an error.
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_RELAY);

  // The session is still usable afterwards.
  fixture_send(f.client_peer, "ping", 4);
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.remote_key), ST_RELAY);
  expect_bytes(f.remote_peer, "ping", 4);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_repeated_chunks) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  u8 chunk[4096];
  for (usize i = 0; i < sizeof chunk; i++) chunk[i] = (u8) (i * 31 + 7);

  for (i32 i = 0; i < 8; i++) {
    bool client_to_remote = i % 2 == 0;
    i32 from_peer = client_to_remote ? f.client_peer : f.remote_peer;
    i32 to_peer = client_to_remote ? f.remote_peer : f.client_peer;
    selector_key *from = client_to_remote ? &f.client_key : &f.remote_key;
    selector_key *to = client_to_remote ? &f.remote_key : &f.client_key;

    chunk[0] = (u8) i;
    fixture_send(from_peer, chunk, sizeof chunk);

    ck_assert_int_eq(sh_relay_read(from), ST_RELAY);
    ck_assert_int_eq(sh_relay_write(to), ST_RELAY);
    expect_bytes(to_peer, chunk, sizeof chunk);
  }

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_client_eof_propagates_immediately) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  assert(shutdown(f.client_peer, SHUT_WR) == 0);
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);

  // No pending data, so the client's EOF must reach the remote right away.
  expect_eof(f.remote_peer);

  assert(shutdown(f.remote_peer, SHUT_WR) == 0);
  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_DONE);
  expect_eof(f.client_peer);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_client_eof_flushes_pending_data) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  fixture_send(f.client_peer, "pending", 7);
  assert(shutdown(f.client_peer, SHUT_WR) == 0);

  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);

  // EOF is known, but the pending bytes must be flushed before the remote
  // sees the end of the stream.
  expect_no_data(f.remote_peer);

  ck_assert_int_eq(sh_relay_write(&f.remote_key), ST_RELAY);
  expect_bytes(f.remote_peer, "pending", 7);
  expect_eof(f.remote_peer);

  // Half-closing the client must not close the opposite direction.
  fixture_send(f.remote_peer, "late", 4);
  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.client_key), ST_RELAY);
  expect_bytes(f.client_peer, "late", 4);

  assert(shutdown(f.remote_peer, SHUT_WR) == 0);
  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_DONE);
  expect_eof(f.client_peer);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_remote_eof_flushes_pending_data) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  fixture_send(f.remote_peer, "pending", 7);
  assert(shutdown(f.remote_peer, SHUT_WR) == 0);

  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_RELAY);

  expect_no_data(f.client_peer);

  ck_assert_int_eq(sh_relay_write(&f.client_key), ST_RELAY);
  expect_bytes(f.client_peer, "pending", 7);
  expect_eof(f.client_peer);

  // Half-closing the remote must not close the opposite direction.
  fixture_send(f.client_peer, "late", 4);
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.remote_key), ST_RELAY);
  expect_bytes(f.remote_peer, "late", 4);

  assert(shutdown(f.client_peer, SHUT_WR) == 0);
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_DONE);
  expect_eof(f.remote_peer);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

/* -- Metrics reporting ----------------------------------------------------- */

START_TEST(test_reports_sent_bytes_per_direction) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  fixture_send(f.client_peer, "hello", 5);
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.remote_key), ST_RELAY);
  expect_bytes(f.remote_peer, "hello", 5);
  ck_assert_uint_eq(relayed_c2r, 5);
  ck_assert_uint_eq(relayed_r2c, 0);

  fixture_send(f.remote_peer, "world", 5);
  ck_assert_int_eq(sh_relay_read(&f.remote_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.client_key), ST_RELAY);
  expect_bytes(f.client_peer, "world", 5);
  ck_assert_uint_eq(relayed_c2r, 5);
  ck_assert_uint_eq(relayed_r2c, 5);

  fixture_send(f.client_peer, "!", 1);
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f.remote_key), ST_RELAY);
  expect_bytes(f.remote_peer, "!", 1);
  ck_assert_uint_eq(relayed_c2r, 6);
  ck_assert_uint_eq(relayed_r2c, 5);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

#define CLIENT_PAYLOAD "from-client"
#define REMOTE_PAYLOAD "from-remote-side"
#define NO_BYTES 0u
#define CHUNKS_SENT 2u

static void _relay_client_to_remote(relay_fixture *f, const char *payload) {
  fixture_send(f->client_peer, payload, strlen(payload));
  ck_assert_int_eq(sh_relay_read(&f->client_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f->remote_key), ST_RELAY);
  expect_bytes(f->remote_peer, payload, strlen(payload));
}

static void _relay_remote_to_client(relay_fixture *f, const char *payload) {
  fixture_send(f->remote_peer, payload, strlen(payload));
  ck_assert_int_eq(sh_relay_read(&f->remote_key), ST_RELAY);
  ck_assert_int_eq(sh_relay_write(&f->client_key), ST_RELAY);
  expect_bytes(f->client_peer, payload, strlen(payload));
}

START_TEST(test_relay_counts_bytes_client_to_remote) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  _relay_client_to_remote(&f, CLIENT_PAYLOAD);

  ck_assert_uint_eq(
    f.session.access.bytes_client_to_remote,
    strlen(CLIENT_PAYLOAD)
  );
  ck_assert_uint_eq(f.session.access.bytes_remote_to_client, NO_BYTES);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_counts_bytes_remote_to_client) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  _relay_remote_to_client(&f, REMOTE_PAYLOAD);

  ck_assert_uint_eq(
    f.session.access.bytes_remote_to_client,
    strlen(REMOTE_PAYLOAD)
  );
  ck_assert_uint_eq(f.session.access.bytes_client_to_remote, NO_BYTES);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_counts_accumulate_across_chunks) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  for (usize i = 0; i < CHUNKS_SENT; i++)
    _relay_client_to_remote(&f, CLIENT_PAYLOAD);

  ck_assert_uint_eq(
    f.session.access.bytes_client_to_remote,
    CHUNKS_SENT * strlen(CLIENT_PAYLOAD)
  );

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_does_not_count_bytes_not_yet_delivered) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  fixture_send(f.client_peer, CLIENT_PAYLOAD, strlen(CLIENT_PAYLOAD));
  ck_assert_int_eq(sh_relay_read(&f.client_key), ST_RELAY);

  ck_assert_uint_eq(f.session.access.bytes_client_to_remote, NO_BYTES);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

static void
_close_both_sides(relay_fixture *f, i32 first_peer, i32 second_peer) {
  selector_key *first_key =
    first_peer == f->client_peer ? &f->client_key : &f->remote_key;
  selector_key *second_key =
    second_peer == f->client_peer ? &f->client_key : &f->remote_key;

  assert(shutdown(first_peer, SHUT_WR) == 0);
  ck_assert_int_eq(sh_relay_read(first_key), ST_RELAY);
  assert(shutdown(second_peer, SHUT_WR) == 0);
  ck_assert_int_eq(sh_relay_read(second_key), ST_DONE);
}

START_TEST(test_relay_marks_remote_as_end_cause_when_it_closes_first) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  _close_both_sides(&f, f.remote_peer, f.client_peer);

  ck_assert_int_eq(f.session.access.end_cause, SES_END_REMOTE_CLOSED);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_marks_client_as_end_cause_when_it_closes_first) {
  relay_fixture f;
  fixture_init(&f);
  fixture_begin(&f);

  _close_both_sides(&f, f.client_peer, f.remote_peer);

  ck_assert_int_eq(f.session.access.end_cause, SES_END_CLIENT_CLOSED);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_relay_buffers_use_configured_size) {
  relay_fixture f;
  fixture_init(&f);
  relay_buffer_size = 1024;

  fixture_begin(&f);
  ck_assert_uint_eq((usize) (f.session.c2r.limit - f.session.c2r.data), 1024);
  ck_assert_uint_eq((usize) (f.session.r2c.limit - f.session.r2c.data), 1024);

  fixture_end(&f);
  fixture_destroy(&f);
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_state_relay");
  TCase *tc = tcase_create("state_relay");

  tcase_add_test(tc, test_relay_client_to_remote);
  tcase_add_test(tc, test_relay_marks_remote_as_end_cause_when_it_closes_first);
  tcase_add_test(tc, test_relay_marks_client_as_end_cause_when_it_closes_first);
  tcase_add_test(tc, test_relay_remote_to_client);
  tcase_add_test(tc, test_relay_directions_stay_independent);
  tcase_add_test(tc, test_relay_sniffs_pop3_credentials);
  tcase_add_test(tc, test_relay_logs_every_pop3_login_attempt);
  tcase_add_test(tc, test_relay_does_not_sniff_non_pop3_sessions);
  tcase_add_test(tc, test_relay_does_not_sniff_when_dissectors_disabled);
  tcase_add_test(tc, test_relay_counts_bytes_client_to_remote);
  tcase_add_test(tc, test_relay_counts_bytes_remote_to_client);
  tcase_add_test(tc, test_relay_counts_accumulate_across_chunks);
  tcase_add_test(tc, test_relay_does_not_count_bytes_not_yet_delivered);
  tcase_add_test(tc, test_relay_read_without_data_keeps_session);
  tcase_add_test(tc, test_relay_repeated_chunks);
  tcase_add_test(tc, test_relay_client_eof_propagates_immediately);
  tcase_add_test(tc, test_relay_client_eof_flushes_pending_data);
  tcase_add_test(tc, test_relay_remote_eof_flushes_pending_data);
  tcase_add_test(tc, test_reports_sent_bytes_per_direction);
  tcase_add_test(tc, test_relay_buffers_use_configured_size);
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
