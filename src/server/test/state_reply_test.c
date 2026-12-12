#include <assert.h>
#include <check.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation so the generic server test rule can build it on
// its own (server state tests only link the shared sources).
#include "../state_reply.c"

#include "../access_log.c"
#include "../config.c"
#include "../log_record.c"
#include "../log_store.c"

#define N(x) (sizeof(x) / sizeof((x)[0]))

#define TEST_PORT 8080

#define TEMP_LOG_DIR_TEMPLATE "/tmp/reply_log_XXXXXX"
#define LOG_FILE_NAME "access.log"
#define LOGGED_USERNAME "alice"
#define LOGGED_SESSION_ID 9u
#define REQUESTED_FQDN "example.com"
#define ONE_RECORD 1u
#define FIRST_INDEX 0u
#define TEST_ADDR_LAST_BYTE 7
#define REMOTE_ADDR_LAST_BYTE 9
#define REMOTE_PORT 443

static socks_access_info fixture_access;

#define REPLY_HEADER_SIZE 4
#define REPLY_IPV4_SIZE (REPLY_HEADER_SIZE + IPV4_LEN + sizeof(u16))
#define REPLY_IPV6_SIZE (REPLY_HEADER_SIZE + IPV6_LEN + sizeof(u16))

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  socks_session session;
  selector_key key;
  i32 peer_fd;
} reply_fixture;

static void _sockaddr_v4(const u8 *data, u16 port, struct sockaddr_in *sa) {
  *sa = (struct sockaddr_in){
    .sin_family = AF_INET,
    .sin_port = htons(port),
  };
  memcpy(&sa->sin_addr, data, IPV4_LEN);
}

static void _sockaddr_v6(const u8 *data, u16 port, struct sockaddr_in6 *sa) {
  *sa = (struct sockaddr_in6){
    .sin6_family = AF_INET6,
    .sin6_port = htons(port),
  };
  memcpy(&sa->sin6_addr, data, IPV6_LEN);
}

static void fixture_init(
  reply_fixture *f,
  socks_status status,
  socks_address_type atyp,
  const u8 *addr,
  u16 port
) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.remote_fd = -1;
  f->session.authenticated = true;
  f->session.request_status = status;
  f->session.access = fixture_access;

  if (status == S5R_SUCCESS) {
    assert(atyp == S5ADDR_IPV4 || atyp == S5ADDR_IPV6);

    f->session.addr_count = 1;
    f->session.addrs = new_array(socks_address, 1);
    f->session.addrs[0].type = atyp;

    if (atyp == S5ADDR_IPV4) {
      _sockaddr_v4(addr, port, &f->session.addrs[0].ipv4);
    } else {
      _sockaddr_v6(addr, port, &f->session.addrs[0].ipv6);
    }

    f->session.port = port;
  }

  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  // Keep the peer nonblocking so a failed assertion can't hang the test.
  assert(selector_fd_set_nio(f->peer_fd) == 0);

  // The reply state reuses the handshake output buffer created by the
  // hello/auth reply states.
  buffer_inita(&f->session.hs_out, 512);

  sh_reply_begin(0, &f->key);
  ck_assert(buffer_can_read(&f->session.hs_out));
}

static void fixture_recv(reply_fixture *f, u8 *buff, usize n) {
  isize got = recv(f->peer_fd, buff, n, 0);
  ck_assert_int_eq(got, (isize) n);
}

/** Receives exactly the reply and asserts that the server sent no extra bytes.
 */
static void fixture_recv_exact(reply_fixture *f, u8 *buff, usize n) {
  fixture_recv(f, buff, n);

  u8 extra;
  ck_assert_int_eq(recv(f->peer_fd, &extra, 1, 0), -1);
  ck_assert_int_eq(errno, EAGAIN);
}

static void fixture_destroy(reply_fixture *f) {
  sh_reply_end(0, &f->key);

  free(f->session.hs_out.data);
  if (f->session.addr_count > 0) free(f->session.addrs);

  if (f->key.fd >= 0) close(f->key.fd);
  if (f->peer_fd >= 0) close(f->peer_fd);
}

/** Fills the socket send buffer so that the next send returns EAGAIN. */
static void fill_send_buffer(i32 fd) {
  static const u8 junk[4096];

  while (send(fd, junk, N(junk), 0) > 0) {}
  assert(errno == EAGAIN);
}

/** Drains every byte available on a nonblocking socket. */
static void drain_socket(i32 fd) {
  u8 buff[4096];

  while (recv(fd, buff, N(buff), 0) > 0) {}
  assert(errno == EAGAIN);
}

/* -- Success replies ------------------------------------------------------- */

START_TEST(test_success_reply_version_is_socks5) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);

  u8 reply[REPLY_IPV4_SIZE];
  sh_reply_write(&f.key);
  fixture_recv_exact(&f, reply, N(reply));

  ck_assert_uint_eq(reply[0], SOCKS_VER);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_success_reply_ipv4_layout) {
  const u8 addr[IPV4_LEN] = {192, 168, 1, 10};

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);

  u8 reply[REPLY_IPV4_SIZE];
  sh_reply_write(&f.key);
  fixture_recv_exact(&f, reply, N(reply));

  ck_assert_uint_eq(reply[1], S5R_SUCCESS);
  ck_assert_uint_eq(reply[2], 0x00);
  ck_assert_uint_eq(reply[3], S5ADDR_IPV4);
  ck_assert_mem_eq(reply + 4, addr, IPV4_LEN);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_success_reply_ipv6_layout) {
  const u8 addr[IPV6_LEN] = {
    0x20,
    0x01,
    0x0d,
    0xb8,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0x01,
  };

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV6, addr, TEST_PORT);

  u8 reply[REPLY_IPV6_SIZE];
  sh_reply_write(&f.key);
  fixture_recv_exact(&f, reply, N(reply));

  ck_assert_uint_eq(reply[1], S5R_SUCCESS);
  ck_assert_uint_eq(reply[2], 0x00);
  ck_assert_uint_eq(reply[3], S5ADDR_IPV6);
  ck_assert_mem_eq(reply + 4, addr, IPV6_LEN);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_success_reply_port_is_network_order) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};
  const usize port_offset = REPLY_HEADER_SIZE + IPV4_LEN;

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);

  u8 reply[REPLY_IPV4_SIZE];
  sh_reply_write(&f.key);
  fixture_recv_exact(&f, reply, N(reply));

  ck_assert_uint_eq(reply[port_offset], (u8) (TEST_PORT >> 8));
  ck_assert_uint_eq(reply[port_offset + 1], (u8) (TEST_PORT & 0xFF));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_success_reply_goes_to_relay) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);

  u8 reply[REPLY_IPV4_SIZE];
  socks_state st = sh_reply_write(&f.key);
  fixture_recv_exact(&f, reply, N(reply));

  ck_assert_int_eq(st, ST_RELAY);
  ck_assert(!buffer_can_read(&f.session.hs_out));

  fixture_destroy(&f);
}
END_TEST

/* -- Error replies --------------------------------------------------------- */

START_TEST(test_error_reply_layout) {
  reply_fixture f;
  fixture_init(&f, S5R_CONN_REFUSED, S5ADDR_IPV4, NULL, 0);

  u8 reply[REPLY_IPV4_SIZE];
  socks_state st = sh_reply_write(&f.key);
  fixture_recv_exact(&f, reply, N(reply));

  ck_assert_int_eq(st, ST_ERROR);
  ck_assert_uint_eq(reply[1], S5R_CONN_REFUSED);
  ck_assert_uint_eq(reply[2], 0x00);
  ck_assert_uint_eq(reply[3], S5ADDR_IPV4);

  // BND.ADDR and BND.PORT are unused on error; they must be zeroed.
  for (usize i = REPLY_HEADER_SIZE; i < N(reply); i++) {
    ck_assert_uint_eq(reply[i], 0);
  }

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_error_reply_carries_every_rep_code) {
  for (int code = S5R_SERVFAIL; code <= S5R_BAD_ATYPE; code++) {
    reply_fixture f;
    fixture_init(&f, (socks_status) code, S5ADDR_IPV4, NULL, 0);

    u8 reply[REPLY_IPV4_SIZE];
    ck_assert_int_eq(sh_reply_write(&f.key), ST_ERROR);
    fixture_recv_exact(&f, reply, N(reply));

    ck_assert_uint_eq(reply[1], (u8) code);

    fixture_destroy(&f);
  }
}
END_TEST

/* -- Write handler edge cases ---------------------------------------------- */

START_TEST(test_write_eagain_then_retry) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);

  // Fill the send buffer so the handler can't write anything yet.
  assert(selector_fd_set_nio(f.key.fd) == 0);
  fill_send_buffer(f.key.fd);

  // Not writable: stay in the same state and keep the reply queued.
  ck_assert_int_eq(sh_reply_write(&f.key), ST_SOCKS_REPLY);
  ck_assert(buffer_can_read(&f.session.hs_out));

  // Once the socket drains, the retry sends the whole reply.
  drain_socket(f.peer_fd);
  ck_assert_int_eq(sh_reply_write(&f.key), ST_RELAY);

  u8 reply[REPLY_IPV4_SIZE];
  fixture_recv_exact(&f, reply, N(reply));
  ck_assert(!buffer_can_read(&f.session.hs_out));

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_write_peer_closed) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);

  close(f.peer_fd);
  f.peer_fd = -1;

  ck_assert_int_eq(sh_reply_write(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

/* -- Metrics reporting ----------------------------------------------------- */

START_TEST(test_reports_replied_after_complete_reply) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};

  reply_fixture success;
  fixture_init(&success, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);
  ck_assert_int_eq(sh_reply_write(&success.key), ST_RELAY);
  ck_assert_int_eq(success.session.outcome, SES_REPLIED);
  fixture_destroy(&success);

  reply_fixture error;
  fixture_init(&error, S5R_CONN_REFUSED, S5ADDR_IPV4, NULL, 0);
  ck_assert_int_eq(sh_reply_write(&error.key), ST_ERROR);
  ck_assert_int_eq(error.session.outcome, SES_REPLIED);
  fixture_destroy(&error);
}
END_TEST

START_TEST(test_reports_aborted_before_reply_completes) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};

  reply_fixture queued;
  fixture_init(&queued, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);
  assert(selector_fd_set_nio(queued.key.fd) == 0);
  fill_send_buffer(queued.key.fd);
  ck_assert_int_eq(sh_reply_write(&queued.key), ST_SOCKS_REPLY);
  ck_assert_int_eq(queued.session.outcome, SES_ABORTED);
  fixture_destroy(&queued);

  reply_fixture closed;
  fixture_init(&closed, S5R_SUCCESS, S5ADDR_IPV4, addr, TEST_PORT);
  close(closed.peer_fd);
  closed.peer_fd = -1;
  ck_assert_int_eq(sh_reply_write(&closed.key), ST_ERROR);
  ck_assert_int_eq(closed.session.outcome, SES_ABORTED);
  fixture_destroy(&closed);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

typedef struct {
  char dir[sizeof TEMP_LOG_DIR_TEMPLATE];
  char path[sizeof TEMP_LOG_DIR_TEMPLATE + sizeof "/" LOG_FILE_NAME];
} temp_log;

static temp_log _enable_logging_to_temp_file(void) {
  temp_log t;
  strcpy(t.dir, TEMP_LOG_DIR_TEMPLATE);
  ck_assert_ptr_nonnull(mkdtemp(t.dir));
  snprintf(t.path, sizeof t.path, "%s/%s", t.dir, LOG_FILE_NAME);

  config_init();
  server_config cfg = config_get();
  cfg.log_enabled = true;
  snprintf(cfg.log_path, sizeof cfg.log_path, "%s", t.path);
  ck_assert_int_eq(config_update(&cfg), CONFIG_SUCCESS);
  return t;
}

static void _set_fixture_access_for_fqdn_request(void) {
  fixture_access.session_id = LOGGED_SESSION_ID;
  snprintf(
    fixture_access.username,
    sizeof fixture_access.username,
    "%s",
    LOGGED_USERNAME
  );
  fixture_access.requested_addr.type = S5ADDR_DNAME;
  snprintf(
    fixture_access.requested_fqdn,
    sizeof fixture_access.requested_fqdn,
    "%s",
    REQUESTED_FQDN
  );
  fixture_access.requested_port = TEST_PORT;
}

static log_record _read_single_record(const char *path) {
  log_store *store = log_store_open(path, NULL);
  ck_assert_ptr_nonnull(store);
  ck_assert_uint_eq(log_store_record_count(store), ONE_RECORD);
  log_record rec;
  ck_assert_int_eq(log_store_read(store, FIRST_INDEX, &rec), LOG_STORE_OK);
  log_store_close(store);
  return rec;
}

START_TEST(test_begin_logs_successful_connect) {
  temp_log t = _enable_logging_to_temp_file();
  _set_fixture_access_for_fqdn_request();
  const u8 bound_addr[IPV4_LEN] = {[IPV4_LEN - 1] = TEST_ADDR_LAST_BYTE};
  const u8 remote_addr[IPV4_LEN] = {[IPV4_LEN - 1] = REMOTE_ADDR_LAST_BYTE};
  fixture_access.connected_addr.type = S5ADDR_IPV4;
  _sockaddr_v4(remote_addr, REMOTE_PORT, &fixture_access.connected_addr.ipv4);

  reply_fixture f;
  fixture_init(&f, S5R_SUCCESS, S5ADDR_IPV4, bound_addr, TEST_PORT);
  access_log_shutdown();

  log_record rec = _read_single_record(t.path);
  ck_assert_uint_eq(rec.header.type, LOG_TYPE_CONNECT);
  ck_assert_uint_eq(rec.header.session_id, LOGGED_SESSION_ID);
  ck_assert_str_eq(rec.connect.username, LOGGED_USERNAME);
  ck_assert_uint_eq(rec.connect.status, S5R_SUCCESS);
  ck_assert_str_eq(rec.connect.target.fqdn, REQUESTED_FQDN);
  ck_assert_uint_eq(rec.connect.connected.atype, S5ADDR_IPV4);
  ck_assert_uint_eq(rec.connect.connected.port, REMOTE_PORT);
  ck_assert_mem_eq(rec.connect.connected.addr, remote_addr, IPV4_LEN);

  fixture_destroy(&f);
  unlink(t.path);
  rmdir(t.dir);
}
END_TEST

START_TEST(test_begin_logs_failed_connect_without_connected_address) {
  temp_log t = _enable_logging_to_temp_file();
  _set_fixture_access_for_fqdn_request();

  reply_fixture f;
  fixture_init(&f, S5R_UNREACHABLE_HOST, S5ADDR_IPV4, NULL, TEST_PORT);
  access_log_shutdown();

  log_record rec = _read_single_record(t.path);
  ck_assert_uint_eq(rec.connect.status, S5R_UNREACHABLE_HOST);
  ck_assert_str_eq(rec.connect.target.fqdn, REQUESTED_FQDN);
  log_endpoint empty;
  memset(&empty, 0, sizeof empty);
  ck_assert_mem_eq(&rec.connect.connected, &empty, sizeof empty);

  fixture_destroy(&f);
  unlink(t.path);
  rmdir(t.dir);
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_state_reply");
  TCase *tc = tcase_create("state_reply");

  tcase_add_test(tc, test_success_reply_version_is_socks5);
  tcase_add_test(tc, test_success_reply_ipv4_layout);
  tcase_add_test(tc, test_success_reply_ipv6_layout);
  tcase_add_test(tc, test_success_reply_port_is_network_order);
  tcase_add_test(tc, test_success_reply_goes_to_relay);
  tcase_add_test(tc, test_error_reply_layout);
  tcase_add_test(tc, test_error_reply_carries_every_rep_code);
  tcase_add_test(tc, test_write_eagain_then_retry);
  tcase_add_test(tc, test_write_peer_closed);
  tcase_add_test(tc, test_begin_logs_successful_connect);
  tcase_add_test(tc, test_begin_logs_failed_connect_without_connected_address);
  tcase_add_test(tc, test_reports_replied_after_complete_reply);
  tcase_add_test(tc, test_reports_aborted_before_reply_completes);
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
