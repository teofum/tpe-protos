#include <arpa/inet.h>
#include <assert.h>
#include <check.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// Include the implementations and their dependencies, since the generic server
// test rule only links shared sources. The response state has private helpers
// with the same names as the request state's; scope them to this translation
// unit under different names.
#include "../admin_request.c"
#define _sd_init _response_sd_init
#define _sd_destroy _response_sd_destroy
#include "../admin_response.c"
#undef _sd_init
#undef _sd_destroy
#define _store _auth_store
#include "../auth_store.c"
#undef _store
#include "../admin_logs.c"
#include "../admin_session_state.c"
#include "../config.c"
#include "../log_query.c"
#include "../log_record.c"
#include "../log_store.c"
#include "../metrics_store.c"
#include "server/admin.h"
#include "server/admin_request.h"
#include "server/admin_response.h"

// Minimal fake SOCKS session list for the admin request unit test.
#define FAKE_SESSION_CAPACITY 8
static int fake_socks_server_token;
static socks_session *fake_sessions[FAKE_SESSION_CAPACITY];
static usize fake_session_count;

static socks_server *_fake_socks_server() {
  return (socks_server *) &fake_socks_server_token;
}

usize socks_session_count(socks_server *srv) {
  return srv == _fake_socks_server() ? fake_session_count : 0;
}

usize socks_session_lower_bound(socks_server *srv, u64 session_id) {
  if (srv != _fake_socks_server()) return 0;
  usize index = 0;
  while (index < fake_session_count &&
         fake_sessions[index]->access.session_id < session_id) {
    index++;
  }
  return index;
}

socks_session *socks_session_at(socks_server *srv, usize index) {
  if (srv != _fake_socks_server() || index >= fake_session_count) return NULL;
  return fake_sessions[index];
}

static usize fake_kill_calls;
static u64 fake_last_kill_id;

bool socks_session_kill(socks_server *srv, u64 session_id) {
  if (srv != _fake_socks_server() || session_id == 0) return false;
  fake_kill_calls++;
  fake_last_kill_id = session_id;
  for (usize i = 0; i < fake_session_count; i++) {
    if (fake_sessions[i]->access.session_id != session_id) continue;
    for (usize j = i + 1; j < fake_session_count; j++) {
      fake_sessions[j - 1] = fake_sessions[j];
    }
    fake_session_count--;
    return true;
  }
  return false;
}

static void _fake_reset() {
  memset(fake_sessions, 0, sizeof fake_sessions);
  fake_session_count = 0;
  fake_kill_calls = 0;
  fake_last_kill_id = 0;
}

#define N(x) (sizeof(x) / sizeof((x)[0]))
#define HEADER_SIZE 6 // Method + Status + DLEN
#define BUFFER_SIZE 512
#define TRUNCATED_LOGS_DATA_LEN 1u
#define PAGE_SIZE 10u
#define NO_TIME_LIMIT_MS 0u
#define FROM_START_MS 0u
#define DISABLED_LOG_PATH "/nonexistent/access.log"
#define LOGS_PAGE_END 0x01u
#define LOGS_EMPTY_PAGE 0u
#define ANY_USERNAME_LEN 0u

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  admin_session session;
  selector_key key;
  i32 peer_fd;
} admin_fixture;

static void fixture_init(admin_fixture *f) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  assert(
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0
  );

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.authenticated_role = ROLE_MONITOR;
  f->session.request_status = AR_SUCCESS;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  buffer_inita(&f->session.in, BUFFER_SIZE);
  buffer_inita(&f->session.out, BUFFER_SIZE);

  auth_init();
  ck_assert_int_eq(auth_add_user("admin", "passwd", ROLE_ADMIN), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_add_user("monitor", "passwd", ROLE_MONITOR),
    AUTH_SUCCESS
  );
  strcpy(f->session.user, "admin");

  met_reset();
}

static void fixture_destroy(admin_fixture *f) {
  auth_shutdown();
  free(f->session.in.data);
  free(f->session.out.data);
  close(f->key.fd);
  close(f->peer_fd);
}

static void fixture_send(admin_fixture *f, const u8 *bytes, usize n) {
  isize written = write(f->peer_fd, bytes, n);
  assert(written == (isize) n);
}

static void fixture_shutdown_write(admin_fixture *f) {
  assert(shutdown(f->peer_fd, SHUT_WR) == 0);
}

/** Places bytes in the session input buffer as if a previous read received
 * them.
 */
static void fixture_buffer_put(admin_fixture *f, const u8 *bytes, usize n) {
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&f->session.in, &avail);
  assert(avail >= n);
  memcpy(write_ptr, bytes, n);
  buffer_write_adv(&f->session.in, n);
}

static void fixture_recv_exact(admin_fixture *f, u8 *bytes, usize n) {
  usize read = 0;
  while (read < n) {
    isize got = recv(f->peer_fd, bytes + read, n - read, 0);
    ck_assert_int_gt(got, 0);
    read += (usize) got;
  }
}

static void _assert_no_reply(admin_fixture *f) {
  u8 byte;
  isize n = recv(f->peer_fd, &byte, sizeof byte, MSG_DONTWAIT);
  ck_assert_int_eq(n, -1);
  ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);
}

/** Builds METHOD | DLEN | DATA. Returns its length. */
static usize build_request(u8 *out, u8 method, const u8 *data, usize data_len) {
  u32 dlen_net = htonl((u32) data_len);
  out[0] = method;
  memcpy(out + 1, &dlen_net, sizeof dlen_net);
  if (data_len > 0) memcpy(out + 1 + sizeof dlen_net, data, data_len);
  return 1 + sizeof dlen_net + data_len;
}

static void fixture_begin(admin_fixture *f) {
  ash_request_begin(0, &f->key);
}

static void fixture_end_request(admin_fixture *f) {
  ash_request_end(0, &f->key);
}

static admin_state fixture_write(admin_fixture *f) {
  return ash_request_write(&f->key);
}

static void _expect_response(
  admin_fixture *f,
  u8 method,
  admin_status status,
  usize dlen,
  bool zero_data,
  admin_state expected_state
) {
  ash_response_begin(0, &f->key);
  ck_assert_int_eq(ash_response_write(&f->key), expected_state);

  u8 header[HEADER_SIZE];
  fixture_recv_exact(f, header, sizeof header);
  ck_assert_uint_eq(header[0], method);
  ck_assert_uint_eq(header[1], (u8) status);
  u32 dlen_net;
  memcpy(&dlen_net, header + 2, sizeof dlen_net);
  ck_assert_uint_eq(ntohl(dlen_net), dlen);

  if (dlen > 0) {
    u8 *data = malloc(dlen);
    ck_assert_ptr_nonnull(data);
    fixture_recv_exact(f, data, dlen);
    if (zero_data) {
      for (usize i = 0; i < dlen; i++) ck_assert_uint_eq(data[i], 0);
    }
    free(data);
  }

  ash_response_end(0, &f->key);
}

static void fixture_expect_stats_response(admin_fixture *f) {
  _expect_response(
    f,
    AM_STATS,
    AR_SUCCESS,
    sizeof(metrics_snapshot),
    true,
    AS_REQUEST
  );
}

static u8 *
finish_response(admin_fixture *f, admin_status *out_status, usize *out_dlen) {
  ash_response_begin(0, &f->key);
  admin_state state;
  do { state = ash_response_write(&f->key); } while (state == AS_RESPONSE);

  u8 header[HEADER_SIZE];
  fixture_recv_exact(f, header, sizeof header);
  ck_assert_uint_eq(header[0], f->session.request_method);
  if (out_status) *out_status = (admin_status) header[1];

  u32 dlen_net;
  memcpy(&dlen_net, header + 2, sizeof dlen_net);
  usize dlen = ntohl(dlen_net);
  if (out_dlen) *out_dlen = dlen;

  u8 *data = NULL;
  if (dlen > 0) {
    data = malloc(dlen);
    ck_assert_ptr_nonnull(data);
    fixture_recv_exact(f, data, dlen);
  }

  ash_response_end(0, &f->key);
  return data;
}

static u8 *_send_list_request(
  admin_fixture *f,
  u8 pmax,
  u64 cursor,
  admin_status *out_status,
  usize *out_dlen
) {
  u8 data[9];
  data[0] = pmax;
  u64 cursor_net = htonll(cursor);
  memcpy(data + 1, &cursor_net, sizeof cursor_net);

  u8 request[16];
  usize request_len =
    build_request(request, AM_LIST_SESSION, data, sizeof data);
  fixture_buffer_put(f, request, request_len);
  fixture_begin(f);
  ck_assert_int_eq(fixture_write(f), AS_RESPONSE);
  fixture_end_request(f);

  return finish_response(f, out_status, out_dlen);
}

static socks_session *
_make_session(u64 id, socks_state state, const char *username) {
  socks_session *session = calloc(1, sizeof *session);
  ck_assert_ptr_nonnull(session);
  session->access.session_id = id;
  session->stm.initial = state;
  strcpy(session->access.username, username);
  return session;
}

static socks_address
_ipv4_address(u8 a, u8 b, u8 c, u8 d, u16 port, socks_address_type type) {
  socks_address addr = {.type = type};
  addr.ipv4.sin_family = AF_INET;
  addr.ipv4.sin_port = htons(port);
  addr.ipv4.sin_addr.s_addr =
    htonl(((u32) a << 24) | ((u32) b << 16) | ((u32) c << 8) | (u32) d);
  return addr;
}

/* -- Tests ----------------------------------------------------------------- */

START_TEST(test_complete_request_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, request, n);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_two_pipelined_requests_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, request, n);
  fixture_buffer_put(&f, request, n);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_partial_request_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  u8 *split = request + 3;
  usize split_len = n - 3;
  fixture_buffer_put(&f, request, 3);

  fixture_begin(&f);
  fixture_send(&f, split, split_len);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);

  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_complete_request_and_partial_next_buffered_at_begin) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, request, n);
  fixture_buffer_put(&f, request, 2);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_begin(&f);
  fixture_send(&f, request + 2, n - 2);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_request_split_across_reads) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_begin(&f);

  fixture_send(&f, request, 1);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  fixture_send(&f, request + 1, 2);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  fixture_send(&f, request + 3, n - 3);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);

  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_request_body_split_across_reads) {
  admin_fixture f;
  fixture_init(&f);

  const u8 body[] = {'a', 'b', 'c', 'd'};
  u8 request[16];
  usize n = build_request(request, 0x7F, body, sizeof body);
  fixture_begin(&f);

  fixture_send(&f, request, 1 + 4 + 2);
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);
  fixture_send(&f, request + 1 + 4 + 2, n - (1 + 4 + 2));
  ck_assert_int_eq(ash_request_read(&f.key), AS_REQUEST);

  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  _expect_response(&f, 0x7F, AR_UNAVAILABLE, 0, false, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_unknown_method_with_body_and_pipelined_request) {
  admin_fixture f;
  fixture_init(&f);

  const u8 body[] = {'a', 'b', 'c', 'd'};
  u8 unknown[16], stats[16];
  usize unknown_len = build_request(unknown, 0x7F, body, sizeof body);
  usize stats_len = build_request(stats, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, unknown, unknown_len);
  fixture_buffer_put(&f, stats, stats_len);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  _expect_response(&f, 0x7F, AR_UNAVAILABLE, 0, false, AS_REQUEST);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  fixture_expect_stats_response(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_oversized_dlen_closes_without_response) {
  admin_fixture f;
  fixture_init(&f);

  // 4GB DLEN, well over DLEN_MAX. Nothing beyond the header is sent; the
  // server must not wait for (or answer) the advertised payload.
  const u8 request[] = {AM_STATS, 0xFF, 0xFF, 0xFF, 0xFF};
  fixture_buffer_put(&f, request, sizeof request);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_ERROR);
  fixture_end_request(&f);
  _assert_no_reply(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_eof_closes_without_response) {
  admin_fixture f;
  fixture_init(&f);

  fixture_begin(&f);
  fixture_shutdown_write(&f);

  admin_state state;
  do { state = ash_request_read(&f.key); } while (state == AS_REQUEST);

  ck_assert_int_eq(state, AS_ERROR);
  _assert_no_reply(&f);
  fixture_end_request(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_partial_request_then_eof_closes_without_response) {
  admin_fixture f;
  fixture_init(&f);

  u8 request[16];
  build_request(request, AM_STATS, NULL, 0);
  fixture_begin(&f);
  fixture_send(&f, request, 3);
  fixture_shutdown_write(&f);

  admin_state state;
  do { state = ash_request_read(&f.key); } while (state == AS_REQUEST);

  ck_assert_int_eq(state, AS_ERROR);
  _assert_no_reply(&f);
  fixture_end_request(&f);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_list_session_empty_and_validation) {
  _fake_reset();
  admin_fixture f;
  fixture_init(&f);
  f.session.socks = _fake_socks_server();

  admin_status status;
  usize dlen;
  u8 *data = _send_list_request(&f, 4, 0, &status, &dlen);
  ck_assert_int_eq(status, AR_SUCCESS);
  ck_assert_uint_eq(dlen, 9);
  ck_assert_uint_eq(data[0], 0);
  u64 cursor_net;
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  ck_assert_uint_eq(ntohll(cursor_net), 0);
  free(data);

  // PMAX 0 is invalid.
  data = _send_list_request(&f, 0, 0, &status, &dlen);
  ck_assert_int_eq(status, AR_BAD_REQUEST);
  ck_assert_uint_eq(dlen, 0);
  ck_assert_ptr_null(data);

  // Wrong request payload length is invalid.
  u8 bad_body[8] = {1};
  u8 request[16];
  usize request_len =
    build_request(request, AM_LIST_SESSION, bad_body, sizeof bad_body);
  fixture_buffer_put(&f, request, request_len);
  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  data = finish_response(&f, &status, &dlen);
  ck_assert_int_eq(status, AR_BAD_REQUEST);
  ck_assert_uint_eq(dlen, 0);
  ck_assert_ptr_null(data);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_list_session_pagination_and_cursor) {
  _fake_reset();
  socks_session *sessions[] = {
    _make_session(1, ST_HELLO, ""),
    _make_session(3, ST_AUTH, "alice"),
    _make_session(4, ST_REQUEST, "alice"),
    _make_session(10, ST_RELAY, "bob"),
    _make_session(12, ST_CONNECT, "carol"),
  };
  for (usize i = 0; i < N(sessions); i++) { fake_sessions[i] = sessions[i]; }
  fake_session_count = N(sessions);

  admin_fixture f;
  fixture_init(&f);
  f.session.socks = _fake_socks_server();

  admin_status status;
  usize dlen;
  u8 *data = _send_list_request(&f, 2, 0, &status, &dlen);
  ck_assert_int_eq(status, AR_SUCCESS);
  ck_assert_uint_eq(dlen, 9 + 2 * 800);
  ck_assert_uint_eq(data[0], 2);
  u64 cursor_net;
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  ck_assert_uint_eq(ntohll(cursor_net), 4);
  u64 id_net;
  memcpy(&id_net, data + 9, sizeof id_net);
  ck_assert_uint_eq(ntohll(id_net), 1);
  memcpy(&id_net, data + 9 + 800, sizeof id_net);
  ck_assert_uint_eq(ntohll(id_net), 3);
  free(data);

  // Cursor in a gap starts at the next higher ID.
  data = _send_list_request(&f, 2, 4, &status, &dlen);
  ck_assert_uint_eq(data[0], 2);
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  ck_assert_uint_eq(ntohll(cursor_net), 12);
  memcpy(&id_net, data + 9, sizeof id_net);
  ck_assert_uint_eq(ntohll(id_net), 4);
  memcpy(&id_net, data + 9 + 800, sizeof id_net);
  ck_assert_uint_eq(ntohll(id_net), 10);
  free(data);

  // Last page returns fewer than PMAX records and cursor 0.
  data = _send_list_request(&f, 2, 12, &status, &dlen);
  ck_assert_uint_eq(dlen, 9 + 800);
  ck_assert_uint_eq(data[0], 1);
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  ck_assert_uint_eq(ntohll(cursor_net), 0);
  memcpy(&id_net, data + 9, sizeof id_net);
  ck_assert_uint_eq(ntohll(id_net), 12);
  free(data);

  // Cursor past the end returns an empty page.
  data = _send_list_request(&f, 2, 13, &status, &dlen);
  ck_assert_uint_eq(dlen, 9);
  ck_assert_uint_eq(data[0], 0);
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  ck_assert_uint_eq(ntohll(cursor_net), 0);
  free(data);

  fixture_destroy(&f);
  for (usize i = 0; i < N(sessions); i++) free(sessions[i]);
}
END_TEST

START_TEST(test_list_session_record_serialization) {
  _fake_reset();
  socks_session *sessions[2];
  sessions[0] = _make_session(42, ST_RELAY, "alice");
  sessions[0]->access.client =
    _ipv4_address(192, 168, 1, 2, 54321, S5ADDR_IPV4);
  sessions[0]->access.requested_addr =
    _ipv4_address(10, 1, 2, 3, 443, S5ADDR_IPV4);
  sessions[0]->access.requested_port = 443;

  sessions[1] = _make_session(43, ST_RESOLVE, "bob");
  sessions[1]->access.client.type = S5ADDR_IPV6;
  sessions[1]->access.client.ipv6.sin6_family = AF_INET6;
  sessions[1]->access.client.ipv6.sin6_port = htons(8080);
  sessions[1]->access.client.ipv6.sin6_addr = in6addr_loopback;
  sessions[1]->access.requested_addr.type = S5ADDR_DNAME;
  strcpy(sessions[1]->access.requested_fqdn, "example.com");
  sessions[1]->access.requested_port = 80;

  for (usize i = 0; i < 2; i++) { fake_sessions[i] = sessions[i]; }
  fake_session_count = 2;

  admin_fixture f;
  fixture_init(&f);
  f.session.socks = _fake_socks_server();

  admin_status status;
  usize dlen;
  u8 *data = _send_list_request(&f, 10, 0, &status, &dlen);
  ck_assert_int_eq(status, AR_SUCCESS);
  ck_assert_uint_eq(dlen, 9 + 2 * 800);
  ck_assert_uint_eq(data[0], 2);

  const u8 *rec = data + 9;
  u64 id;
  memcpy(&id, rec, sizeof id);
  ck_assert_uint_eq(ntohll(id), 42);
  ck_assert_uint_eq(rec[8], 0x06); // RELAY
  ck_assert_uint_eq(rec[9], S5ADDR_IPV4);
  ck_assert_uint_eq(rec[10], 192);
  ck_assert_uint_eq(rec[13], 2);
  ck_assert_uint_eq(rec[14], 54321 >> 8);
  ck_assert_uint_eq(rec[15], 54321 & 0xFF);
  ck_assert_uint_eq(rec[16], S5ADDR_IPV4);
  ck_assert_uint_eq(rec[17], 10);
  ck_assert_uint_eq(rec[20], 3);
  ck_assert_uint_eq(rec[21], 443 >> 8);
  ck_assert_uint_eq(rec[22], 443 & 0xFF);
  ck_assert_uint_eq(rec[23], 5);
  ck_assert_mem_eq(rec + 24, "alice", 5);
  for (usize i = 29; i < 800; i++) ck_assert_uint_eq(rec[i], 0);

  rec = data + 9 + 800;
  memcpy(&id, rec, sizeof id);
  ck_assert_uint_eq(ntohll(id), 43);
  ck_assert_uint_eq(rec[8], 0x03); // RESOLVING
  ck_assert_uint_eq(rec[9], S5ADDR_IPV6);
  ck_assert_mem_eq(rec + 10, &in6addr_loopback, 16);
  ck_assert_uint_eq(rec[26], 8080 >> 8);
  ck_assert_uint_eq(rec[27], 8080 & 0xFF);
  ck_assert_uint_eq(rec[28], S5ADDR_DNAME);
  ck_assert_uint_eq(rec[29], 11);
  ck_assert_mem_eq(rec + 30, "example.com", 11);
  ck_assert_uint_eq(rec[41], 0);
  ck_assert_uint_eq(rec[42], 80);
  ck_assert_uint_eq(rec[43], 3);
  ck_assert_mem_eq(rec + 44, "bob", 3);
  for (usize i = 47; i < 800; i++) ck_assert_uint_eq(rec[i], 0);

  free(data);
  fixture_destroy(&f);
  free(sessions[0]);
  free(sessions[1]);
}
END_TEST

START_TEST(test_kill_session_validation_and_dispatch) {
  _fake_reset();
  socks_session *session = _make_session(7, ST_RELAY, "alice");
  fake_sessions[0] = session;
  fake_session_count = 1;

  admin_fixture f;
  fixture_init(&f);
  f.session.socks = _fake_socks_server();

  u8 request[16];
  u8 body[9];
  u64 id_net;
  admin_status status;
  usize dlen;
  u8 *data;

  // ID 0 is invalid.
  id_net = htonll((u64) 0);
  memcpy(body, &id_net, sizeof id_net);
  usize request_len = build_request(request, AM_KILL_SESSION, body, 8);
  fixture_buffer_put(&f, request, request_len);
  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  data = finish_response(&f, &status, &dlen);
  ck_assert_int_eq(status, AR_BAD_REQUEST);
  ck_assert_uint_eq(dlen, 0);
  ck_assert_ptr_null(data);
  ck_assert_uint_eq(fake_kill_calls, 0);

  // Wrong request size is invalid.
  memset(body, 0, sizeof body);
  request_len = build_request(request, AM_KILL_SESSION, body, 7);
  fixture_buffer_put(&f, request, request_len);
  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  data = finish_response(&f, &status, &dlen);
  ck_assert_int_eq(status, AR_BAD_REQUEST);
  ck_assert_uint_eq(dlen, 0);
  ck_assert_ptr_null(data);
  ck_assert_uint_eq(fake_kill_calls, 0);

  // Nonexistent session is still SUCCESS and echoes the requested ID.
  id_net = htonll((u64) 99);
  memcpy(body, &id_net, sizeof id_net);
  request_len = build_request(request, AM_KILL_SESSION, body, 8);
  fixture_buffer_put(&f, request, request_len);
  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  data = finish_response(&f, &status, &dlen);
  ck_assert_int_eq(status, AR_SUCCESS);
  ck_assert_uint_eq(dlen, sizeof(u64));
  ck_assert_ptr_nonnull(data);
  u64 echoed_net;
  memcpy(&echoed_net, data, sizeof echoed_net);
  ck_assert_uint_eq(ntohll(echoed_net), 99);
  free(data);
  ck_assert_uint_eq(fake_kill_calls, 1);
  ck_assert_uint_eq(fake_last_kill_id, 99);
  ck_assert_uint_eq(fake_session_count, 1);

  // Monitor role is not allowed to kill sessions.
  strcpy(f.session.user, "monitor");
  id_net = htonll((u64) 7);
  memcpy(body, &id_net, sizeof id_net);
  request_len = build_request(request, AM_KILL_SESSION, body, 8);
  fixture_buffer_put(&f, request, request_len);
  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  data = finish_response(&f, &status, &dlen);
  ck_assert_int_eq(status, AR_UNAUTHORIZED);
  ck_assert_uint_eq(dlen, 0);
  ck_assert_ptr_null(data);
  ck_assert_uint_eq(fake_kill_calls, 1);
  ck_assert_uint_eq(fake_session_count, 1);

  // Existing session is killed and response has no data.
  strcpy(f.session.user, "admin");
  id_net = htonll((u64) 7);
  memcpy(body, &id_net, sizeof id_net);
  request_len = build_request(request, AM_KILL_SESSION, body, 8);
  fixture_buffer_put(&f, request, request_len);
  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  data = finish_response(&f, &status, &dlen);
  ck_assert_int_eq(status, AR_SUCCESS);
  ck_assert_uint_eq(dlen, sizeof(u64));
  ck_assert_ptr_nonnull(data);
  memcpy(&echoed_net, data, sizeof echoed_net);
  ck_assert_uint_eq(ntohll(echoed_net), 7);
  free(data);
  ck_assert_uint_eq(fake_kill_calls, 2);
  ck_assert_uint_eq(fake_last_kill_id, 7);
  ck_assert_uint_eq(fake_session_count, 0);

  fixture_destroy(&f);
  free(session);
}
END_TEST

START_TEST(test_session_state_codes) {
  socks_session session = {0};
  const struct {
    socks_state state;
    u8 expected;
  } cases[] = {
    {ST_HELLO, 0x00},
    {ST_HELLO_REPLY, 0x00},
    {ST_AUTH, 0x01},
    {ST_AUTH_REPLY, 0x01},
    {ST_REQUEST, 0x02},
    {ST_RESOLVE, 0x03},
    {ST_CONNECT, 0x04},
    {ST_SOCKS_REPLY, 0x05},
    {ST_RELAY, 0x06},
    {ST_ERROR, 0xFF},
    {ST_DONE, 0xFF},
  };
  for (usize i = 0; i < N(cases); i++) {
    session.stm.initial = cases[i].state;
    session.stm.current = NULL;
    ck_assert_uint_eq(_session_state_code(&session), cases[i].expected);
  }
}
END_TEST

START_TEST(test_method_check_failure_is_answered_without_running_handler) {
  admin_fixture f;
  fixture_init(&f);
  ck_assert_int_eq(auth_delete_user(f.session.user), AUTH_SUCCESS);

  u8 request[16];
  usize n = build_request(request, AM_STATS, NULL, 0);
  fixture_buffer_put(&f, request, n);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  _expect_response(&f, AM_STATS, AR_SERVFAIL, 0, false, AS_ERROR);

  fixture_destroy(&f);
}
END_TEST

static usize _encode_logs_request(u8 *out) {
  wire_writer w = {.at = out};
  _give_u64(&w, FROM_START_MS);
  _give_u64(&w, NO_TIME_LIMIT_MS);
  _give_u8(&w, LOG_QUERY_ALL_TYPES);
  _give_u32(&w, LOG_QUERY_ANY_RUN);
  _give_u64(&w, LOG_QUERY_ANY_SESSION);
  _give_u64(&w, LOG_QUERY_FIRST_CURSOR);
  _give_u16(&w, PAGE_SIZE);
  _give_u8(&w, ANY_USERNAME_LEN);
  return (usize) (w.at - out);
}

static void _disable_access_log(void) {
  config_init();
  server_config cfg = config_get();
  cfg.log_enabled = false;
  strlcpy(cfg.log_path, DISABLED_LOG_PATH, sizeof cfg.log_path);
  ck_assert_int_eq(config_update(&cfg), CONFIG_SUCCESS);
}

START_TEST(test_malformed_logs_request_is_bad_request) {
  admin_fixture f;
  fixture_init(&f);

  const u8 body[TRUNCATED_LOGS_DATA_LEN] = {0};
  u8 request[16];
  usize n = build_request(request, AM_LOGS, body, sizeof body);
  fixture_buffer_put(&f, request, n);

  fixture_begin(&f);
  ck_assert_int_eq(fixture_write(&f), AS_RESPONSE);
  fixture_end_request(&f);
  _expect_response(&f, AM_LOGS, AR_BAD_REQUEST, 0, false, AS_REQUEST);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_logs_with_disabled_log_answers_empty_final_page) {
  admin_fixture f;
  fixture_init(&f);
  _disable_access_log();

  u8 data[ADMIN_LOGS_FIXED_REQUEST_LEN];
  usize len = _encode_logs_request(data);
  ck_assert_int_eq(_mp_logs(&f.session, data, (u32) len), AR_SUCCESS);
  ck_assert_int_eq(_mh_logs(&f.session), AR_SUCCESS);

  ck_assert_uint_eq(f.session.response_dlen, ADMIN_LOGS_RESPONSE_HEADER_LEN);
  wire_reader r = {.at = f.session.response_data};
  ck_assert_uint_eq(_take_u64(&r), LOG_QUERY_FIRST_CURSOR);
  ck_assert_uint_eq(_take_u8(&r), LOGS_PAGE_END);
  ck_assert_uint_eq(_take_u16(&r), LOGS_EMPTY_PAGE);

  free(f.session.response_data);
  fixture_destroy(&f);
}
END_TEST

static Suite *_admin_request_suite() {
  Suite *s = suite_create("server_admin_request");
  TCase *tc = tcase_create("request_states");
  tcase_add_test(tc, test_complete_request_buffered_at_begin);
  tcase_add_test(tc, test_two_pipelined_requests_buffered_at_begin);
  tcase_add_test(tc, test_partial_request_buffered_at_begin);
  tcase_add_test(tc, test_complete_request_and_partial_next_buffered_at_begin);
  tcase_add_test(tc, test_request_split_across_reads);
  tcase_add_test(tc, test_request_body_split_across_reads);
  tcase_add_test(tc, test_unknown_method_with_body_and_pipelined_request);
  tcase_add_test(tc, test_oversized_dlen_closes_without_response);
  tcase_add_test(tc, test_eof_closes_without_response);
  tcase_add_test(tc, test_partial_request_then_eof_closes_without_response);
  tcase_add_test(tc, test_list_session_empty_and_validation);
  tcase_add_test(tc, test_list_session_pagination_and_cursor);
  tcase_add_test(tc, test_list_session_record_serialization);
  tcase_add_test(tc, test_kill_session_validation_and_dispatch);
  tcase_add_test(tc, test_session_state_codes);
  tcase_add_test(
    tc,
    test_method_check_failure_is_answered_without_running_handler
  );
  tcase_add_test(tc, test_malformed_logs_request_is_bad_request);
  tcase_add_test(tc, test_logs_with_disabled_log_answers_empty_final_page);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  SRunner *sr = srunner_create(_admin_request_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
