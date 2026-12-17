#include <arpa/inet.h>
#include <check.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <client/client.h>
#include <client/response.h>
#include <client/state.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>
#include <shared/types.h>
#include <shared/utils.h>

/*
 * The client hardcodes its TCP socket setup. These wrappers replace socket
 * creation with a socketpair so the test owns the server end and can feed
 * arbitrary response bytes through the public client API.
 */

static bool use_socketpair;
static i32 server_fd = -1;

int __real_socket(int domain, int type, int protocol);
int __wrap_socket(int domain, int type, int protocol) {
  (void) domain;
  (void) type;
  (void) protocol;

  if (!use_socketpair) return __real_socket(domain, type, protocol);

  i32 sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
  server_fd = sv[1];
  return sv[0];
}

int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len) {
  (void) fd;
  (void) addr;
  (void) len;

  // The socketpair is already connected.
  return 0;
}

/* -- Helpers --------------------------------------------------------------- */

static client *client_new() {
  client *cli = cl_init();
  ck_assert_ptr_nonnull(cli);
  return cli;
}

static usize server_drain(u8 *out, usize cap) {
  usize total = 0;

  while (total < cap) {
    isize n = recv(server_fd, out + total, cap - total, MSG_DONTWAIT);
    if (n > 0) {
      total += (usize) n;
      continue;
    }
    if (n == 0) break;
    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
    ck_abort_msg("server recv failed: %s", strerror(errno));
  }

  return total;
}

static void server_write_all(const void *buf, usize len) {
  const u8 *ptr = buf;

  while (len > 0) {
    isize n = write(server_fd, ptr, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      ck_abort_msg("server write failed: %s", strerror(errno));
    }
    ck_assert_int_gt(n, 0);
    ptr += n;
    len -= (usize) n;
  }
}

static void authenticate(client *cli) {
  ck_assert(cl_connect(cli, "user", "passwd"));
  ck_assert_int_eq(cl_state(cli), CS_HANDSHAKE);

  // Flush the auth request so it does not get mixed with responses.
  ck_assert(cl_select(cli));
  u8 auth[256];
  usize auth_len = server_drain(auth, sizeof(auth));
  ck_assert_uint_eq(auth_len, 4 + 1 + 4 + 1 + 6);

  const u8 reply[] = {'A', 'B', 'F', 'R', AR_SUCCESS, ROLE_MONITOR};
  server_write_all(reply, sizeof(reply));

  ck_assert(cl_select(cli));
  ck_assert_int_eq(cl_state(cli), CS_READY);
}

static client *client_ready() {
  client *cli = client_new();
  authenticate(cli);
  return cli;
}

static void client_destroy(client *cli) {
  cl_shutdown(cli);
  if (server_fd != -1) {
    close(server_fd);
    server_fd = -1;
  }
}

static void response_header(u8 out[6], u8 method, u8 status, u32 dlen) {
  u32 network_dlen = htonl(dlen);
  out[0] = method;
  out[1] = status;
  memcpy(out + 2, &network_dlen, sizeof(network_dlen));
}

static void response_write(u8 method, u8 status, const u8 *body, u32 dlen) {
  u8 header[6];
  response_header(header, method, status, dlen);
  server_write_all(header, sizeof(header));
  if (dlen > 0) server_write_all(body, dlen);
}

static bool wait_response(client *cli, client_response *out) {
  for (unsigned i = 0; i < 20; i++) {
    if (cl_pop_response(cli, out)) return true;
    ck_assert(cl_select(cli));
  }

  return false;
}

/* -- Tests ----------------------------------------------------------------- */

START_TEST(test_response_with_body) {
  client *cli = client_ready();

  const u8 body[] = {0x00, 0x11, 0x22, 0x33, 0xFE};
  response_write(AM_STATS, AR_SUCCESS, body, sizeof(body));

  client_response res;
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, sizeof(body));
  ck_assert_ptr_nonnull(res.data);
  ck_assert_mem_eq(res.data, body, sizeof(body));
  ck_assert(!cl_pop_response(cli, &res));

  free(res.data);
  client_destroy(cli);
}
END_TEST

START_TEST(test_empty_body_is_queued_after_header) {
  client *cli = client_ready();

  response_write(AM_STATS, AR_SUCCESS, NULL, 0);

  client_response res;
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, 0);
  ck_assert_ptr_null(res.data);

  client_destroy(cli);
}
END_TEST

START_TEST(test_split_header) {
  client *cli = client_ready();

  u8 header[6];
  response_header(header, AM_STATS, AR_SUCCESS, 0);

  server_write_all(header, 3);
  ck_assert(cl_select(cli));
  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  server_write_all(header + 3, 3);
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, 0);

  client_destroy(cli);
}
END_TEST

START_TEST(test_split_body) {
  client *cli = client_ready();

  const u8 body[] = "abcdef";
  u8 header[6];
  response_header(header, AM_LOGS, AR_SUCCESS, sizeof(body));

  server_write_all(header, sizeof(header));
  ck_assert(cl_select(cli));

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  server_write_all(body, 2);
  ck_assert(cl_select(cli));
  ck_assert(!cl_pop_response(cli, &res));

  server_write_all(body + 2, sizeof(body) - 2);
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_LOGS);
  ck_assert_int_eq(res.status, AR_SUCCESS);
  ck_assert_uint_eq(res.dlen, sizeof(body));
  ck_assert_mem_eq(res.data, body, sizeof(body));

  free(res.data);
  client_destroy(cli);
}
END_TEST

START_TEST(test_multiple_responses_are_queued_in_order) {
  client *cli = client_ready();

  response_write(AM_STATS, AR_SUCCESS, NULL, 0);
  response_write(AM_LOGS, AR_SERVFAIL, NULL, 0);
  response_write(AM_GET_CONFIG, AR_BAD_REQUEST, NULL, 0);

  const u8 methods[] = {AM_STATS, AM_LOGS, AM_GET_CONFIG};
  const u8 statuses[] = {AR_SUCCESS, AR_SERVFAIL, AR_BAD_REQUEST};

  for (usize i = 0; i < sizeof(methods); i++) {
    client_response res;
    ck_assert(wait_response(cli, &res));
    ck_assert_int_eq(res.method, methods[i]);
    ck_assert_int_eq(res.status, statuses[i]);
    ck_assert_uint_eq(res.dlen, 0);
  }

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_full_response_queue_stops_reading_and_resumes) {
  client *cli = client_ready();

  // RESPONSE_BUF_SIZE - 1 entries fit before read interest is cleared.
  for (unsigned i = 0; i < 16; i++) {
    response_write(AM_STATS, AR_SUCCESS, NULL, 0);
  }

  // The first 15 responses are queued; the last one stays in the socket.
  for (unsigned i = 0; i < 20; i++) ck_assert(cl_select(cli));

  client_response res;
  unsigned popped = 0;
  while (cl_pop_response(cli, &res)) {
    ck_assert_int_eq(res.method, AM_STATS);
    ck_assert_int_eq(res.status, AR_SUCCESS);
    ck_assert_uint_eq(res.dlen, 0);
    popped++;
    ck_assert_uint_lt(popped, 16);
  }
  ck_assert_uint_eq(popped, 15);

  // Popping made room and appended OP_READ; the final response must arrive.
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_uint_eq(res.dlen, 0);
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_eof_mid_body_disconnects) {
  client *cli = client_ready();

  u8 header[6];
  response_header(header, AM_LOGS, AR_SUCCESS, 5);
  server_write_all(header, sizeof(header));
  ck_assert(cl_select(cli));

  const u8 partial[] = {0x01, 0x02};
  server_write_all(partial, sizeof(partial));
  ck_assert(cl_select(cli));

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  ck_assert_int_eq(shutdown(server_fd, SHUT_WR), 0);
  ck_assert(cl_select(cli));

  ck_assert_int_eq(cl_state(cli), CS_DISCONNECTED);
  ck_assert_ptr_nonnull(cl_error(cli));
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_oversized_dlen_disconnects) {
  client *cli = client_ready();

  u8 header[6];
  response_header(header, AM_STATS, AR_SUCCESS, ADMIN_MAX_DLEN + 1);
  server_write_all(header, sizeof(header));

  ck_assert(cl_select(cli));

  ck_assert_int_eq(cl_state(cli), CS_DISCONNECTED);
  ck_assert_ptr_nonnull(cl_error(cli));

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  client_destroy(cli);
}
END_TEST

START_TEST(test_reconnect_resets_partial_and_queued_responses) {
  client *cli = client_ready();

  // Leave a partial response and a complete response behind.
  u8 header[6];
  response_header(header, AM_LOGS, AR_SUCCESS, 4);
  server_write_all(header, sizeof(header));
  ck_assert(cl_select(cli));
  server_write_all((const u8 *) "x", 1);
  ck_assert(cl_select(cli));

  cl_disconnect(cli);
  ck_assert_int_eq(cl_state(cli), CS_DISCONNECTED);

  client_response res;
  ck_assert(!cl_pop_response(cli, &res));

  close(server_fd);
  server_fd = -1;
  authenticate(cli);

  response_write(AM_STATS, AR_SUCCESS, NULL, 0);
  ck_assert(wait_response(cli, &res));
  ck_assert_int_eq(res.method, AM_STATS);
  ck_assert_int_eq(res.status, AR_SUCCESS);

  client_destroy(cli);
}
END_TEST

START_TEST(test_config_response_validation) {
  client *cli = client_ready();
  cs_client state = {0};
  const u8 valid[] = {AC_LOG_ENABLED, AC_BOOL, 1};
  const u8 malformed[] = {AC_LOG_ENABLED, AC_BOOL, 2};
  const u8 trailing[] = {AC_LOG_ENABLED, AC_BOOL, 1, 0};
  const u8 bad_batch[] = {ADMIN_CONFIG_KEY_COUNT - 1};
  const u8 wrong_order[] = {ADMIN_CONFIG_KEY_COUNT, AC_LOG_ENABLED, AC_BOOL, 1};
  const struct {
    u8 method;
    u8 status;
    const u8 *body;
    usize len;
  } cases[] = {
    {AM_GET_CONFIG, AR_SUCCESS, malformed, sizeof malformed},
    {AM_GET_CONFIG, AR_BAD_REQUEST, valid, sizeof valid},
    {AM_GET_CONFIG, AR_SUCCESS, trailing, sizeof trailing},
    {AM_SET_CONFIG, AR_SUCCESS, valid, sizeof valid},
    {AM_SET_CONFIG_BATCH, AR_BAD_REQUEST, NULL, 0},
    {AM_GET_CONFIG_BATCH, AR_SUCCESS, bad_batch, sizeof bad_batch},
    {AM_GET_CONFIG_BATCH, AR_SUCCESS, wrong_order, sizeof wrong_order},
  };
  for (usize i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    response_write(
      cases[i].method,
      cases[i].status,
      cases[i].body,
      cases[i].len
    );
    for (unsigned j = 0; j < 3; j++) ck_assert(cl_select(cli));
    ck_assert(!res_handle_responses(cli, &state));
    ck_assert(!state.config.config_fetched);
    ck_assert(!state.config.log_enabled);
    ck_assert_ptr_null(state.config.log_path.buf);
  }
  client_destroy(cli);
}
END_TEST

START_TEST(test_get_config_batch_response_updates_snapshot) {
  client *cli = client_ready();
  cs_client state = {0};
  const u8 body[] = {
    ADMIN_CONFIG_KEY_COUNT,
    AC_HANDSHAKE_BUFFER_SIZE,
    AC_U32,
    0,
    0,
    2,
    0,
    AC_RELAY_BUFFER_SIZE,
    AC_U32,
    0,
    0,
    0x20,
    0,
    AC_HANDSHAKE_TIMEOUT_SECONDS,
    AC_U32,
    0,
    0,
    0,
    30,
    AC_CONNECT_TIMEOUT_SECONDS,
    AC_U32,
    0,
    0,
    0,
    30,
    AC_RELAY_TIMEOUT_SECONDS,
    AC_U32,
    0,
    0,
    0,
    120,
    AC_LOG_ENABLED,
    AC_BOOL,
    1,
    AC_LOG_PATH,
    AC_STRING,
    10,
    'a',
    'c',
    'c',
    'e',
    's',
    's',
    '.',
    'l',
    'o',
    'g',
  };
  response_write(AM_GET_CONFIG_BATCH, AR_SUCCESS, body, sizeof body);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(res_handle_responses(cli, &state));
  ck_assert(state.config.config_fetched);
  ck_assert_uint_eq(state.config.handshake_buffer_size.val, 512);
  ck_assert_uint_eq(state.config.relay_buffer_size.val, 8192);
  ck_assert_uint_eq(state.config.handshake_timeout_seconds.val, 30);
  ck_assert_uint_eq(state.config.connect_timeout_seconds.val, 30);
  ck_assert_uint_eq(state.config.relay_timeout_seconds.val, 120);
  ck_assert(state.config.log_enabled);
  ck_assert_uint_eq(state.config.log_path.len, 10);
  ck_assert_str_eq(state.config.log_path.buf, "access.log");

  response_write(AM_SET_CONFIG_BATCH, AR_SUCCESS, NULL, 0);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(res_handle_responses(cli, &state));
  ck_assert(!state.config.config_fetched);
  ck_assert(state.config.config_set_acknowledged);
  free(state.config.log_path.buf);
  client_destroy(cli);
}
END_TEST

static cs_user *user_at(cs_client *cs, usize i) {
  cs_user *user = da_get(&cs->users.records, i);
  ck_assert_ptr_nonnull(user);
  return user;
}

#define SESSION_RECORD_SIZE 800u
#define SESSION_LIST_HEADER_SIZE 9u

static void put_u64_be(u8 *out, u64 value) {
  u64 net = htonll(value);
  memcpy(out, &net, sizeof net);
}

static void put_u16_be(u8 *out, u16 value) {
  u16 net = htons(value);
  memcpy(out, &net, sizeof net);
}

static usize put_record_address(
  u8 *out,
  socks_address_type atype,
  const void *addr,
  const char *fqdn,
  u16 port
) {
  u8 *p = out;
  *p++ = (u8) atype;
  switch (atype) {
  case S5ADDR_IPV4:
    memcpy(p, addr, 4);
    p += 4;
    break;
  case S5ADDR_IPV6:
    memcpy(p, addr, 16);
    p += 16;
    break;
  case S5ADDR_DNAME: {
    usize len = strlen(fqdn);
    *p++ = (u8) len;
    memcpy(p, fqdn, len);
    p += len;
    break;
  }
  default:
    ck_abort_msg("bad test address type");
  }
  put_u16_be(p, port);
  return (usize) (p + 2 - out);
}

static void build_record(
  u8 *rec,
  u64 session_id,
  cs_session_state state,
  socks_address_type client_atype,
  const void *client_addr,
  const char *client_fqdn,
  u16 client_port,
  socks_address_type remote_atype,
  const void *remote_addr,
  const char *remote_fqdn,
  u16 remote_port,
  const char *uname
) {
  memset(rec, 0, SESSION_RECORD_SIZE);
  u8 *p = rec;
  put_u64_be(p, session_id);
  p += 8;
  *p++ = (u8) state;
  p +=
    put_record_address(p, client_atype, client_addr, client_fqdn, client_port);
  p +=
    put_record_address(p, remote_atype, remote_addr, remote_fqdn, remote_port);
  usize ulen = strlen(uname);
  *p++ = (u8) ulen;
  memcpy(p, uname, ulen);
}

static void deliver_response(
  client *cli,
  cs_client *cs,
  u8 method,
  u8 status,
  const u8 *body,
  u32 dlen
) {
  response_write(method, status, body, dlen);
  for (unsigned i = 0; i < 4; i++) ck_assert(cl_select(cli));
  ck_assert(res_handle_responses(cli, cs));
}

// Malformed responses are reported as failures and leave state unchanged.
static void deliver_malformed_response(
  client *cli,
  cs_client *cs,
  u8 method,
  const u8 *body,
  u32 dlen
) {
  response_write(method, AR_SUCCESS, body, dlen);
  for (unsigned i = 0; i < 4; i++) ck_assert(cl_select(cli));
  ck_assert(!res_handle_responses(cli, cs));
}

START_TEST(test_handle_list_session_records) {
  client *cli = client_ready();
  cs_client cs = {0};

  const u8 client_v4[4] = {127, 0, 0, 1};
  const u8 remote_v4[4] = {10, 0, 0, 1};
  u8 client_v6[16];
  ck_assert_int_eq(inet_pton(AF_INET6, "::1", client_v6), 1);

  const usize record_count = 2;
  const usize body_len =
    SESSION_LIST_HEADER_SIZE + record_count * SESSION_RECORD_SIZE;
  u8 *body = calloc(1, body_len);
  ck_assert_ptr_nonnull(body);
  body[0] = (u8) record_count;
  put_u64_be(body + 1, 1234);

  u8 *rec0 = body + SESSION_LIST_HEADER_SIZE;
  build_record(
    rec0,
    42,
    SS_RELAY,
    S5ADDR_IPV4,
    client_v4,
    NULL,
    12345,
    S5ADDR_IPV4,
    remote_v4,
    NULL,
    80,
    "alice"
  );

  u8 *rec1 = rec0 + SESSION_RECORD_SIZE;
  build_record(
    rec1,
    50,
    SS_RESOLVING,
    S5ADDR_IPV6,
    client_v6,
    NULL,
    443,
    S5ADDR_DNAME,
    NULL,
    "example.com",
    8080,
    "bob"
  );

  deliver_response(cli, &cs, AM_LIST_SESSION, AR_SUCCESS, body, body_len);
  free(body);

  ck_assert_uint_eq(cs.sessions.n_records, 2);
  ck_assert_uint_eq(cs.sessions.cursor, 1234);

  cs_session_record *r0 = &cs.sessions.records[0];
  ck_assert_uint_eq(r0->session_id, 42);
  ck_assert_int_eq(r0->state, SS_RELAY);
  ck_assert_int_eq(r0->client_atype, S5ADDR_IPV4);
  ck_assert_str_eq(r0->client_addr, "127.0.0.1");
  ck_assert_uint_eq(r0->client_port, 12345);
  ck_assert_int_eq(r0->remote_atype, S5ADDR_IPV4);
  ck_assert_str_eq(r0->remote_addr, "10.0.0.1");
  ck_assert_uint_eq(r0->remote_port, 80);
  ck_assert_str_eq(r0->uname, "alice");

  cs_session_record *r1 = &cs.sessions.records[1];
  ck_assert_uint_eq(r1->session_id, 50);
  ck_assert_int_eq(r1->state, SS_RESOLVING);
  ck_assert_int_eq(r1->client_atype, S5ADDR_IPV6);
  ck_assert_str_eq(r1->client_addr, "::1");
  ck_assert_uint_eq(r1->client_port, 443);
  ck_assert_int_eq(r1->remote_atype, S5ADDR_DNAME);
  ck_assert_str_eq(r1->remote_fqdn, "example.com");
  ck_assert_uint_eq(r1->remote_port, 8080);
  ck_assert_str_eq(r1->uname, "bob");

  // Empty page resets records and updates cursor.
  u8 empty[SESSION_LIST_HEADER_SIZE] = {0};
  put_u64_be(empty + 1, 0);
  deliver_response(cli, &cs, AM_LIST_SESSION, AR_SUCCESS, empty, sizeof empty);
  ck_assert_uint_eq(cs.sessions.n_records, 0);
  ck_assert_uint_eq(cs.sessions.cursor, 0);

  client_destroy(cli);
}
END_TEST

START_TEST(test_config_responses_update_client_state) {
  client *cli = client_ready();
  cs_client state = {0};

  const u8 body[] =
    {AC_LOG_PATH, AC_STRING, 7, 'n', 'e', 'w', '.', 'l', 'o', 'g'};
  response_write(AM_GET_CONFIG, AR_SUCCESS, body, sizeof body);
  response_write(AM_SET_CONFIG, AR_SUCCESS, NULL, 0);
  response_write(AM_SET_CONFIG_BATCH, AR_SUCCESS, NULL, 0);
  for (unsigned i = 0; i < 5; i++) ck_assert(cl_select(cli));

  ck_assert(res_handle_responses(cli, &state));
  ck_assert_uint_eq(state.config.log_path.len, 7);
  ck_assert_str_eq(state.config.log_path.buf, "new.log");
  ck_assert(state.config.config_set_acknowledged);
  free(state.config.log_path.buf);

  client_destroy(cli);
}
END_TEST

START_TEST(test_user_list_response_validation) {
  client *cli = client_ready();
  cs_client state = {0};
  const u8 valid[] = {
    0,
    0,
    0,
    2,
    3,
    'b',
    'o',
    'b',
    ROLE_USER,
    4,
    't',
    'e',
    's',
    't',
    ROLE_ADMIN
  };
  response_write(AM_LIST_USERS, AR_SUCCESS, valid, sizeof valid);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(res_handle_responses(cli, &state));
  ck_assert_uint_eq(da_size(&state.users.records), 2);
  ck_assert_str_eq(user_at(&state, 0)->username, "bob");
  ck_assert_int_eq(user_at(&state, 1)->role, ROLE_ADMIN);

  const u8 empty[] = {0, 0, 0, 0};
  response_write(AM_LIST_USERS, AR_SUCCESS, empty, sizeof empty);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(res_handle_responses(cli, &state));
  ck_assert_uint_eq(da_size(&state.users.records), 0);

  const u8 bad_count[] = {0, 0, 0, 2, 3, 'b', 'o', 'b', ROLE_USER};
  const u8 bad_role[] = {0, 0, 0, 1, 3, 'b', 'o', 'b', 0xff};
  const u8 nul_name[] = {0, 0, 0, 1, 3, 'b', 0, 'b', ROLE_USER};
  const u8 trailing[] = {0, 0, 0, 0, 0};
  const struct {
    const u8 *body;
    usize len;
  } cases[] = {
    {bad_count, sizeof bad_count},
    {bad_role, sizeof bad_role},
    {nul_name, sizeof nul_name},
    {trailing, sizeof trailing},
  };
  for (usize i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    response_write(AM_LIST_USERS, AR_SUCCESS, cases[i].body, cases[i].len);
    for (unsigned j = 0; j < 3; j++) ck_assert(cl_select(cli));
    ck_assert(!res_handle_responses(cli, &state));
    ck_assert_uint_eq(da_size(&state.users.records), 0);
  }

  const u8 unexpected[] = {0};
  response_write(AM_DELETE_USER, AR_SUCCESS, unexpected, sizeof unexpected);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(!res_handle_responses(cli, &state));
  ck_assert(!state.users.change_acknowledged);

  // CREATE must echo the role too.
  const u8 no_role[] = {3, 'b', 'o', 'b'};
  response_write(AM_CREATE_USER, AR_SUCCESS, no_role, sizeof no_role);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(!res_handle_responses(cli, &state));
  ck_assert(!state.users.change_acknowledged);

  da_free(&state.users.records);
  client_destroy(cli);
}
END_TEST

START_TEST(test_handle_list_session_rejects_malformed) {
  client *cli = client_ready();
  cs_client cs = {0};
  cs.sessions.n_records = 7;
  cs.sessions.cursor = 99;

  const usize body_len = SESSION_LIST_HEADER_SIZE + SESSION_RECORD_SIZE;
  u8 *body = calloc(1, body_len);
  ck_assert_ptr_nonnull(body);
  body[0] = 1;
  put_u64_be(body + 1, 55);
  // Invalid state byte in the record.
  body[SESSION_LIST_HEADER_SIZE + 8] = 0x42;

  deliver_malformed_response(cli, &cs, AM_LIST_SESSION, body, body_len);
  ck_assert_uint_eq(cs.sessions.n_records, 7);
  ck_assert_uint_eq(cs.sessions.cursor, 99);

  // Truncated response leaves state unchanged too.
  deliver_malformed_response(cli, &cs, AM_LIST_SESSION, body, 4);
  ck_assert_uint_eq(cs.sessions.n_records, 7);
  ck_assert_uint_eq(cs.sessions.cursor, 99);

  free(body);
  client_destroy(cli);
}
END_TEST

/** Deliver one successful response and handle it. */
static void deliver_user_response(
  client *cli,
  cs_client *cs,
  u8 method,
  const u8 *body,
  u32 dlen
) {
  response_write(method, AR_SUCCESS, body, dlen);
  for (unsigned i = 0; i < 3; i++) ck_assert(cl_select(cli));
  ck_assert(res_handle_responses(cli, cs));
}

START_TEST(test_user_responses_update_client_state) {
  client *cli = client_ready();
  cs_client state = {0};
  const u8 list[] = {0, 0, 0, 1, 3, 'b', 'o', 'b', ROLE_MONITOR};
  deliver_user_response(cli, &state, AM_LIST_USERS, list, sizeof list);
  ck_assert(state.users.has_list);
  ck_assert_uint_eq(da_size(&state.users.records), 1);
  ck_assert_str_eq(user_at(&state, 0)->username, "bob");

  // CREATE appends the echoed user.
  const u8 create[] = {5, 'a', 'l', 'i', 'c', 'e', ROLE_USER};
  deliver_user_response(cli, &state, AM_CREATE_USER, create, sizeof create);
  ck_assert(state.users.change_acknowledged);
  ck_assert(state.users.has_list);
  ck_assert_uint_eq(da_size(&state.users.records), 2);
  ck_assert_str_eq(user_at(&state, 1)->username, "alice");
  ck_assert_int_eq(user_at(&state, 1)->role, ROLE_USER);

  // GRANT updates the role in place; PASSWD changes nothing visible.
  const u8 grant[] = {3, 'b', 'o', 'b', ROLE_ADMIN};
  deliver_user_response(cli, &state, AM_GRANT_USER, grant, sizeof grant);
  ck_assert_int_eq(user_at(&state, 0)->role, ROLE_ADMIN);
  const u8 passwd[] = {3, 'b', 'o', 'b'};
  deliver_user_response(cli, &state, AM_PASSWD_USER, passwd, sizeof passwd);
  ck_assert_uint_eq(da_size(&state.users.records), 2);

  // DELETE removes the user; an unknown name is ignored.
  const u8 remove[] = {3, 'b', 'o', 'b'};
  deliver_user_response(cli, &state, AM_DELETE_USER, remove, sizeof remove);
  ck_assert_uint_eq(da_size(&state.users.records), 1);
  ck_assert_str_eq(user_at(&state, 0)->username, "alice");
  const u8 unknown[] = {3, 'e', 'v', 'e'};
  deliver_user_response(cli, &state, AM_DELETE_USER, unknown, sizeof unknown);
  ck_assert_uint_eq(da_size(&state.users.records), 1);

  da_free(&state.users.records);
  client_destroy(cli);
}
END_TEST

START_TEST(test_handle_kill_session_marks_record) {
  client *cli = client_ready();
  cs_client cs = {0};
  cs.sessions.n_records = 2;
  cs.sessions.records[0].session_id = 10;
  cs.sessions.records[0].state = SS_RELAY;
  cs.sessions.records[1].session_id = 20;
  cs.sessions.records[1].state = SS_CONNECTING;

  u8 body[8];
  put_u64_be(body, 20);
  deliver_response(cli, &cs, AM_KILL_SESSION, AR_SUCCESS, body, sizeof body);
  ck_assert_int_eq(cs.sessions.records[0].state, SS_RELAY);
  ck_assert_int_eq(cs.sessions.records[1].state, SS_KILLED);

  // A kill response for an unknown session marks nothing.
  cs.sessions.records[0].state = SS_RELAY;
  put_u64_be(body, 99);
  deliver_response(cli, &cs, AM_KILL_SESSION, AR_SUCCESS, body, sizeof body);
  ck_assert_int_eq(cs.sessions.records[0].state, SS_RELAY);

  // A malformed kill response fails without marking anything.
  cs.sessions.records[0].state = SS_RELAY;
  deliver_malformed_response(cli, &cs, AM_KILL_SESSION, body, 4);
  ck_assert_int_eq(cs.sessions.records[0].state, SS_RELAY);

  client_destroy(cli);
}
END_TEST

/* -- Logs responses -------------------------------------------------------- */

typedef struct {
  u8 *start, *p, *rlen_at;
} log_record_writer;

static void put_u32_be(u8 *out, u32 value) {
  u32 net = htonl(value);
  memcpy(out, &net, sizeof net);
}

static void log_record_begin(
  log_record_writer *w,
  u8 *out,
  u8 type,
  u32 run_id,
  u64 session_id,
  u64 timestamp_ms
) {
  w->start = out;
  w->p = out;
  *w->p++ = type;
  w->rlen_at = w->p;
  w->p += 2;
  put_u32_be(w->p, run_id);
  w->p += 4;
  put_u64_be(w->p, session_id);
  w->p += 8;
  put_u64_be(w->p, timestamp_ms);
  w->p += 8;
}

static usize log_record_end(log_record_writer *w) {
  u16 len = (u16) (w->p - (w->start + 23));
  put_u16_be(w->rlen_at, len);
  return (usize) (w->p - w->start);
}

static void log_record_u8(log_record_writer *w, u8 value) {
  *w->p++ = value;
}

static void log_record_u64(log_record_writer *w, u64 value) {
  put_u64_be(w->p, value);
  w->p += 8;
}

static void log_record_name(log_record_writer *w, const char *name) {
  usize len = strlen(name);
  *w->p++ = (u8) len;
  memcpy(w->p, name, len);
  w->p += len;
}

static void log_record_endpoint(
  log_record_writer *w,
  socks_address_type atype,
  const void *addr,
  const char *fqdn,
  u16 port
) {
  if (atype == 0) {
    *w->p++ = 0;
    return;
  }
  *w->p++ = (u8) atype;
  if (atype == S5ADDR_DNAME) {
    usize len = strlen(fqdn);
    *w->p++ = (u8) len;
    memcpy(w->p, fqdn, len);
    w->p += len;
  } else {
    usize len = atype == S5ADDR_IPV4 ? 4 : 16;
    memcpy(w->p, addr, len);
    w->p += len;
  }
  put_u16_be(w->p, port);
  w->p += 2;
}

static usize build_logs_body(
  u8 *body,
  u64 next_cursor,
  u8 end_flag,
  u16 count,
  const u8 *records,
  usize records_len
) {
  put_u64_be(body, next_cursor);
  body[8] = end_flag;
  put_u16_be(body + 9, count);
  if (records_len > 0) memcpy(body + 11, records, records_len);
  return 11 + records_len;
}

static bool deliver_logs_body(
  client *cli,
  cs_client *cs,
  const u8 *body,
  u32 len
) {
  response_write(AM_LOGS, AR_SUCCESS, body, len);
  for (unsigned i = 0; i < 4; i++) ck_assert(cl_select(cli));
  return res_handle_responses(cli, cs);
}

static usize append_simple_auth(
  u8 *out,
  u32 run_id,
  u64 session_id,
  u64 timestamp_ms
) {
  log_record_writer w;
  log_record_begin(&w, out, LOG_TYPE_AUTH, run_id, session_id, timestamp_ms);
  log_record_u8(&w, LOG_AUTH_OK);
  log_record_endpoint(&w, 0, NULL, NULL, 0);
  log_record_name(&w, "");
  return log_record_end(&w);
}

START_TEST(test_handle_logs_parses_records_newest_first) {
  client *cli = client_ready();
  cs_client cs = {0};
  cs.logs.poll_pending = true;

  const u8 client_v4[4] = {127, 0, 0, 1};
  const u8 client_v6[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 1};
  const u8 remote_v4[4] = {10, 0, 0, 1};
  const u8 target_v4[4] = {1, 2, 3, 4};

  u8 records[2048];
  u8 *rp = records;
  log_record_writer w;

  // AUTH with extra trailing body bytes that must be ignored.
  log_record_begin(&w, rp, LOG_TYPE_AUTH, 7, 1, 100);
  log_record_u8(&w, LOG_AUTH_BAD_PASSWORD);
  log_record_endpoint(&w, S5ADDR_IPV4, client_v4, NULL, 1234);
  log_record_name(&w, "alice");
  log_record_u8(&w, 0xDE);
  log_record_u8(&w, 0xAD);
  rp += log_record_end(&w);

  // Unknown record type that must be skipped.
  log_record_begin(&w, rp, 0x7F, 7, 2, 150);
  log_record_u8(&w, 'x');
  log_record_u8(&w, 'y');
  rp += log_record_end(&w);

  // CONNECT with IPv6 client and DNS target.
  log_record_begin(&w, rp, LOG_TYPE_CONNECT, 7, 3, 200);
  log_record_u8(&w, S5R_SUCCESS);
  log_record_endpoint(&w, S5ADDR_IPV6, client_v6, NULL, 443);
  log_record_name(&w, "bob");
  log_record_endpoint(&w, S5ADDR_DNAME, NULL, "example.com", 80);
  log_record_endpoint(&w, S5ADDR_IPV4, remote_v4, NULL, 8080);
  rp += log_record_end(&w);

  // CLOSE with absent client and IPv4 target.
  log_record_begin(&w, rp, LOG_TYPE_CLOSE, 7, 4, 300);
  log_record_u8(&w, LOG_CLOSE_RELAY_IDLE_TIMEOUT);
  log_record_u8(&w, SS_RELAY);
  log_record_endpoint(&w, 0, NULL, NULL, 0);
  log_record_name(&w, "carol");
  log_record_endpoint(&w, S5ADDR_IPV4, target_v4, NULL, 53);
  log_record_u64(&w, 111);
  log_record_u64(&w, 222);
  log_record_u64(&w, 333);
  rp += log_record_end(&w);

  u8 body[2048];
  u32 body_len = (u32) build_logs_body(
    body,
    77,
    1,
    4,
    records,
    (usize) (rp - records)
  );
  ck_assert(deliver_logs_body(cli, &cs, body, body_len));

  ck_assert(!cs.logs.poll_pending);
  ck_assert_uint_eq(cs.logs.n_records, 3);
  ck_assert_uint_eq(cs.logs.cursor, 77);
  ck_assert(cs.logs.reached_end);
  ck_assert(cs.logs.loaded);

  cs_log_record *newest = &cs.logs.records[0];
  ck_assert_uint_eq(newest->timestamp_ms, 300);
  ck_assert_int_eq(newest->type, LOG_TYPE_CLOSE);
  ck_assert_uint_eq(newest->session_id, 4);
  ck_assert_int_eq(newest->close.reason, LOG_CLOSE_RELAY_IDLE_TIMEOUT);
  ck_assert_int_eq(newest->close.last_state, SS_RELAY);
  ck_assert(!newest->close.client.present);
  ck_assert_str_eq(newest->close.uname, "carol");
  ck_assert(newest->close.target.present);
  ck_assert_int_eq(newest->close.target.atype, S5ADDR_IPV4);
  ck_assert_str_eq(newest->close.target.addr, "1.2.3.4");
  ck_assert_uint_eq(newest->close.target.port, 53);
  ck_assert_uint_eq(newest->close.bytes_c2r, 111);
  ck_assert_uint_eq(newest->close.bytes_r2c, 222);
  ck_assert_uint_eq(newest->close.duration_ms, 333);

  cs_log_record *middle = &cs.logs.records[1];
  ck_assert_uint_eq(middle->timestamp_ms, 200);
  ck_assert_int_eq(middle->type, LOG_TYPE_CONNECT);
  ck_assert_uint_eq(middle->run_id, 7);
  ck_assert_int_eq(middle->connect.status, S5R_SUCCESS);
  ck_assert_str_eq(middle->connect.client.addr, "::1");
  ck_assert_uint_eq(middle->connect.client.port, 443);
  ck_assert_str_eq(middle->connect.uname, "bob");
  ck_assert_int_eq(middle->connect.target.atype, S5ADDR_DNAME);
  ck_assert_str_eq(middle->connect.target.fqdn, "example.com");
  ck_assert_uint_eq(middle->connect.target.port, 80);
  ck_assert_str_eq(middle->connect.connected.addr, "10.0.0.1");
  ck_assert_uint_eq(middle->connect.connected.port, 8080);

  cs_log_record *oldest = &cs.logs.records[2];
  ck_assert_uint_eq(oldest->timestamp_ms, 100);
  ck_assert_int_eq(oldest->type, LOG_TYPE_AUTH);
  ck_assert_uint_eq(oldest->session_id, 1);
  ck_assert_int_eq(oldest->auth.result, LOG_AUTH_BAD_PASSWORD);
  ck_assert_str_eq(oldest->auth.client.addr, "127.0.0.1");
  ck_assert_uint_eq(oldest->auth.client.port, 1234);
  ck_assert_str_eq(oldest->auth.uname, "alice");

  client_destroy(cli);
}
END_TEST

#define POP3_CRED_RUN_ID 7u
#define POP3_CRED_SESSION_ID 9u
#define POP3_CRED_TIMESTAMP_MS 500u
#define POP3_CRED_CLIENT_PORT 4321u
#define POP3_CRED_TARGET "mail.example.com"
#define POP3_CRED_TARGET_PORT 110u
#define POP3_CRED_USERNAME "alice"
#define POP3_CRED_PASSWORD "secret"
#define LOGS_PAGE_HEADER_LEN 11u
#define LOGS_SINGLE_RECORD 1u
#define LOGS_NO_CURSOR 0u
#define LOGS_END_REACHED 1u

START_TEST(test_handle_logs_parses_pop3_cred) {
  client *cli = client_ready();
  cs_client cs = {0};
  const u8 client_v4[] = {127, 0, 0, 1};
  u8 record[512];
  u8 body[sizeof record + LOGS_PAGE_HEADER_LEN];

  log_record_writer w;
  log_record_begin(
    &w,
    record,
    LOG_TYPE_POP3_CRED,
    POP3_CRED_RUN_ID,
    POP3_CRED_SESSION_ID,
    POP3_CRED_TIMESTAMP_MS
  );
  log_record_endpoint(&w, S5ADDR_IPV4, client_v4, NULL, POP3_CRED_CLIENT_PORT);
  log_record_endpoint(
    &w,
    S5ADDR_DNAME,
    NULL,
    POP3_CRED_TARGET,
    POP3_CRED_TARGET_PORT
  );
  log_record_name(&w, POP3_CRED_USERNAME);
  log_record_name(&w, POP3_CRED_PASSWORD);
  usize record_len = log_record_end(&w);

  u32 body_len = (u32) build_logs_body(
    body,
    LOGS_NO_CURSOR,
    LOGS_END_REACHED,
    LOGS_SINGLE_RECORD,
    record,
    record_len
  );
  ck_assert(deliver_logs_body(cli, &cs, body, body_len));

  ck_assert_uint_eq(cs.logs.n_records, LOGS_SINGLE_RECORD);
  cs_log_record *cred = &cs.logs.records[0];
  ck_assert_int_eq(cred->type, LOG_TYPE_POP3_CRED);
  ck_assert_str_eq(cred->pop3_cred.client.addr, "127.0.0.1");
  ck_assert_uint_eq(cred->pop3_cred.client.port, POP3_CRED_CLIENT_PORT);
  ck_assert_str_eq(cred->pop3_cred.target.fqdn, POP3_CRED_TARGET);
  ck_assert_uint_eq(cred->pop3_cred.target.port, POP3_CRED_TARGET_PORT);
  ck_assert_str_eq(cred->pop3_cred.uname, POP3_CRED_USERNAME);
  ck_assert_str_eq(cred->pop3_cred.password, POP3_CRED_PASSWORD);

  client_destroy(cli);
}
END_TEST

START_TEST(test_logs_fill_modes_and_capacity) {
  client *cli = client_ready();
  cs_client cs = {0};
  u8 records[2048];
  u8 body[2048];

  // Replace (default): ascending response becomes newest-first.
  u8 *rp = records;
  rp += append_simple_auth(rp, 1, 1, 10);
  rp += append_simple_auth(rp, 1, 2, 20);
  rp += append_simple_auth(rp, 1, 3, 30);
  u32 len = (u32)
    build_logs_body(body, 12, 0, 3, records, (usize) (rp - records));
  ck_assert(deliver_logs_body(cli, &cs, body, len));
  ck_assert_uint_eq(cs.logs.n_records, 3);
  ck_assert_uint_eq(cs.logs.records[0].timestamp_ms, 30);
  ck_assert_uint_eq(cs.logs.records[1].timestamp_ms, 20);
  ck_assert_uint_eq(cs.logs.records[2].timestamp_ms, 10);
  ck_assert_uint_eq(cs.logs.cursor, 12);
  ck_assert(!cs.logs.reached_end);

  // Prepend newer records, keeping older ones after them.
  cs.logs.fill_mode = CS_LOGS_FILL_PREPEND;
  rp = records;
  rp += append_simple_auth(rp, 1, 4, 40);
  rp += append_simple_auth(rp, 1, 5, 50);
  len = (u32)
    build_logs_body(body, 14, 1, 2, records, (usize) (rp - records));
  ck_assert(deliver_logs_body(cli, &cs, body, len));
  ck_assert_uint_eq(cs.logs.n_records, 5);
  ck_assert_uint_eq(cs.logs.records[0].timestamp_ms, 50);
  ck_assert_uint_eq(cs.logs.records[1].timestamp_ms, 40);
  ck_assert_uint_eq(cs.logs.records[2].timestamp_ms, 30);
  ck_assert_uint_eq(cs.logs.records[4].timestamp_ms, 10);
  ck_assert_uint_eq(cs.logs.cursor, 14);
  ck_assert(cs.logs.reached_end);

  // Append older records in descending order after existing ones.
  cs.logs.fill_mode = CS_LOGS_FILL_APPEND;
  rp = records;
  rp += append_simple_auth(rp, 1, 6, 1);
  rp += append_simple_auth(rp, 1, 7, 2);
  len = (u32)
    build_logs_body(body, 2, 1, 2, records, (usize) (rp - records));
  ck_assert(deliver_logs_body(cli, &cs, body, len));
  ck_assert_uint_eq(cs.logs.n_records, 7);
  ck_assert_uint_eq(cs.logs.records[5].timestamp_ms, 2);
  ck_assert_uint_eq(cs.logs.records[6].timestamp_ms, 1);

  // Prepending past capacity shifts out the oldest records.
  cs.logs.n_records = 0;
  cs.logs.fill_mode = CS_LOGS_FILL_PREPEND;
  rp = records;
  for (u64 i = 1; i <= 40; i++) {
    rp += append_simple_auth(rp, 1, i, i);
  }
  len = (u32)
    build_logs_body(body, 40, 1, 40, records, (usize) (rp - records));
  ck_assert(deliver_logs_body(cli, &cs, body, len));
  ck_assert_uint_eq(cs.logs.n_records, 40);

  rp = records;
  for (u64 i = 41; i <= 70; i++) {
    rp += append_simple_auth(rp, 1, i, i);
  }
  len = (u32)
    build_logs_body(body, 70, 1, 30, records, (usize) (rp - records));
  ck_assert(deliver_logs_body(cli, &cs, body, len));
  ck_assert_uint_eq(cs.logs.n_records, LOGS_MAX);
  ck_assert_uint_eq(cs.logs.records[0].timestamp_ms, 70);
  ck_assert_uint_eq(cs.logs.records[LOGS_MAX - 1].timestamp_ms, 7);

  client_destroy(cli);
}
END_TEST

START_TEST(test_handle_logs_rejects_malformed) {
  client *cli = client_ready();
  cs_client cs = {0};
  cs.logs.n_records = 1;
  cs.logs.records[0].timestamp_ms = 99;
  cs.logs.cursor = 123;
  cs.logs.reached_end = true;
  cs.logs.loaded = true;

  u8 body[128];
  u8 records[128];
  memset(body, 0, sizeof body);

  // Shorter than the fixed response header.
  ck_assert(!deliver_logs_body(cli, &cs, body, 5));

  // COUNT exceeds the client's buffer capacity.
  build_logs_body(body, 200, 1, LOGS_MAX + 1, NULL, 0);
  ck_assert(!deliver_logs_body(cli, &cs, body, 11));

  // Truncated record body.
  log_record_writer w;
  log_record_begin(&w, records, LOG_TYPE_AUTH, 1, 1, 10);
  log_record_u8(&w, LOG_AUTH_OK);
  usize rec_len = log_record_end(&w);
  build_logs_body(body, 200, 1, 1, records, rec_len - 1);
  ck_assert(!deliver_logs_body(cli, &cs, body, 11 + rec_len - 1));

  // Invalid close state and invalid auth result.
  log_record_begin(&w, records, LOG_TYPE_CLOSE, 1, 1, 10);
  log_record_u8(&w, LOG_CLOSE_CLIENT_CLOSED);
  log_record_u8(&w, 0x42);
  log_record_endpoint(&w, 0, NULL, NULL, 0);
  log_record_name(&w, "");
  log_record_endpoint(&w, 0, NULL, NULL, 0);
  log_record_u64(&w, 0);
  log_record_u64(&w, 0);
  log_record_u64(&w, 0);
  rec_len = log_record_end(&w);
  build_logs_body(body, 200, 1, 1, records, rec_len);
  ck_assert(!deliver_logs_body(cli, &cs, body, 11 + rec_len));

  log_record_begin(&w, records, LOG_TYPE_AUTH, 1, 1, 10);
  log_record_u8(&w, 0x04);
  log_record_endpoint(&w, 0, NULL, NULL, 0);
  log_record_name(&w, "");
  rec_len = log_record_end(&w);
  build_logs_body(body, 200, 1, 1, records, rec_len);
  ck_assert(!deliver_logs_body(cli, &cs, body, 11 + rec_len));

  // Trailing bytes after the declared record list.
  usize rec1 = append_simple_auth(records, 1, 1, 10);
  build_logs_body(body, 200, 1, 1, records, rec1);
  body[11 + rec1] = 0xAA;
  ck_assert(!deliver_logs_body(cli, &cs, body, 11 + rec1 + 1));

  // State must remain untouched by all malformed responses.
  ck_assert_uint_eq(cs.logs.n_records, 1);
  ck_assert_uint_eq(cs.logs.records[0].timestamp_ms, 99);
  ck_assert_uint_eq(cs.logs.cursor, 123);
  ck_assert(cs.logs.reached_end);
  ck_assert(cs.logs.loaded);

  client_destroy(cli);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

static Suite *client_response_suite() {
  Suite *s = suite_create("client_response");
  TCase *tc = tcase_create("response_path");

  tcase_add_test(tc, test_response_with_body);
  tcase_add_test(tc, test_empty_body_is_queued_after_header);
  tcase_add_test(tc, test_split_header);
  tcase_add_test(tc, test_split_body);
  tcase_add_test(tc, test_multiple_responses_are_queued_in_order);
  tcase_add_test(tc, test_full_response_queue_stops_reading_and_resumes);
  tcase_add_test(tc, test_eof_mid_body_disconnects);
  tcase_add_test(tc, test_oversized_dlen_disconnects);
  tcase_add_test(tc, test_reconnect_resets_partial_and_queued_responses);
  tcase_add_test(tc, test_config_response_validation);
  tcase_add_test(tc, test_get_config_batch_response_updates_snapshot);
  tcase_add_test(tc, test_config_responses_update_client_state);
  tcase_add_test(tc, test_user_list_response_validation);
  tcase_add_test(tc, test_user_responses_update_client_state);
  tcase_add_test(tc, test_handle_list_session_records);
  tcase_add_test(tc, test_handle_list_session_rejects_malformed);
  tcase_add_test(tc, test_handle_kill_session_marks_record);
  tcase_add_test(tc, test_handle_logs_parses_records_newest_first);
  tcase_add_test(tc, test_handle_logs_parses_pop3_cred);
  tcase_add_test(tc, test_logs_fill_modes_and_capacity);
  tcase_add_test(tc, test_handle_logs_rejects_malformed);

  suite_add_tcase(s, tc);
  return s;
}

int main() {
  use_socketpair = true;

  SRunner *sr = srunner_create(client_response_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);

  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
