#include <assert.h>
#include <check.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Include the implementation so the generic server test rule can build it on
// its own (server state tests only link the shared sources).
#include "../state_request.c"

#define N(x) (sizeof(x) / sizeof((x)[0]))

#define TEST_PORT 8080
#define REQUEST_BUFFER_SIZE 512
#define TEST_ADDR_LAST_BYTE 7

/* -- Helpers --------------------------------------------------------------- */

static void buf_put(buffer *b, const u8 *bytes, usize n) {
  usize avail;
  u8 *write_ptr = buffer_write_ptr(b, &avail);
  assert(avail >= n);

  memcpy(write_ptr, bytes, n);
  buffer_write_adv(b, n);
}

static void parse_until_done(buffer *b, sd_request *sd) {
  while (buffer_can_read(b) && sd->state != DONE && sd->state != ERROR) {
    _parse(b, sd);
  }
}

static void put_u16_be(u8 *out, u16 value) {
  out[0] = (u8) (value >> 8);
  out[1] = (u8) (value & 0xFF);
}

/**
 * Builds an RFC 1928 request. `addr` is 4 bytes for IPv4, 16 for IPv6, or
 * `addr_len` bytes for a domain name. Returns the request length.
 */
static usize build_request(
  u8 *out,
  socks_cmd cmd,
  socks_address_type atyp,
  const u8 *addr,
  u8 addr_len,
  u16 port
) {
  usize i = 0;

  out[i++] = SOCKS_VER;
  out[i++] = (u8) cmd;
  out[i++] = 0x00; // RSV
  out[i++] = (u8) atyp;

  switch (atyp) {
  case S5ADDR_IPV4:
    memcpy(out + i, addr, IPV4_LEN);
    i += IPV4_LEN;
    break;
  case S5ADDR_IPV6:
    memcpy(out + i, addr, IPV6_LEN);
    i += IPV6_LEN;
    break;
  case S5ADDR_DNAME:
    out[i++] = addr_len;
    memcpy(out + i, addr, addr_len);
    i += addr_len;
    break;
  default:
    assert(false && "unsupported test address type");
    abort();
  }

  put_u16_be(out + i, port);
  i += 2;

  return i;
}

typedef struct {
  socks_session session;
  selector_key key;
  i32 peer_fd;
  bool ended;
} request_fixture;

static void fixture_init(request_fixture *f) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.remote_fd = -1;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];
  f->ended = false;

  // hs_in is created by the hello state and reused by later states.
  buffer_inita(&f->session.hs_in, 512);

  sh_request_begin(0, &f->key);
  ck_assert_ptr_nonnull(f->session.state_data.request);
}

static void fixture_send(request_fixture *f, const u8 *bytes, usize n) {
  isize written = write(f->peer_fd, bytes, n);
  assert(written == (isize) n);
}

/** Runs the departure handler, as the state machine does on every transition.
 */
static void fixture_end(request_fixture *f) {
  if (f->ended) return;

  sh_request_end(0, &f->key);
  f->ended = true;
  ck_assert_ptr_null(f->session.state_data.request);
}

static void fixture_destroy(request_fixture *f) {
  if (!f->ended) {
    _sd_destroy(f->session.state_data.request);
    f->session.state_data.request = NULL;
  }

  if (f->session.addr_count > 0) {
    free(f->session.addrs);
  } else {
    free(f->session.fqdn);
  }
  free(f->session.hs_in.data);

  if (f->key.fd >= 0) close(f->key.fd);
  if (f->peer_fd >= 0) close(f->peer_fd);
}

/* -- Parser tests ---------------------------------------------------------- */

START_TEST(test_parse_valid_ipv4) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};
  u8 req[512];
  usize n = build_request(req, S5CMD_CONNECT, S5ADDR_IPV4, addr, 0, TEST_PORT);

  u8 storage[512];
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, req, n);

  sd_request *sd = _sd_init();
  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_eq(sd->cmd, S5CMD_CONNECT);
  ck_assert_int_eq(sd->address_type, S5ADDR_IPV4);
  ck_assert_uint_eq(sd->addr_len, IPV4_LEN);
  ck_assert_mem_eq(sd->addr, addr, IPV4_LEN);
  ck_assert_uint_eq(sd->port, TEST_PORT);
  ck_assert_int_eq(sd->status, S5R_SUCCESS);
  ck_assert_int_eq(_next_state(sd), ST_CONNECT);
  ck_assert(!buffer_can_read(&b));

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_valid_ipv6) {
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
  u8 req[512];
  usize n = build_request(req, S5CMD_CONNECT, S5ADDR_IPV6, addr, 0, TEST_PORT);

  u8 storage[512];
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, req, n);

  sd_request *sd = _sd_init();
  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_eq(sd->address_type, S5ADDR_IPV6);
  ck_assert_uint_eq(sd->addr_len, IPV6_LEN);
  ck_assert_mem_eq(sd->addr, addr, IPV6_LEN);
  ck_assert_uint_eq(sd->port, TEST_PORT);
  ck_assert_int_eq(sd->status, S5R_SUCCESS);
  ck_assert_int_eq(_next_state(sd), ST_CONNECT);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_valid_domain) {
  const u8 addr[] = "example.com";
  u8 addr_len = (u8) (N(addr) - 1);
  u8 req[512];
  usize n =
    build_request(req, S5CMD_CONNECT, S5ADDR_DNAME, addr, addr_len, TEST_PORT);

  u8 storage[512];
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, req, n);

  sd_request *sd = _sd_init();
  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_eq(sd->address_type, S5ADDR_DNAME);
  ck_assert_uint_eq(sd->addr_len, addr_len);
  ck_assert_str_eq((char *) sd->addr, "example.com");
  ck_assert_uint_eq(sd->port, TEST_PORT);
  ck_assert_int_eq(sd->status, S5R_SUCCESS);
  ck_assert_int_eq(_next_state(sd), ST_RESOLVE);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_accepts_all_rfc_commands) {
  const u8 addr[IPV4_LEN] = {127, 0, 0, 1};
  const socks_cmd cmds[] = {S5CMD_CONNECT};

  for (usize i = 0; i < N(cmds); i++) {
    u8 req[512];
    usize n = build_request(req, cmds[i], S5ADDR_IPV4, addr, 0, TEST_PORT);

    u8 storage[512];
    buffer b;
    buffer_init(&b, N(storage), storage);
    buf_put(&b, req, n);

    sd_request *sd = _sd_init();
    parse_until_done(&b, sd);

    ck_assert_int_eq(sd->state, DONE);
    ck_assert_int_eq(sd->cmd, cmds[i]);
    ck_assert_int_eq(sd->status, S5R_SUCCESS);

    _sd_destroy(sd);
  }
}
END_TEST

START_TEST(test_parse_bad_command_replies_0x07) {
  const u8 bad_cmds[] = {0x00, 0x04, 0x05, 0xFF};

  for (usize i = 0; i < N(bad_cmds); i++) {
    u8 req[] = {SOCKS_VER, bad_cmds[i]};

    u8 storage[16];
    buffer b;
    buffer_init(&b, N(storage), storage);
    buf_put(&b, req, N(req));

    sd_request *sd = _sd_init();
    parse_until_done(&b, sd);

    ck_assert_int_eq(sd->state, DONE);
    ck_assert_int_eq(sd->status, S5R_BAD_COMMAND);
    ck_assert_int_eq(_next_state(sd), ST_SOCKS_REPLY);

    _sd_destroy(sd);
  }
}
END_TEST

START_TEST(test_parse_bad_atyp_replies_0x08) {
  const u8 bad_atyps[] = {0x00, 0x02, 0x05, 0xFF};

  for (usize i = 0; i < N(bad_atyps); i++) {
    u8 req[] = {SOCKS_VER, (u8) S5CMD_CONNECT, 0x00, bad_atyps[i]};

    u8 storage[16];
    buffer b;
    buffer_init(&b, N(storage), storage);
    buf_put(&b, req, N(req));

    sd_request *sd = _sd_init();
    parse_until_done(&b, sd);

    ck_assert_int_eq(sd->state, DONE);
    ck_assert_int_eq(sd->status, S5R_BAD_ATYPE);
    ck_assert_int_eq(_next_state(sd), ST_SOCKS_REPLY);

    _sd_destroy(sd);
  }
}
END_TEST

START_TEST(test_parse_bad_version_uses_general_failure) {
  u8 req[] = {0x04, (u8) S5CMD_CONNECT, 0x00, (u8) S5ADDR_IPV4};

  u8 storage[16];
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, req, N(req));

  sd_request *sd = _sd_init();
  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_eq(sd->status, S5R_SERVFAIL);
  ck_assert_int_eq(_next_state(sd), ST_SOCKS_REPLY);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_nonzero_rsv_uses_general_failure) {
  u8 req[] = {
    SOCKS_VER,
    (u8) S5CMD_CONNECT,
    0x01, // RSV must be 0x00
    (u8) S5ADDR_IPV4,
  };

  u8 storage[16];
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, req, N(req));

  sd_request *sd = _sd_init();
  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_eq(sd->status, S5R_SERVFAIL);
  ck_assert_int_eq(_next_state(sd), ST_SOCKS_REPLY);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_byte_by_byte) {
  const u8 addr[IPV4_LEN] = {10, 0, 0, 42};
  u8 req[512];
  usize n = build_request(req, S5CMD_CONNECT, S5ADDR_IPV4, addr, 0, TEST_PORT);

  u8 storage[512];
  buffer b;
  buffer_init(&b, N(storage), storage);

  sd_request *sd = _sd_init();

  for (usize i = 0; i < n; i++) {
    buf_put(&b, req + i, 1);

    bp_result res = _parse(&b, sd);
    ck_assert_int_ne(res, BP_NO_MATCH);

    if (i + 1 < n) {
      ck_assert_int_ne(sd->state, DONE);
      ck_assert_int_ne(sd->state, ERROR);
    }
  }

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_eq(sd->status, S5R_SUCCESS);
  ck_assert_mem_eq(sd->addr, addr, IPV4_LEN);
  ck_assert_uint_eq(sd->port, TEST_PORT);
  ck_assert_int_eq(_next_state(sd), ST_CONNECT);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_max_domain_len) {
  u8 addr[ADDR_MAX_LEN];
  memset(addr, 'a', N(addr));

  u8 req[512];
  usize n =
    build_request(req, S5CMD_CONNECT, S5ADDR_DNAME, addr, N(addr), TEST_PORT);

  u8 storage[512];
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, req, n);

  sd_request *sd = _sd_init();
  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_eq(sd->status, S5R_SUCCESS);
  ck_assert_uint_eq(sd->addr_len, ADDR_MAX_LEN);
  ck_assert_uint_eq(sd->addr[ADDR_MAX_LEN], 0);
  ck_assert_int_eq(_next_state(sd), ST_RESOLVE);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_zero_domain_len_is_rejected) {
  u8 req[] = {
    SOCKS_VER,
    (u8) S5CMD_CONNECT,
    0x00,
    (u8) S5ADDR_DNAME,
    0x00, // zero-length domain name
  };

  u8 storage[16];
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, req, N(req));

  sd_request *sd = _sd_init();
  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_int_ne(sd->status, S5R_SUCCESS);
  ck_assert_int_eq(_next_state(sd), ST_SOCKS_REPLY);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_next_state) {
  sd_request *sd = _sd_init();

  sd->state = READ_VER;
  ck_assert_int_eq(_next_state(sd), ST_REQUEST);

  sd->state = READ_CMD;
  ck_assert_int_eq(_next_state(sd), ST_REQUEST);

  sd->state = READ_RSV;
  ck_assert_int_eq(_next_state(sd), ST_REQUEST);

  sd->state = READ_ATYP;
  ck_assert_int_eq(_next_state(sd), ST_REQUEST);

  sd->state = READ_ADDR_LEN;
  ck_assert_int_eq(_next_state(sd), ST_REQUEST);

  sd->state = READ_ADDR;
  ck_assert_int_eq(_next_state(sd), ST_REQUEST);

  sd->state = READ_PORT;
  ck_assert_int_eq(_next_state(sd), ST_REQUEST);

  sd->state = DONE;
  sd->status = S5R_SUCCESS;

  sd->address_type = S5ADDR_IPV4;
  ck_assert_int_eq(_next_state(sd), ST_CONNECT);

  sd->address_type = S5ADDR_IPV6;
  ck_assert_int_eq(_next_state(sd), ST_CONNECT);

  sd->address_type = S5ADDR_DNAME;
  ck_assert_int_eq(_next_state(sd), ST_RESOLVE);

  sd->status = S5R_BAD_COMMAND;
  ck_assert_int_eq(_next_state(sd), ST_SOCKS_REPLY);

  sd->state = ERROR;
  ck_assert_int_eq(_next_state(sd), ST_ERROR);

  _sd_destroy(sd);
}
END_TEST

/* -- Handler tests --------------------------------------------------------- */

START_TEST(test_read_valid_ipv4) {
  request_fixture f;
  fixture_init(&f);

  const u8 addr[IPV4_LEN] = {192, 168, 1, 10};
  u8 req[512];
  usize n = build_request(req, S5CMD_CONNECT, S5ADDR_IPV4, addr, 0, TEST_PORT);
  fixture_send(&f, req, n);

  ck_assert_int_eq(sh_request_read(&f.key), ST_CONNECT);
  ck_assert_int_eq(f.session.state_data.request->status, S5R_SUCCESS);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_uint_eq(f.session.addr_count, 1);
  ck_assert_int_eq(f.session.addrs[0].type, S5ADDR_IPV4);
  ck_assert_mem_eq(&f.session.addrs[0].ipv4.sin_addr, addr, IPV4_LEN);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_valid_ipv6) {
  request_fixture f;
  fixture_init(&f);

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
    0x02,
  };
  u8 req[512];
  usize n = build_request(req, S5CMD_CONNECT, S5ADDR_IPV6, addr, 0, TEST_PORT);
  fixture_send(&f, req, n);

  ck_assert_int_eq(sh_request_read(&f.key), ST_CONNECT);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_uint_eq(f.session.addr_count, 1);
  ck_assert_int_eq(f.session.addrs[0].type, S5ADDR_IPV6);
  ck_assert_mem_eq(&f.session.addrs[0].ipv6.sin6_addr, addr, IPV6_LEN);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_valid_domain) {
  request_fixture f;
  fixture_init(&f);

  const u8 addr[] = "example.com";
  u8 addr_len = (u8) (N(addr) - 1);
  u8 req[512];
  usize n =
    build_request(req, S5CMD_CONNECT, S5ADDR_DNAME, addr, addr_len, TEST_PORT);
  fixture_send(&f, req, n);

  ck_assert_int_eq(sh_request_read(&f.key), ST_RESOLVE);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_uint_eq(f.session.addr_count, 0);
  ck_assert_str_eq(f.session.fqdn, "example.com");

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_partial_then_complete) {
  request_fixture f;
  fixture_init(&f);

  const u8 addr[IPV4_LEN] = {1, 2, 3, 4};
  u8 req[512];
  usize n = build_request(req, S5CMD_CONNECT, S5ADDR_IPV4, addr, 0, TEST_PORT);

  // Stop in the middle of DST.ADDR.
  usize split = 6;
  fixture_send(&f, req, split);
  ck_assert_int_eq(sh_request_read(&f.key), ST_REQUEST);

  fixture_send(&f, req + split, n - split);
  ck_assert_int_eq(sh_request_read(&f.key), ST_CONNECT);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_uint_eq(f.session.addr_count, 1);
  ck_assert_mem_eq(&f.session.addrs[0].ipv4.sin_addr, addr, IPV4_LEN);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_byte_by_byte) {
  request_fixture f;
  fixture_init(&f);

  const u8 addr[IPV4_LEN] = {10, 20, 30, 40};
  u8 req[512];
  usize n = build_request(req, S5CMD_CONNECT, S5ADDR_IPV4, addr, 0, TEST_PORT);

  for (usize i = 0; i + 1 < n; i++) {
    fixture_send(&f, req + i, 1);
    ck_assert_int_eq(sh_request_read(&f.key), ST_REQUEST);
  }

  fixture_send(&f, req + n - 1, 1);
  ck_assert_int_eq(sh_request_read(&f.key), ST_CONNECT);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);
  ck_assert_mem_eq(&f.session.addrs[0].ipv4.sin_addr, addr, IPV4_LEN);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_bad_command_replies) {
  request_fixture f;
  fixture_init(&f);

  const u8 req[] = {SOCKS_VER, 0x04}; // 0x04 is unassigned
  fixture_send(&f, req, N(req));

  ck_assert_int_eq(sh_request_read(&f.key), ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.state_data.request->status, S5R_BAD_COMMAND);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_BAD_COMMAND);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_bad_atyp_replies) {
  request_fixture f;
  fixture_init(&f);

  const u8 req[] = {
    SOCKS_VER,
    (u8) S5CMD_CONNECT,
    0x00,
    0x02, // unassigned ATYP
  };
  fixture_send(&f, req, N(req));

  ck_assert_int_eq(sh_request_read(&f.key), ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.state_data.request->status, S5R_BAD_ATYPE);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_BAD_ATYPE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_bad_version_replies) {
  request_fixture f;
  fixture_init(&f);

  const u8 req[] = {0x04, (u8) S5CMD_CONNECT, 0x00, (u8) S5ADDR_IPV4};
  fixture_send(&f, req, N(req));

  ck_assert_int_eq(sh_request_read(&f.key), ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.state_data.request->status, S5R_SERVFAIL);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SERVFAIL);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_nonzero_rsv_replies) {
  request_fixture f;
  fixture_init(&f);

  const u8 req[] = {
    SOCKS_VER,
    (u8) S5CMD_CONNECT,
    0x01, // RSV must be 0x00
    (u8) S5ADDR_IPV4,
  };
  fixture_send(&f, req, N(req));

  ck_assert_int_eq(sh_request_read(&f.key), ST_SOCKS_REPLY);
  ck_assert_int_eq(f.session.state_data.request->status, S5R_SERVFAIL);

  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SERVFAIL);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_zero_domain_len_replies) {
  request_fixture f;
  fixture_init(&f);

  const u8 req[] = {
    SOCKS_VER,
    (u8) S5CMD_CONNECT,
    0x00,
    (u8) S5ADDR_DNAME,
    0x00,
  };
  fixture_send(&f, req, N(req));

  ck_assert_int_eq(sh_request_read(&f.key), ST_SOCKS_REPLY);
  ck_assert_int_ne(f.session.state_data.request->status, S5R_SUCCESS);

  fixture_end(&f);
  ck_assert_int_ne(f.session.request_status, S5R_SUCCESS);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_eof) {
  request_fixture f;
  fixture_init(&f);

  assert(shutdown(f.peer_fd, SHUT_WR) == 0);
  ck_assert_int_eq(sh_request_read(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_eof_marks_client_closed) {
  request_fixture f;
  fixture_init(&f);

  assert(shutdown(f.peer_fd, SHUT_WR) == 0);
  sh_request_read(&f.key);

  ck_assert_int_eq(f.session.access.end_cause, SES_END_CLIENT_CLOSED);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_eof_runs_departure) {
  request_fixture f;
  fixture_init(&f);

  assert(shutdown(f.peer_fd, SHUT_WR) == 0);
  ck_assert_int_eq(sh_request_read(&f.key), ST_ERROR);

  // The state machine calls on_departure on every transition, including
  // ST_ERROR. This must not crash even if no address was parsed.
  fixture_end(&f);
  ck_assert_int_eq(f.session.request_status, S5R_SUCCESS);

  fixture_destroy(&f);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

#define REQUESTED_FQDN "example.com"

static void
_send_ip_request(request_fixture *f, socks_address_type atyp, const u8 *addr) {
  u8 req[REQUEST_BUFFER_SIZE];
  usize n = build_request(req, S5CMD_CONNECT, atyp, addr, 0, TEST_PORT);
  fixture_send(f, req, n);
  sh_request_read(&f->key);
  fixture_end(f);
}

static void _send_fqdn_request(request_fixture *f, const char *fqdn) {
  u8 req[REQUEST_BUFFER_SIZE];
  usize n = build_request(
    req,
    S5CMD_CONNECT,
    S5ADDR_DNAME,
    (const u8 *) fqdn,
    (u8) strlen(fqdn),
    TEST_PORT
  );
  fixture_send(f, req, n);
  sh_request_read(&f->key);
  fixture_end(f);
}

START_TEST(test_end_records_requested_ipv4_target) {
  request_fixture f;
  fixture_init(&f);
  const u8 addr[IPV4_LEN] = {[IPV4_LEN - 1] = TEST_ADDR_LAST_BYTE};

  _send_ip_request(&f, S5ADDR_IPV4, addr);

  ck_assert_int_eq(f.session.access.requested_addr.type, S5ADDR_IPV4);
  ck_assert_mem_eq(
    &f.session.access.requested_addr.ipv4.sin_addr,
    addr,
    IPV4_LEN
  );
  ck_assert_uint_eq(f.session.access.requested_port, TEST_PORT);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_end_records_requested_ipv6_target) {
  request_fixture f;
  fixture_init(&f);
  const u8 addr[IPV6_LEN] = {[IPV6_LEN - 1] = TEST_ADDR_LAST_BYTE};

  _send_ip_request(&f, S5ADDR_IPV6, addr);

  ck_assert_int_eq(f.session.access.requested_addr.type, S5ADDR_IPV6);
  ck_assert_mem_eq(
    &f.session.access.requested_addr.ipv6.sin6_addr,
    addr,
    IPV6_LEN
  );
  ck_assert_uint_eq(f.session.access.requested_port, TEST_PORT);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_end_records_requested_fqdn_target) {
  request_fixture f;
  fixture_init(&f);

  _send_fqdn_request(&f, REQUESTED_FQDN);

  ck_assert_int_eq(f.session.access.requested_addr.type, S5ADDR_DNAME);
  ck_assert_str_eq(f.session.access.requested_fqdn, REQUESTED_FQDN);
  ck_assert_uint_eq(f.session.access.requested_port, TEST_PORT);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_requested_fqdn_survives_resolve_freeing_it) {
  request_fixture f;
  fixture_init(&f);
  _send_fqdn_request(&f, REQUESTED_FQDN);

  free(f.session.fqdn);
  f.session.fqdn = NULL;

  ck_assert_str_eq(f.session.access.requested_fqdn, REQUESTED_FQDN);
  fixture_destroy(&f);
}
END_TEST

Suite *suite(void) {
  Suite *s = suite_create("server_state_request");
  TCase *tc = tcase_create("state_request");

  tcase_add_test(tc, test_parse_valid_ipv4);
  tcase_add_test(tc, test_parse_valid_ipv6);
  tcase_add_test(tc, test_parse_valid_domain);
  tcase_add_test(tc, test_parse_accepts_all_rfc_commands);
  tcase_add_test(tc, test_parse_bad_command_replies_0x07);
  tcase_add_test(tc, test_parse_bad_atyp_replies_0x08);
  tcase_add_test(tc, test_parse_bad_version_uses_general_failure);
  tcase_add_test(tc, test_parse_nonzero_rsv_uses_general_failure);
  tcase_add_test(tc, test_parse_byte_by_byte);
  tcase_add_test(tc, test_parse_max_domain_len);
  tcase_add_test(tc, test_parse_zero_domain_len_is_rejected);
  tcase_add_test(tc, test_next_state);
  tcase_add_test(tc, test_read_valid_ipv4);
  tcase_add_test(tc, test_read_valid_ipv6);
  tcase_add_test(tc, test_read_valid_domain);
  tcase_add_test(tc, test_end_records_requested_ipv4_target);
  tcase_add_test(tc, test_end_records_requested_ipv6_target);
  tcase_add_test(tc, test_end_records_requested_fqdn_target);
  tcase_add_test(tc, test_requested_fqdn_survives_resolve_freeing_it);
  tcase_add_test(tc, test_read_partial_then_complete);
  tcase_add_test(tc, test_read_byte_by_byte);
  tcase_add_test(tc, test_read_bad_command_replies);
  tcase_add_test(tc, test_read_bad_atyp_replies);
  tcase_add_test(tc, test_read_bad_version_replies);
  tcase_add_test(tc, test_read_nonzero_rsv_replies);
  tcase_add_test(tc, test_read_zero_domain_len_replies);
  tcase_add_test(tc, test_read_eof);
  tcase_add_test(tc, test_read_eof_marks_client_closed);
  tcase_add_test(tc, test_read_eof_runs_departure);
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
