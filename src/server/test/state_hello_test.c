#include <assert.h>
#include <check.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <server/config.h>

// Include the implementation to access its private parser and state data.
#include "../state_hello.c"

#define N(x) (sizeof(x) / sizeof((x)[0]))
#define UNSUPPORTED_SOCKS_VERSION 0x04
#define ONE_METHOD 0x01

/* -- Helpers --------------------------------------------------------------- */

static void buf_put(buffer *b, const u8 *bytes, usize n) {
  usize avail;
  u8 *write_ptr = buffer_write_ptr(b, &avail);
  assert(avail >= n);

  memcpy(write_ptr, bytes, n);
  buffer_write_adv(b, n);
}

static void parse_until_done(buffer *b, sd_hello *sd) {
  while (buffer_can_read(b) && sd->state != DONE && sd->state != ERROR) {
    _parse(b, sd);
  }
}

typedef struct {
  socks_session session;
  selector_key key;
  i32 peer_fd;
  u8 input_storage[CONFIG_DEFAULT_HANDSHAKE_BUFFER_SIZE];
} hello_fixture;

static void fixture_init(hello_fixture *f) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.remote_fd = -1;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  buffer_init(&f->session.hs_in, sizeof f->input_storage, f->input_storage);
  sh_hello_begin(0, &f->key);
}

static void fixture_send(hello_fixture *f, const u8 *bytes, usize n) {
  isize written = write(f->peer_fd, bytes, n);
  assert(written == (isize) n);
}

static void fixture_destroy(hello_fixture *f) {
  sh_hello_end(0, &f->key);
  ck_assert_ptr_null(f->session.state_data.hello);
  close(f->key.fd);
  close(f->peer_fd);
}

/* -- Parser tests ---------------------------------------------------------- */

START_TEST(test_parse_valid_handshake) {
  u8 storage[8];
  u8 hs[] = {0x05, 0x02, 0x00, 0x02};
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, hs, N(hs));
  sd_hello *sd = _sd_init();

  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_int_eq(sd->state, READ_NMETHODS);

  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_int_eq(sd->state, READ_METHODS);
  ck_assert_uint_eq(sd->n_methods, 2);

  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_int_eq(sd->state, DONE);
  ck_assert_uint_eq(sd->methods[0], 0x00);
  ck_assert_uint_eq(sd->methods[1], 0x02);
  ck_assert(!buffer_can_read(&b));
  ck_assert_int_eq(_next_state(sd), ST_HELLO_REPLY);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_bad_version) {
  u8 storage[8];
  u8 hs[] = {0x04, 0x01, 0x00};
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, hs, N(hs));
  sd_hello *sd = _sd_init();

  ck_assert_int_eq(_parse(&b, sd), BP_NO_MATCH);
  ck_assert_int_eq(sd->state, ERROR);
  ck_assert_int_eq(_next_state(sd), ST_ERROR);

  usize avail;
  buffer_read_ptr(&b, &avail);
  ck_assert_uint_eq(avail, N(hs) - 1); // Version byte was consumed

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_zero_methods) {
  u8 storage[8];
  u8 hs[] = {0x05, 0x00};
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, hs, N(hs));
  sd_hello *sd = _sd_init();

  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_int_eq(sd->state, READ_NMETHODS);

  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_int_eq(sd->n_methods, 0);
  ck_assert_int_eq(sd->state, ERROR);
  ck_assert_int_eq(_next_state(sd), ST_ERROR);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_partial_methods) {
  u8 storage[16];
  u8 first[] = {0x05, 0x03, 0x00, 0x01};
  u8 rest[] = {0x02};
  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, first, N(first));
  sd_hello *sd = _sd_init();

  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_uint_eq(sd->n_methods, 3);
  ck_assert_int_eq(sd->state, READ_METHODS);

  ck_assert_int_eq(_parse(&b, sd), BP_NEED_MORE);
  ck_assert_int_eq(sd->state, READ_METHODS);
  ck_assert_uint_eq(sd->methods_read, 2);
  ck_assert_uint_eq(sd->methods[0], 0x00);
  ck_assert_uint_eq(sd->methods[1], 0x01);

  buf_put(&b, rest, N(rest));
  ck_assert_int_eq(_parse(&b, sd), BP_OK);
  ck_assert_int_eq(sd->state, DONE);
  ck_assert_uint_eq(sd->methods[2], 0x02);
  ck_assert_int_eq(_next_state(sd), ST_HELLO_REPLY);

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_parse_max_methods) {
  u8 storage[300];
  u8 hs[2 + 255] = {0x05, 0xFF};
  for (usize i = 0; i < 255; i++) { hs[2 + i] = (u8) i; }

  buffer b;
  buffer_init(&b, N(storage), storage);
  buf_put(&b, hs, N(hs));
  sd_hello *sd = _sd_init();

  parse_until_done(&b, sd);

  ck_assert_int_eq(sd->state, DONE);
  ck_assert_uint_eq(sd->n_methods, 255);
  for (usize i = 0; i < 255; i++) { ck_assert_uint_eq(sd->methods[i], (u8) i); }
  ck_assert(!buffer_can_read(&b));

  _sd_destroy(sd);
}
END_TEST

START_TEST(test_next_state) {
  sd_hello *sd = _sd_init();

  ck_assert_int_eq(_next_state(sd), ST_HELLO); // READ_VER

  sd->state = READ_NMETHODS;
  ck_assert_int_eq(_next_state(sd), ST_HELLO);

  sd->state = READ_METHODS;
  ck_assert_int_eq(_next_state(sd), ST_HELLO);

  sd->state = DONE;
  ck_assert_int_eq(_next_state(sd), ST_HELLO_REPLY);

  sd->state = ERROR;
  ck_assert_int_eq(_next_state(sd), ST_ERROR);

  _sd_destroy(sd);
}
END_TEST

/* -- Handler tests --------------------------------------------------------- */

START_TEST(test_read_valid_handshake) {
  hello_fixture f;
  fixture_init(&f);

  u8 hs[] = {0x05, 0x02, 0x00, 0x02};
  fixture_send(&f, hs, N(hs));

  ck_assert_int_eq(sh_hello_read(&f.key), ST_HELLO_REPLY);
  ck_assert(f.session.state_data.hello != NULL);
  ck_assert_int_eq(f.session.state_data.hello->state, DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_partial_then_complete) {
  hello_fixture f;
  fixture_init(&f);

  u8 first[] = {0x05};
  fixture_send(&f, first, N(first));

  ck_assert_int_eq(sh_hello_read(&f.key), ST_HELLO);
  ck_assert(f.session.state_data.hello != NULL);
  ck_assert_int_eq(f.session.state_data.hello->state, READ_NMETHODS);

  u8 rest[] = {0x02, 0x00, 0x02};
  fixture_send(&f, rest, N(rest));

  ck_assert_int_eq(sh_hello_read(&f.key), ST_HELLO_REPLY);
  ck_assert_int_eq(f.session.state_data.hello->state, DONE);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_partial_methods) {
  hello_fixture f;
  fixture_init(&f);

  u8 first[] = {0x05, 0x03, 0x00};
  fixture_send(&f, first, N(first));

  ck_assert_int_eq(sh_hello_read(&f.key), ST_HELLO);
  ck_assert_int_eq(f.session.state_data.hello->state, READ_METHODS);
  ck_assert_uint_eq(f.session.state_data.hello->methods_read, 1);

  u8 rest[] = {0x01, 0x02};
  fixture_send(&f, rest, N(rest));

  ck_assert_int_eq(sh_hello_read(&f.key), ST_HELLO_REPLY);
  ck_assert_int_eq(f.session.state_data.hello->state, DONE);
  ck_assert_uint_eq(f.session.state_data.hello->methods[0], 0x00);
  ck_assert_uint_eq(f.session.state_data.hello->methods[1], 0x01);
  ck_assert_uint_eq(f.session.state_data.hello->methods[2], 0x02);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_bad_version) {
  hello_fixture f;
  fixture_init(&f);

  u8 hs[] = {0x04, 0x01, 0x00};
  fixture_send(&f, hs, N(hs));

  ck_assert_int_eq(sh_hello_read(&f.key), ST_ERROR);
  ck_assert_int_eq(f.session.state_data.hello->state, ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_zero_methods) {
  hello_fixture f;
  fixture_init(&f);

  u8 hs[] = {0x05, 0x00};
  fixture_send(&f, hs, N(hs));

  ck_assert_int_eq(sh_hello_read(&f.key), ST_ERROR);
  ck_assert_int_eq(f.session.state_data.hello->state, ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_eof) {
  hello_fixture f;
  fixture_init(&f);

  assert(shutdown(f.peer_fd, SHUT_WR) == 0);
  ck_assert_int_eq(sh_hello_read(&f.key), ST_ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_bad_version_marks_protocol_error) {
  hello_fixture f;
  fixture_init(&f);

  u8 hs[] = {UNSUPPORTED_SOCKS_VERSION, ONE_METHOD, S5A_NONE};
  fixture_send(&f, hs, N(hs));
  sh_hello_read(&f.key);

  ck_assert_int_eq(f.session.access.end_cause, SES_END_PROTOCOL_ERROR);

  fixture_destroy(&f);
}
END_TEST

START_TEST(test_read_eof_marks_client_closed) {
  hello_fixture f;
  fixture_init(&f);

  assert(shutdown(f.peer_fd, SHUT_WR) == 0);
  sh_hello_read(&f.key);

  ck_assert_int_eq(f.session.access.end_cause, SES_END_CLIENT_CLOSED);

  fixture_destroy(&f);
}
END_TEST

/* -- Suite ----------------------------------------------------------------- */

Suite *suite() {
  Suite *s = suite_create("server_state_hello");
  TCase *tc = tcase_create("state_hello");

  tcase_add_test(tc, test_parse_valid_handshake);
  tcase_add_test(tc, test_parse_bad_version);
  tcase_add_test(tc, test_parse_zero_methods);
  tcase_add_test(tc, test_parse_partial_methods);
  tcase_add_test(tc, test_parse_max_methods);
  tcase_add_test(tc, test_next_state);
  tcase_add_test(tc, test_read_valid_handshake);
  tcase_add_test(tc, test_read_partial_then_complete);
  tcase_add_test(tc, test_read_partial_methods);
  tcase_add_test(tc, test_read_bad_version);
  tcase_add_test(tc, test_read_zero_methods);
  tcase_add_test(tc, test_read_eof);
  tcase_add_test(tc, test_read_eof_marks_client_closed);
  tcase_add_test(tc, test_read_bad_version_marks_protocol_error);
  suite_add_tcase(s, tc);

  return s;
}

int main() {
  SRunner *sr = srunner_create(suite());
  int number_failed;

  srunner_run_all(sr, CK_NORMAL);
  number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
