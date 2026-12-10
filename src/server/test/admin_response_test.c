#include <arpa/inet.h>
#include <assert.h>
#include <check.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

// Include the implementation, since the generic server test rule only links
// shared sources.
#include "../admin_response.c"
#include "server/admin.h"
#include "server/admin_response.h"

// Normally defined alongside the admin server in admin.c.
const u8 admin_magic[ADMIN_MAGIC_LEN] = {'A', 'B', 'F', 'R'};

#define HEADER_SIZE 6 // Method + Status + DLEN

/* -- Helpers --------------------------------------------------------------- */

typedef struct {
  admin_session session;
  selector_key key;
  i32 peer_fd;
} admin_fixture;

static void fixture_init(admin_fixture *f, usize out_size) {
  i32 sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  assert(
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0
  );

  memset(&f->session, 0, sizeof f->session);
  f->session.client_fd = sv[0];
  f->session.request_status = AR_SUCCESS;
  f->key = (selector_key){.fd = sv[0], .data = &f->session};
  f->peer_fd = sv[1];

  buffer_inita(&f->session.in, 512);
  buffer_inita(&f->session.out, out_size);
}

static void fixture_destroy(admin_fixture *f) {
  free(f->session.in.data);
  free(f->session.out.data);
  close(f->key.fd);
  close(f->peer_fd);
}

static void fixture_recv_exact(admin_fixture *f, u8 *bytes, usize n) {
  usize read = 0;
  while (read < n) {
    isize got = recv(f->peer_fd, bytes + read, n - read, 0);
    ck_assert_int_gt(got, 0);
    read += (usize) got;
  }
}

static admin_state fixture_write_until_done(admin_fixture *f) {
  admin_state state;
  do { state = ash_response_write(&f->key); } while (state == AS_RESPONSE);
  return state;
}

static void
_expect_header(admin_fixture *f, u8 method, admin_status status, usize dlen) {
  u8 header[HEADER_SIZE];
  fixture_recv_exact(f, header, sizeof header);
  ck_assert_uint_eq(header[0], method);
  ck_assert_uint_eq(header[1], (u8) status);

  u32 dlen_net;
  memcpy(&dlen_net, header + 2, sizeof dlen_net);
  ck_assert_uint_eq(ntohl(dlen_net), dlen);
}

/* -- Tests ----------------------------------------------------------------- */

START_TEST(test_small_response) {
  admin_fixture f;
  fixture_init(&f, 512);

  const u8 data[] = {0xDE, 0xAD, 0xBE, 0xEF};
  f.session.request_method = 0x13; // Arbitrary method, only echoed
  f.session.request_status = AR_UNAUTHORIZED;
  f.session.response_dlen = sizeof data;
  f.session.response_data.data = malloc(sizeof data);
  ck_assert_ptr_nonnull(f.session.response_data.data);
  memcpy(f.session.response_data.data, data, sizeof data);

  ash_response_begin(0, &f.key);
  ck_assert_int_eq(fixture_write_until_done(&f), AS_REQUEST);

  _expect_header(&f, 0x13, AR_UNAUTHORIZED, sizeof data);
  u8 received[sizeof data];
  fixture_recv_exact(&f, received, sizeof received);
  ck_assert_mem_eq(received, data, sizeof data);

  ash_response_end(0, &f.key);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_response_larger_than_output_buffer) {
  admin_fixture f;
  fixture_init(&f, 16);

  const usize data_len = 4096;
  f.session.request_method = AM_STATS;
  f.session.request_status = AR_SUCCESS;
  f.session.response_dlen = data_len;
  f.session.response_data.data = malloc(data_len);
  ck_assert_ptr_nonnull(f.session.response_data.data);
  u8 *written = f.session.response_data.data;
  for (usize i = 0; i < data_len; i++) written[i] = (u8) (i % 251);

  ash_response_begin(0, &f.key);
  ck_assert_int_eq(fixture_write_until_done(&f), AS_REQUEST);

  _expect_header(&f, AM_STATS, AR_SUCCESS, data_len);
  u8 *received = malloc(data_len);
  ck_assert_ptr_nonnull(received);
  fixture_recv_exact(&f, received, data_len);
  for (usize i = 0; i < data_len; i++) {
    ck_assert_uint_eq(received[i], (u8) (i % 251));
  }
  free(received);

  ash_response_end(0, &f.key);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_empty_response) {
  admin_fixture f;
  fixture_init(&f, 512);

  f.session.request_method = AM_LOGS;
  f.session.request_status = AR_SUCCESS;
  f.session.response_dlen = 0;
  f.session.response_data.data = NULL;

  ash_response_begin(0, &f.key);
  ck_assert_int_eq(fixture_write_until_done(&f), AS_REQUEST);

  _expect_header(&f, AM_LOGS, AR_SUCCESS, 0);

  ash_response_end(0, &f.key);
  fixture_destroy(&f);
}
END_TEST

START_TEST(test_servfail_response_closes) {
  admin_fixture f;
  fixture_init(&f, 512);

  f.session.request_method = AM_SET_CONFIG;
  f.session.request_status = AR_SERVFAIL;
  f.session.response_dlen = 0;
  f.session.response_data.data = NULL;

  ash_response_begin(0, &f.key);
  ck_assert_int_eq(fixture_write_until_done(&f), AS_ERROR);

  _expect_header(&f, AM_SET_CONFIG, AR_SERVFAIL, 0);

  ash_response_end(0, &f.key);
  fixture_destroy(&f);
}
END_TEST

static Suite *_admin_response_suite() {
  Suite *s = suite_create("server_admin_response");
  TCase *tc = tcase_create("response_states");
  tcase_add_test(tc, test_small_response);
  tcase_add_test(tc, test_response_larger_than_output_buffer);
  tcase_add_test(tc, test_empty_response);
  tcase_add_test(tc, test_servfail_response_closes);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  SRunner *sr = srunner_create(_admin_response_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
