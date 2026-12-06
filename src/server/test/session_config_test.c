#include <check.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <server/session_buffers.h>
#include <server/state_auth.h>
#include <server/state_auth_reply.h>
#include <server/state_hello.h>
#include <server/state_hello_reply.h>

static socks_session first, second;
static int sockets[2];

static void fixture_init(void) {
  first = second = (socks_session){.client_fd = -1, .remote_fd = -1};
  sockets[0] = sockets[1] = -1;
  config_init();
  auth_init();
}

static void fixture_destroy(void) {
  socks_session_free_buffers(&first);
  socks_session_free_buffers(&second);
  if (sockets[0] >= 0) close(sockets[0]);
  if (sockets[1] >= 0) close(sockets[1]);
  auth_shutdown();
}

static void check_capacity(const buffer *b, usize size) {
  ck_assert_ptr_nonnull(b->data);
  ck_assert_uint_eq((usize) (b->limit - b->data), size);
}

static void check_cleared(const buffer *b) {
  ck_assert_ptr_null(b->data);
  ck_assert_ptr_null(b->limit);
  ck_assert_ptr_null(b->read);
  ck_assert_ptr_null(b->write);
}

static void check_queued(buffer *b, const char *expected) {
  usize count;
  u8 *data = buffer_read_ptr(b, &count);
  ck_assert_uint_eq(count, strlen(expected));
  ck_assert_mem_eq(data, expected, count);
}

static void queue_bytes(buffer *b, const char *text) {
  usize count;
  u8 *data = buffer_write_ptr(b, &count);
  usize length = strlen(text);
  ck_assert_uint_ge(count, length);
  memcpy(data, text, length);
  buffer_write_adv(b, length);
}

static selector_key session_key(void) {
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), 0);
  ck_assert_int_eq(selector_fd_set_nio(sockets[0]), 0);
  ck_assert_int_eq(selector_fd_set_nio(sockets[1]), 0);
  first.client_fd = sockets[0];
  return (selector_key){.fd = sockets[0], .data = &first};
}

static void send_bytes(const u8 *bytes, usize length) {
  ck_assert_int_eq(write(sockets[1], bytes, length), (isize) length);
}

static void check_reply(u8 version, u8 status) {
  u8 bytes[2];
  ck_assert_int_eq(read(sockets[1], bytes, sizeof bytes), sizeof bytes);
  ck_assert_uint_eq(bytes[0], version);
  ck_assert_uint_eq(bytes[1], status);
}

START_TEST(test_default_handshake_buffers_and_deferred_relay) {
  socks_session_init_buffers(&first);
  check_capacity(&first.hs_in, CONFIG_DEFAULT_HANDSHAKE_BUFFER_SIZE);
  check_capacity(&first.hs_out, CONFIG_DEFAULT_HANDSHAKE_BUFFER_SIZE);
  ck_assert_ptr_ne(first.hs_in.data, first.hs_out.data);
  ck_assert(!buffer_can_read(&first.hs_in));
  ck_assert(!buffer_can_read(&first.hs_out));
  check_cleared(&first.c2r);
  check_cleared(&first.r2c);
  ck_assert_uint_eq(
    first.config.relay_buffer_size,
    CONFIG_DEFAULT_RELAY_BUFFER_SIZE
  );
}
END_TEST

START_TEST(test_valid_buffer_size_boundaries) {
  usize size = _i == 0 ? CONFIG_MIN_BUFFER_SIZE : CONFIG_MAX_BUFFER_SIZE;
  server_config settings = config_get();
  settings.handshake_buffer_size = size;
  settings.relay_buffer_size = size;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);

  socks_session_init_buffers(&first);
  socks_session_init_relay_buffers(&first);
  check_capacity(&first.hs_in, size);
  check_capacity(&first.hs_out, size);
  check_capacity(&first.c2r, size);
  check_capacity(&first.r2c, size);
  // All four buffers must have independent storage, including at the limits.
  queue_bytes(&first.hs_in, "input");
  queue_bytes(&first.hs_out, "output");
  queue_bytes(&first.c2r, "client");
  queue_bytes(&first.r2c, "remote");
  check_queued(&first.hs_in, "input");
  check_queued(&first.hs_out, "output");
  check_queued(&first.c2r, "client");
  check_queued(&first.r2c, "remote");
}
END_TEST

START_TEST(test_runtime_updates_only_change_new_session_settings) {
  server_config settings = config_get();
  settings.handshake_buffer_size = 1024;
  settings.relay_buffer_size = 4096;
  settings.handshake_timeout_seconds = 10;
  settings.connect_timeout_seconds = 20;
  settings.relay_timeout_seconds = 40;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  config_finish_startup();
  socks_session_init_buffers(&first);
  u8 *input = first.hs_in.data, *output = first.hs_out.data;
  queue_bytes(&first.hs_in, "pending input");
  queue_bytes(&first.hs_out, "pending output");

  settings.handshake_buffer_size = 2048;
  settings.relay_buffer_size = 16384;
  settings.handshake_timeout_seconds = 15;
  settings.connect_timeout_seconds = 25;
  settings.relay_timeout_seconds = 45;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  socks_session_init_buffers(&second);

  ck_assert_ptr_eq(first.hs_in.data, input);
  ck_assert_ptr_eq(first.hs_out.data, output);
  check_capacity(&first.hs_in, 1024);
  check_capacity(&first.hs_out, 1024);
  check_queued(&first.hs_in, "pending input");
  check_queued(&first.hs_out, "pending output");
  ck_assert_uint_eq(first.config.relay_buffer_size, 4096);
  ck_assert_uint_eq(first.config.handshake_timeout_seconds, 10);
  ck_assert_uint_eq(first.config.connect_timeout_seconds, 20);
  ck_assert_uint_eq(first.config.relay_timeout_seconds, 40);
  check_capacity(&second.hs_in, 2048);
  check_capacity(&second.hs_out, 2048);
  ck_assert_uint_eq(second.config.relay_buffer_size, 16384);
  ck_assert_uint_eq(second.config.handshake_timeout_seconds, 15);
  ck_assert_uint_eq(second.config.connect_timeout_seconds, 25);
  ck_assert_uint_eq(second.config.relay_timeout_seconds, 45);
}
END_TEST

START_TEST(test_deferred_relay_uses_original_size_and_preserves_queued_data) {
  server_config settings = config_get();
  settings.relay_buffer_size = 1024;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  socks_session_init_buffers(&first);

  settings.relay_buffer_size = 32768;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  socks_session_init_buffers(&second);
  socks_session_init_relay_buffers(&first);
  socks_session_init_relay_buffers(&second);
  check_capacity(&first.c2r, 1024);
  check_capacity(&first.r2c, 1024);
  check_capacity(&second.c2r, 32768);
  check_capacity(&second.r2c, 32768);

  queue_bytes(&first.c2r, "abc");
  queue_bytes(&first.r2c, "reply");
  buffer_read_adv(&first.c2r, 1);
  u8 *client = first.c2r.data, *remote = first.r2c.data;
  socks_session_init_relay_buffers(&first);
  ck_assert_ptr_eq(first.c2r.data, client);
  ck_assert_ptr_eq(first.r2c.data, remote);
  check_queued(&first.c2r, "bc");
  check_queued(&first.r2c, "reply");
}
END_TEST

START_TEST(test_configured_buffers_are_reused_through_authentication) {
  server_config settings = config_get();
  settings.handshake_buffer_size = 2048;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  socks_session_init_buffers(&first);
  u8 *input = first.hs_in.data, *output = first.hs_out.data;
  selector_key key = session_key();

  const u8 hello[] = {SOCKS_VER, 1, S5A_USER_PASS};
  sh_hello_begin(ST_HELLO, &key);
  send_bytes(hello, sizeof hello);
  ck_assert_int_eq(sh_hello_read(&key), ST_HELLO_REPLY);
  sh_hello_end(ST_HELLO, &key);
  ck_assert_ptr_null(first.state_data.hello);
  sh_hello_reply_begin(ST_HELLO_REPLY, &key);
  ck_assert_int_eq(sh_hello_reply_write(&key), ST_AUTH);
  check_reply(SOCKS_VER, S5A_USER_PASS);
  sh_hello_reply_end(ST_HELLO_REPLY, &key);

  ck_assert_int_eq(config_add_user("alice", "secret"), AUTH_SUCCESS);
  const u8 auth[] =
    {AUTH_VER, 5, 'a', 'l', 'i', 'c', 'e', 6, 's', 'e', 'c', 'r', 'e', 't'};
  sh_auth_begin(ST_AUTH, &key);
  send_bytes(auth, sizeof auth);
  ck_assert_int_eq(sh_auth_read(&key), ST_AUTH_REPLY);
  ck_assert(first.authenticated);
  sh_auth_end(ST_AUTH, &key);
  ck_assert_ptr_null(first.state_data.auth);
  sh_auth_reply_begin(ST_AUTH_REPLY, &key);
  ck_assert_int_eq(sh_auth_reply_write(&key), ST_REQUEST);
  check_reply(AUTH_VER, 0);
  sh_auth_reply_end(ST_AUTH_REPLY, &key);

  ck_assert_ptr_eq(first.hs_in.data, input);
  ck_assert_ptr_eq(first.hs_out.data, output);
  check_capacity(&first.hs_in, 2048);
  check_capacity(&first.hs_out, 2048);
  ck_assert(!buffer_can_read(&first.hs_out));
}
END_TEST

START_TEST(test_maximum_credentials_stream_through_minimum_buffer) {
  server_config settings = config_get();
  settings.handshake_buffer_size = CONFIG_MIN_BUFFER_SIZE;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  socks_session_init_buffers(&first);
  selector_key key = session_key();

  char username[256], password[256];
  memset(username, 'u', 255);
  memset(password, 'p', 255);
  username[255] = password[255] = '\0';
  ck_assert_int_eq(config_add_user(username, password), AUTH_SUCCESS);
  u8 request[513] = {AUTH_VER, 255};
  memcpy(request + 2, username, 255);
  request[257] = 255;
  memcpy(request + 258, password, 255);
  sh_auth_begin(ST_AUTH, &key);
  // The 513-byte request exceeds the configured 512-byte buffer. Deliver a
  // complete first chunk, then the last byte on the next read event.
  send_bytes(request, 512);
  ck_assert_int_eq(sh_auth_read(&key), ST_AUTH);
  send_bytes(request + 512, 1);
  ck_assert_int_eq(sh_auth_read(&key), ST_AUTH_REPLY);
  ck_assert(first.authenticated);
  sh_auth_end(ST_AUTH, &key);
}
END_TEST

START_TEST(test_cleanup_before_or_after_relay_is_repeatable) {
  socks_session_init_buffers(&first);
  queue_bytes(&first.hs_in, "input");
  queue_bytes(&first.hs_out, "output");
  if (_i) {
    socks_session_init_relay_buffers(&first);
    queue_bytes(&first.c2r, "pending client");
    queue_bytes(&first.r2c, "pending remote");
  }
  socks_session_free_buffers(&first);
  check_cleared(&first.hs_in);
  check_cleared(&first.hs_out);
  check_cleared(&first.c2r);
  check_cleared(&first.r2c);
  socks_session_free_buffers(&first);
}
END_TEST

int main(void) {
  Suite *suite = suite_create("server_session_config");
  TCase *tc = tcase_create("session_buffers");
  tcase_add_checked_fixture(tc, fixture_init, fixture_destroy);
  tcase_add_test(tc, test_default_handshake_buffers_and_deferred_relay);
  tcase_add_loop_test(tc, test_valid_buffer_size_boundaries, 0, 2);
  tcase_add_test(tc, test_runtime_updates_only_change_new_session_settings);
  tcase_add_test(
    tc,
    test_deferred_relay_uses_original_size_and_preserves_queued_data
  );
  tcase_add_test(tc, test_configured_buffers_are_reused_through_authentication);
  tcase_add_test(tc, test_maximum_credentials_stream_through_minimum_buffer);
  tcase_add_loop_test(
    tc,
    test_cleanup_before_or_after_relay_is_repeatable,
    0,
    2
  );
  suite_add_tcase(suite, tc);
  SRunner *runner = srunner_create(suite);
  srunner_run_all(runner, CK_NORMAL);
  int failed = srunner_ntests_failed(runner);
  srunner_free(runner);
  return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
