#include <check.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <server/config_startup.h>

// Inspect the actual listener descriptor; other server/shared sources are
// linked separately so state-handler internals remain in their own modules.
#include "../socks.c"

static char test_path[4096];
static fd_selector test_selector;
static socks_server *test_server;
static int held_fd, client_fd;
static bool auth_ready, selector_ready;
static unsigned state_departures;

static void fixture_init(void) {
  test_selector = NULL;
  test_server = NULL;
  held_fd = client_fd = -1;
  auth_ready = selector_ready = false;
  state_departures = 0;
  const char *directory = getenv("TEMP");
  if (!directory) directory = "/tmp";
  int n = snprintf(
    test_path,
    sizeof(test_path),
    "%s/server-config-XXXXXX",
    directory
  );
  ck_assert_int_gt(n, 0);
  ck_assert_uint_lt((usize) n, sizeof(test_path));
  int fd = mkstemp(test_path);
  ck_assert_int_ge(fd, 0);
  ck_assert_int_eq(close(fd), 0);
}

static void fixture_destroy(void) {
  if (client_fd >= 0) close(client_fd);
  if (test_server) socks_shutdown(test_server);
  if (test_selector) selector_destroy(test_selector);
  if (selector_ready) selector_close();
  if (held_fd >= 0) close(held_fd);
  if (auth_ready) auth_shutdown();
  unlink(test_path);
}

static config_startup_status initialize_services(
  const config_startup_options *options,
  config_startup_error *error
) {
  config_startup_status status = config_startup_initialize(options, error);
  if (status == CONFIG_STARTUP_SUCCESS) auth_ready = true;
  return status;
}

static void initialize_selector(void) {
  struct selector_init init = {
    .signal = SIGUSR1,
    .select_timeout = {.tv_sec = 0, .tv_nsec = 1000000},
  };
  ck_assert_int_eq(selector_init(&init), SELECTOR_SUCCESS);
  selector_ready = true;
  test_selector = selector_new(FD_SETSIZE);
  ck_assert_ptr_nonnull(test_selector);
}

static void write_file(const char *text) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_int_ge(fputs(text, file), 0);
  ck_assert_int_eq(fclose(file), 0);
}

static u16 available_port(int family, bool keep_bound) {
  int fd = socket(family, SOCK_STREAM, 0);
  ck_assert_int_ge(fd, 0);
  struct sockaddr_storage address = {0};
  socklen_t length;
  if (family == AF_INET) {
    struct sockaddr_in *ipv4 = (struct sockaddr_in *) &address;
    ipv4->sin_family = AF_INET;
    ipv4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    length = sizeof(*ipv4);
  } else {
    struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *) &address;
    ipv6->sin6_family = AF_INET6;
    ipv6->sin6_addr = in6addr_loopback;
    length = sizeof(*ipv6);
  }
  ck_assert_int_eq(bind(fd, (struct sockaddr *) &address, length), 0);
  ck_assert_int_eq(getsockname(fd, (struct sockaddr *) &address, &length), 0);
  u16 port = family == AF_INET
               ? ntohs(((struct sockaddr_in *) &address)->sin_port)
               : ntohs(((struct sockaddr_in6 *) &address)->sin6_port);
  if (keep_bound)
    held_fd = fd;
  else
    ck_assert_int_eq(close(fd), 0);
  return port;
}

static void initialize_endpoint(const char *address, u16 port) {
  config_startup_options options = {
    .overrides = {
      .fields = CONFIG_OVERRIDE_SOCKS_ADDRESS | CONFIG_OVERRIDE_SOCKS_PORT,
      .values.socks_port = port,
    },
  };
  strcpy(options.overrides.values.socks_address, address);
  ck_assert_int_eq(initialize_services(&options, NULL), CONFIG_STARTUP_SUCCESS);
  initialize_selector();
}

static void check_listener_and_connect(int family, const char *ip, u16 port) {
  struct sockaddr_storage address = {0};
  socklen_t length = sizeof(address);
  ck_assert_int_eq(
    getsockname(test_server->passive_fd, (struct sockaddr *) &address, &length),
    0
  );
  ck_assert_int_eq(address.ss_family, family);
  if (family == AF_INET) {
    struct sockaddr_in *ipv4 = (struct sockaddr_in *) &address;
    struct in_addr expected;
    ck_assert_uint_eq(length, sizeof(*ipv4));
    ck_assert_int_eq(inet_pton(AF_INET, ip, &expected), 1);
    ck_assert_mem_eq(&ipv4->sin_addr, &expected, sizeof(expected));
    ck_assert_uint_eq(ntohs(ipv4->sin_port), port);
    if (ipv4->sin_addr.s_addr == htonl(INADDR_ANY)) {
      ipv4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
  } else {
    struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *) &address;
    struct in6_addr expected;
    ck_assert_uint_eq(length, sizeof(*ipv6));
    ck_assert_int_eq(inet_pton(AF_INET6, ip, &expected), 1);
    ck_assert_mem_eq(&ipv6->sin6_addr, &expected, sizeof(expected));
    ck_assert_uint_eq(ntohs(ipv6->sin6_port), port);
  }
  int flags = fcntl(test_server->passive_fd, F_GETFL);
  ck_assert_int_ge(flags, 0);
  ck_assert(flags & O_NONBLOCK);
  // Connecting checks the live kernel listener without advancing this branch's
  // still-incomplete SOCKS request/relay state machine.
  client_fd = socket(family, SOCK_STREAM, 0);
  ck_assert_int_ge(client_fd, 0);
  ck_assert_int_eq(connect(client_fd, (struct sockaddr *) &address, length), 0);
}

START_TEST(test_initialization_has_no_test_credentials) {
  config_startup_options options = {0};
  ck_assert_int_eq(initialize_services(&options, NULL), CONFIG_STARTUP_SUCCESS);
  server_config actual = config_get();
  server_config defaults = config_defaults();
  ck_assert_str_eq(actual.socks_address, defaults.socks_address);
  ck_assert_uint_eq(actual.socks_port, defaults.socks_port);
  ck_assert_uint_eq(actual.admin_port, defaults.admin_port);
  ck_assert_int_eq(
    auth_authenticate("username", "password"),
    AUTH_USER_NOT_FOUND
  );
  auth_users_snapshot users = config_get_users();
  ck_assert_uint_eq(users.count, 0);
  config_free_users_snapshot(&users);
}
END_TEST

START_TEST(
  test_file_configuration_and_cli_users_are_published_before_listening
) {
  u16 port = available_port(AF_INET, false);
  char file[1024];
  snprintf(
    file,
    sizeof(file),
    "socks_address=127.0.0.1\nsocks_port=%u\n"
    "admin_address=::1\nadmin_port=8088\n"
    "relay_buffer_size=16384\n"
    "user=alice:file-pass\nuser=bob:file-b\n",
    (unsigned) port
  );
  write_file(file);
  auth_user cli = {.username = "alice", .password = "cli-pass"};
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {
      .fields = CONFIG_OVERRIDE_ADMIN_PORT,
      .values.admin_port = 8089,
      .users = &cli,
      .user_count = 1,
    },
  };
  ck_assert_int_eq(initialize_services(&options, NULL), CONFIG_STARTUP_SUCCESS);
  ck_assert_int_eq(auth_authenticate("alice", "cli-pass"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("alice", "file-pass"),
    AUTH_PASSWD_INCORRECT
  );
  ck_assert_int_eq(auth_authenticate("bob", "file-b"), AUTH_SUCCESS);
  ck_assert_int_eq(
    auth_authenticate("username", "password"),
    AUTH_USER_NOT_FOUND
  );
  server_config settings = config_get();
  ck_assert_str_eq(settings.admin_address, "::1");
  ck_assert_uint_eq(settings.admin_port, 8089);
  ck_assert_uint_eq(settings.relay_buffer_size, 16384);
  strcpy(cli.password, "changed");
  ck_assert_int_eq(auth_authenticate("alice", "cli-pass"), AUTH_SUCCESS);

  initialize_selector();
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  check_listener_and_connect(AF_INET, "127.0.0.1", port);
  config_finish_startup();
  settings.socks_port = port == UINT16_MAX ? port - 1u : port + 1u;
  ck_assert_int_eq(config_update(&settings), CONFIG_STARTUP_ONLY);
}
END_TEST

START_TEST(test_ipv6_configured_listener) {
  u16 port = available_port(AF_INET6, false);
  initialize_endpoint("::1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  check_listener_and_connect(AF_INET6, "::1", port);
}
END_TEST

START_TEST(test_ipv4_wildcard_listener) {
  u16 port = available_port(AF_INET, false);
  initialize_endpoint("0.0.0.0", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  check_listener_and_connect(AF_INET, "0.0.0.0", port);
}
END_TEST

START_TEST(test_invalid_startup_preserves_services_and_endpoint_lock) {
  config_startup_options initial = {0};
  ck_assert_int_eq(initialize_services(&initial, NULL), CONFIG_STARTUP_SUCCESS);
  ck_assert_int_eq(config_add_user("live", "unchanged"), AUTH_SUCCESS);
  server_config settings = config_get();
  settings.relay_timeout_seconds = 500;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  config_finish_startup();
  write_file("user=pending:secret\nsocks_port=0\n");
  config_startup_options options = {.file_path = test_path};
  config_startup_error error;
  ck_assert_int_eq(
    initialize_services(&options, &error),
    CONFIG_STARTUP_FILE_ERROR
  );
  ck_assert_int_eq(error.file_status, CONFIG_FILE_INVALID_VALUE);
  ck_assert_uint_eq(error.file_error.line, 2);
  ck_assert_int_eq(auth_authenticate("live", "unchanged"), AUTH_SUCCESS);
  ck_assert_int_eq(auth_authenticate("pending", "secret"), AUTH_USER_NOT_FOUND);
  server_config after = config_get();
  ck_assert_uint_eq(after.relay_timeout_seconds, 500);
  settings.socks_port++;
  ck_assert_int_eq(config_update(&settings), CONFIG_STARTUP_ONLY);
  ck_assert_ptr_null(test_selector);
  ck_assert_ptr_null(test_server);
}
END_TEST

START_TEST(test_missing_file_does_not_initialize_services) {
  ck_assert_int_eq(unlink(test_path), 0);
  config_startup_options options = {.file_path = test_path};
  config_startup_error error;
  ck_assert_int_eq(
    initialize_services(&options, &error),
    CONFIG_STARTUP_FILE_ERROR
  );
  ck_assert_int_eq(error.file_error.system_errno, ENOENT);
  ck_assert(!auth_ready);
  ck_assert_ptr_null(test_selector);
  ck_assert_ptr_null(test_server);
}
END_TEST

START_TEST(test_null_selector_does_not_open_a_listener) {
  config_startup_options options = {0};
  ck_assert_int_eq(initialize_services(&options, NULL), CONFIG_STARTUP_SUCCESS);
  int before = dup(STDERR_FILENO);
  ck_assert_int_ge(before, 0);
  ck_assert_int_eq(close(before), 0);
  errno = 0;
  ck_assert_ptr_null(socks_init(NULL));
  ck_assert_int_eq(errno, EINVAL);
  int after = dup(STDERR_FILENO);
  ck_assert_int_eq(after, before);
  ck_assert_int_eq(close(after), 0);
}
END_TEST

START_TEST(test_bind_failure_preserves_errno_and_closes_socket) {
  u16 port = available_port(AF_INET, true);
  initialize_endpoint("127.0.0.1", port);
  int before = dup(STDERR_FILENO);
  ck_assert_int_ge(before, 0);
  ck_assert_int_eq(close(before), 0);
  errno = 0;
  ck_assert_ptr_null(socks_init(test_selector));
  ck_assert_int_eq(errno, EADDRINUSE);
  int after = dup(STDERR_FILENO);
  ck_assert_int_eq(after, before);
  ck_assert_int_eq(close(after), 0);
  ck_assert_int_eq(close(held_fd), 0);
  held_fd = -1;
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  check_listener_and_connect(AF_INET, "127.0.0.1", port);
}
END_TEST

START_TEST(test_registration_failure_does_not_leave_a_listener) {
  u16 port = available_port(AF_INET, false);
  initialize_endpoint("127.0.0.1", port);
  static const fd_handler unused_handler = {0};
  int placeholder = socket(AF_INET, SOCK_STREAM, 0);
  ck_assert_int_ge(placeholder, 0);
  ck_assert_int_eq(
    selector_register(
      test_selector,
      placeholder,
      &unused_handler,
      OP_NOOP,
      NULL
    ),
    SELECTOR_SUCCESS
  );
  ck_assert_int_eq(close(placeholder), 0);
  // The next socket reuses this descriptor; its stale registration forces
  // selector_register to reject it after bind/listen have succeeded.
  test_server = socks_init(test_selector);
  ck_assert_ptr_null(test_server);
  ck_assert_int_eq(errno, EBUSY);
  ck_assert_int_eq(fcntl(placeholder, F_GETFD), -1);
  ck_assert_int_eq(errno, EBADF);
  ck_assert_int_eq(
    selector_unregister_fd(test_selector, placeholder),
    SELECTOR_SUCCESS
  );
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
}
END_TEST

START_TEST(test_shutdown_unregisters_and_closes_listener) {
  u16 port = available_port(AF_INET, false);
  initialize_endpoint("127.0.0.1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  int fd = test_server->passive_fd;
  socks_shutdown(test_server);
  test_server = NULL;
  ck_assert_int_eq(fcntl(fd, F_GETFD), -1);
  ck_assert_int_eq(errno, EBADF);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  socks_shutdown(NULL);
}
END_TEST

static void check_hello_departure(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  // State cleanup must run while its session and buffers are still alive.
  ck_assert_ptr_nonnull(session->state_data.hello);
  ck_assert_ptr_nonnull(session->hs_in.data);
  ck_assert_ptr_nonnull(session->hs_out.data);
  ck_assert_ptr_nonnull(session->c2r.data);
  ck_assert_ptr_nonnull(session->r2c.data);
  ck_assert_uint_eq(buffer_read(&session->hs_in), 0x5a);
  sh_hello_end(state, key);
  ck_assert_ptr_null(session->state_data.hello);
  state_departures++;
}

START_TEST(test_session_cleanup_finishes_state_before_releasing_buffers) {
  config_startup_options options = {0};
  ck_assert_int_eq(initialize_services(&options, NULL), CONFIG_STARTUP_SUCCESS);
  initialize_selector();
  int pair[2];
  ck_assert_int_eq(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
  client_fd = pair[1];
  socks_session *session = new(socks_session);
  *session = (socks_session){.client_fd = pair[0], .remote_fd = -1};
  socks_session_init_buffers(session);
  socks_session_init_relay_buffers(session);
  static const state_def active_hello = {
    .state = ST_HELLO,
    .on_departure = check_hello_departure,
  };
  session->stm.current = &active_hello;
  selector_key key = {.s = test_selector, .fd = pair[0], .data = session};
  ck_assert_int_eq(
    selector_register(
      test_selector,
      key.fd,
      &session_handler,
      OP_READ,
      session
    ),
    SELECTOR_SUCCESS
  );
  sh_hello_begin(ST_HELLO, &key);
  buffer_write(&session->hs_in, 0x5a);

  // Exercise both normal termination and selector-driven shutdown. This tests
  // close handling without entering the branch's unfinished request states.
  if (_i == 0) {
    session_finish(&key);
  } else {
    selector_destroy(test_selector);
    test_selector = NULL;
  }
  ck_assert_uint_eq(state_departures, 1);
  ck_assert_int_eq(fcntl(pair[0], F_GETFD), -1);
  ck_assert_int_eq(errno, EBADF);
  u8 byte;
  ck_assert_int_eq(read(client_fd, &byte, 1), 0);
}
END_TEST

static Suite *server_config_suite(void) {
  Suite *s = suite_create("server_config_integration");
  TCase *tc = tcase_create("configured_startup");
  tcase_add_checked_fixture(tc, fixture_init, fixture_destroy);
  tcase_add_test(tc, test_initialization_has_no_test_credentials);
  tcase_add_test(
    tc,
    test_file_configuration_and_cli_users_are_published_before_listening
  );
  tcase_add_test(tc, test_ipv6_configured_listener);
  tcase_add_test(tc, test_ipv4_wildcard_listener);
  tcase_add_test(tc, test_invalid_startup_preserves_services_and_endpoint_lock);
  tcase_add_test(tc, test_missing_file_does_not_initialize_services);
  tcase_add_test(tc, test_null_selector_does_not_open_a_listener);
  tcase_add_test(tc, test_bind_failure_preserves_errno_and_closes_socket);
  tcase_add_test(tc, test_registration_failure_does_not_leave_a_listener);
  tcase_add_test(tc, test_shutdown_unregisters_and_closes_listener);
  tcase_add_loop_test(
    tc,
    test_session_cleanup_finishes_state_before_releasing_buffers,
    0,
    2
  );
  suite_add_tcase(s, tc);
  return s;
}

int main(void) {
  SRunner *sr = srunner_create(server_config_suite());
  srunner_run_all(sr, CK_NORMAL);
  int failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
