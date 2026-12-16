#include <check.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <server/access_log.h>
#include <server/auth_store.h>
#include <server/config_startup.h>
#include <server/log_store.h>
#include <server/metrics_store.h>
#include <server/socks.h>
#include <shared/time_utils.h>

#include "config_test_utils.h"

#define UNSUPPORTED_AUTH_VERSION (AUTH_VER + 1)
#define ONE_METHOD 0x01
#define HELLO_REPLY_SIZE 2
#define ONE_RECORD 1u
#define FIRST_INDEX 0u

static char test_path[4096];
static fd_selector test_selector;
static socks_server *test_server;
static int held_fd, client_fd;
static bool selector_ready;

static void _fixture_init() {
  test_selector = NULL;
  test_server = NULL;
  held_fd = client_fd = -1;
  selector_ready = false;
  config_init();
  auth_init();
  met_reset();
  _create_temp_file(test_path, sizeof(test_path), "server-config");
}

static void _fixture_destroy() {
  if (client_fd >= 0) close(client_fd);
  if (test_server) socks_shutdown(test_server);
  if (test_selector) selector_destroy(test_selector);
  access_log_shutdown();
  if (selector_ready) selector_close();
  if (held_fd >= 0) close(held_fd);
  auth_shutdown();
  unlink(test_path);
}

static void _initialize_selector() {
  struct selector_init init = {
    .signal = SIGUSR1,
    .select_timeout = {.tv_sec = 0, .tv_nsec = 1000000},
  };
  ck_assert_int_eq(selector_init(&init), SELECTOR_SUCCESS);
  selector_ready = true;
  test_selector = selector_new(FD_SETSIZE);
  ck_assert_ptr_nonnull(test_selector);
}

static void _write_file(const char *text) {
  FILE *file = fopen(test_path, "wb");
  ck_assert_ptr_nonnull(file);
  ck_assert_int_ge(fputs(text, file), 0);
  ck_assert_int_eq(fclose(file), 0);
}

static u16 _available_port(int family, bool keep_bound) {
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

static void _set_logging(bool enabled, const char *path) {
  server_config cfg = config_get();
  cfg.log_enabled = enabled;
  strlcpy(cfg.log_path, path, sizeof cfg.log_path);
  ck_assert_int_eq(config_update(&cfg), CONFIG_SUCCESS);
}

static void _initialize_endpoint(const char *address, u16 port) {
  config_startup_options options = {
    .overrides = {
      .fields = CONFIG_OVERRIDE_SOCKS_ADDRESS | CONFIG_OVERRIDE_SOCKS_PORT,
      .values.socks_port = port,
    },
  };
  strlcpy(
    options.overrides.values.socks_address,
    address,
    sizeof options.overrides.values.socks_address
  );
  ck_assert_int_eq(
    config_startup_initialize(&options, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  _set_logging(false, CONFIG_DEFAULT_LOG_PATH);
  _initialize_selector();
}

static int _try_connect(int family, const char *ip, u16 port) {
  struct sockaddr_storage address = {0};
  socklen_t length;
  if (family == AF_INET) {
    struct sockaddr_in *ipv4 = (struct sockaddr_in *) &address;
    ipv4->sin_family = AF_INET;
    ipv4->sin_port = htons(port);
    ck_assert_int_eq(inet_pton(AF_INET, ip, &ipv4->sin_addr), 1);
    length = sizeof(*ipv4);
  } else {
    struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *) &address;
    ipv6->sin6_family = AF_INET6;
    ipv6->sin6_port = htons(port);
    ck_assert_int_eq(inet_pton(AF_INET6, ip, &ipv6->sin6_addr), 1);
    length = sizeof(*ipv6);
  }

  int fd = socket(family, SOCK_STREAM, 0);
  ck_assert_int_ge(fd, 0);
  if (connect(fd, (struct sockaddr *) &address, length) == 0) return fd;

  int error = errno;
  close(fd);
  errno = error;
  return -1;
}

static void _connect_client(int family, const char *ip, u16 port) {
  // Connecting checks the live kernel listener without advancing this branch's
  // still-incomplete SOCKS request/relay state machine.
  client_fd = _try_connect(family, ip, port);
  ck_assert_int_ge(client_fd, 0);
}

START_TEST(test_initialization_has_no_test_credentials) {
  config_startup_options options = {0};
  ck_assert_int_eq(
    config_startup_initialize(&options, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  server_config actual = config_get();
  server_config defaults = config_defaults();
  ck_assert_str_eq(actual.socks_address, defaults.socks_address);
  ck_assert_uint_eq(actual.socks_port, defaults.socks_port);
  ck_assert_uint_eq(actual.admin_port, defaults.admin_port);
  ck_assert_int_eq(
    auth_authenticate("username", "password", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  auth_users_snapshot users = auth_get_users();
  ck_assert_uint_eq(users.count, 0);
  auth_free_users_snapshot(&users);
}
END_TEST

START_TEST(test_publish_file_and_cli_before_listen) {
  u16 port = _available_port(AF_INET, false);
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
  _write_file(file);
  auth_user cli = {
    .username = "charlie",
    .data = {.password = "cli-pass", .role = ROLE_USER},
  };
  config_startup_options options = {
    .file_path = test_path,
    .overrides = {
      .fields = CONFIG_OVERRIDE_ADMIN_PORT,
      .values.admin_port = 8089,
      .users = &cli,
      .user_count = 1,
    },
  };
  ck_assert_int_eq(
    config_startup_initialize(&options, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("alice", "file-pass", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("bob", "file-b", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("charlie", "cli-pass", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("username", "password", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  server_config settings = config_get();
  ck_assert_str_eq(settings.admin_address, "::1");
  ck_assert_uint_eq(settings.admin_port, 8089);
  ck_assert_uint_eq(settings.relay_buffer_size, 16384);
  strlcpy(cli.data.password, "changed", sizeof cli.data.password);
  ck_assert_int_eq(
    auth_authenticate("charlie", "cli-pass", ROLE_USER, NULL),
    AUTH_SUCCESS
  );

  _initialize_selector();
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
  config_finish_startup();
  settings.socks_port = port == UINT16_MAX ? port - 1u : port + 1u;
  ck_assert_int_eq(config_update(&settings), CONFIG_STARTUP_ONLY);
}
END_TEST

START_TEST(test_ipv6_configured_listener) {
  u16 port = _available_port(AF_INET6, false);
  _initialize_endpoint("::1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET6, "::1", port);
}
END_TEST

START_TEST(test_ipv4_wildcard_listener) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("0.0.0.0", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
}
END_TEST

START_TEST(test_invalid_startup_preserves_services) {
  config_startup_options initial = {0};
  ck_assert_int_eq(
    config_startup_initialize(&initial, NULL),
    CONFIG_STARTUP_SUCCESS
  );
  ck_assert_int_eq(auth_add_user("live", "unchanged", ROLE_USER), AUTH_SUCCESS);
  server_config settings = config_get();
  settings.relay_timeout_seconds = 500;
  ck_assert_int_eq(config_update(&settings), CONFIG_SUCCESS);
  config_finish_startup();
  _write_file("user=pending:secret\nsocks_port=0\n");
  config_startup_options options = {.file_path = test_path};
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_initialize(&options, &error),
    CONFIG_STARTUP_FILE_ERROR
  );
  ck_assert_int_eq(error.file.status, CONFIG_FILE_INVALID_VALUE);
  ck_assert_uint_eq(error.file.details.line, 2);
  ck_assert_int_eq(
    auth_authenticate("live", "unchanged", ROLE_USER, NULL),
    AUTH_SUCCESS
  );
  ck_assert_int_eq(
    auth_authenticate("pending", "secret", ROLE_USER, NULL),
    AUTH_USER_NOT_FOUND
  );
  server_config after = config_get();
  ck_assert_uint_eq(after.relay_timeout_seconds, 500);
  settings.socks_port++;
  ck_assert_int_eq(config_update(&settings), CONFIG_STARTUP_ONLY);
  ck_assert_ptr_null(test_selector);
  ck_assert_ptr_null(test_server);
}
END_TEST

START_TEST(test_missing_file_preserves_services) {
  ck_assert_int_eq(unlink(test_path), 0);
  config_startup_options options = {.file_path = test_path};
  config_startup_error error;
  ck_assert_int_eq(
    config_startup_initialize(&options, &error),
    CONFIG_STARTUP_FILE_ERROR
  );
  ck_assert_int_eq(error.file.details.system_errno, ENOENT);
  server_config actual = config_get();
  server_config defaults = config_defaults();
  _assert_config_eq(&actual, &defaults);
  auth_users_snapshot users = auth_get_users();
  ck_assert_uint_eq(users.count, 0);
  auth_free_users_snapshot(&users);
  ck_assert_ptr_null(test_selector);
  ck_assert_ptr_null(test_server);
}
END_TEST

START_TEST(test_null_selector_does_not_open_a_listener) {
  config_startup_options options = {0};
  ck_assert_int_eq(
    config_startup_initialize(&options, NULL),
    CONFIG_STARTUP_SUCCESS
  );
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

START_TEST(test_bind_failure_cleanup) {
  u16 port = _available_port(AF_INET, true);
  _initialize_endpoint("127.0.0.1", port);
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
  _connect_client(AF_INET, "127.0.0.1", port);
}
END_TEST

START_TEST(test_registration_failure_cleanup) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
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

START_TEST(test_shutdown_closes_active_sessions) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  socks_shutdown(test_server);
  test_server = NULL;
  selector_destroy(test_selector);
  test_selector = NULL;

  u8 byte;
  ck_assert_int_eq(read(client_fd, &byte, 1), 0);
}
END_TEST

START_TEST(test_shutdown_unregisters_and_closes_listener) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  socks_shutdown(test_server);
  test_server = NULL;
  ck_assert_int_eq(_try_connect(AF_INET, "127.0.0.1", port), -1);
  ck_assert_int_eq(errno, ECONNREFUSED);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  socks_shutdown(NULL);
}
END_TEST

START_TEST(test_session_metrics_lifecycle) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  metrics_snapshot snapshot = met_get();
  ck_assert_uint_eq(snapshot.total_sessions, 1);
  ck_assert_uint_eq(snapshot.current_sessions, 1);
  ck_assert_uint_eq(snapshot.max_sessions, 1);

  close(client_fd);
  client_fd = -1;
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  snapshot = met_get();
  ck_assert_uint_eq(snapshot.total_sessions, 1);
  ck_assert_uint_eq(snapshot.current_sessions, 0);
  ck_assert_uint_eq(snapshot.max_sessions, 1);
  ck_assert_uint_eq(snapshot.aborted_sessions, 1);

  socks_shutdown(test_server);
  test_server = NULL;
  selector_destroy(test_selector);
  test_selector = NULL;
}
END_TEST

static void _log_to_temp_file(char *path, usize capacity) {
  _create_temp_file(path, capacity, "server-access-log");
  _set_logging(true, path);
  ck_assert_int_eq(access_log_init(), LOG_STORE_OK);
}

static log_record _read_only_record(const char *path) {
  access_log_shutdown();
  log_store *store = log_store_open(path, NULL);
  ck_assert_ptr_nonnull(store);
  ck_assert_uint_eq(log_store_record_count(store), ONE_RECORD);
  log_record rec;
  ck_assert_int_eq(log_store_read(store, FIRST_INDEX, &rec), LOG_STORE_OK);
  log_store_close(store);
  return rec;
}

START_TEST(test_session_close_is_logged_with_reason_and_last_state) {
  char log_path[sizeof test_path];
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  _log_to_temp_file(log_path, sizeof log_path);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  const u8 hello[] = {SOCKS_VER, ONE_METHOD, S5A_USER_PASS};
  ck_assert_int_eq(write(client_fd, hello, sizeof hello), sizeof hello);
  u8 hello_reply[HELLO_REPLY_SIZE];
  while (recv(client_fd, hello_reply, sizeof hello_reply, MSG_DONTWAIT) <= 0)
    ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  const u8 bad_auth[] = {UNSUPPORTED_AUTH_VERSION};
  ck_assert_int_eq(
    write(client_fd, bad_auth, sizeof bad_auth),
    sizeof bad_auth
  );
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  log_record rec = _read_only_record(log_path);
  ck_assert_uint_eq(rec.header.type, LOG_TYPE_CLOSE);
  ck_assert_uint_eq(rec.close.reason, LOG_CLOSE_PROTOCOL_ERROR);
  ck_assert_uint_eq(rec.close.last_state, ST_AUTH);
  unlink(log_path);
}
END_TEST

START_TEST(test_sessions_closed_on_shutdown_are_logged_as_shutdown) {
  char log_path[sizeof test_path];
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  _log_to_temp_file(log_path, sizeof log_path);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  socks_shutdown(test_server);
  test_server = NULL;
  selector_destroy(test_selector);
  test_selector = NULL;

  log_record rec = _read_only_record(log_path);
  ck_assert_uint_eq(rec.close.reason, LOG_CLOSE_SERVER_SHUTDOWN);
  unlink(log_path);
}
END_TEST

START_TEST(test_killed_session_is_logged_as_killed_by_admin) {
  char log_path[sizeof test_path];
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  _log_to_temp_file(log_path, sizeof log_path);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  u64 session_id =
    socks_session_at(test_server, FIRST_INDEX)->access.session_id;
  ck_assert(socks_session_kill(test_server, session_id));

  log_record rec = _read_only_record(log_path);
  ck_assert_uint_eq(rec.close.reason, LOG_CLOSE_KILLED_BY_ADMIN);
  unlink(log_path);
}
END_TEST

START_TEST(test_expired_handshake_is_logged_as_handshake_timeout) {
  char log_path[sizeof test_path];
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  _log_to_temp_file(log_path, sizeof log_path);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  const u8 hello[] = {SOCKS_VER, ONE_METHOD, S5A_USER_PASS};
  ck_assert_int_eq(write(client_fd, hello, sizeof hello), sizeof hello);
  u8 hello_reply[HELLO_REPLY_SIZE];
  while (recv(client_fd, hello_reply, sizeof hello_reply, MSG_DONTWAIT) <= 0)
    ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);

  socks_session_at(test_server, FIRST_INDEX)->deadline = get_monotonic_time();
  socks_check_timeouts(test_server);

  log_record rec = _read_only_record(log_path);
  ck_assert_uint_eq(rec.close.reason, LOG_CLOSE_HANDSHAKE_TIMEOUT);
  ck_assert_uint_eq(rec.close.last_state, ST_AUTH);
  unlink(log_path);
}
END_TEST

START_TEST(test_tracks_active_sessions) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);
  ck_assert_uint_eq(socks_session_count(test_server), 0);
  ck_assert_ptr_null(socks_session_at(test_server, 0));

  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  ck_assert_uint_eq(socks_session_count(test_server), 1);
  socks_session *first = socks_session_at(test_server, 0);
  ck_assert_ptr_nonnull(first);
  ck_assert_uint_gt(first->access.session_id, 0);
  ck_assert_ptr_null(socks_session_at(test_server, 1));
  ck_assert_uint_eq(socks_session_lower_bound(test_server, 0), 0);
  ck_assert_uint_eq(
    socks_session_lower_bound(test_server, first->access.session_id),
    0
  );
  ck_assert_uint_eq(
    socks_session_lower_bound(test_server, first->access.session_id + 1),
    1
  );

  int second_fd = _try_connect(AF_INET, "127.0.0.1", port);
  ck_assert_int_ge(second_fd, 0);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  ck_assert_uint_eq(socks_session_count(test_server), 2);
  socks_session *a = socks_session_at(test_server, 0);
  socks_session *b = socks_session_at(test_server, 1);
  ck_assert_ptr_nonnull(a);
  ck_assert_ptr_nonnull(b);
  ck_assert_ptr_eq(a, first);
  ck_assert_ptr_ne(a, b);
  ck_assert_uint_lt(a->access.session_id, b->access.session_id);
  ck_assert_uint_eq(
    socks_session_lower_bound(test_server, a->access.session_id + 1),
    1
  );
  ck_assert_uint_eq(
    socks_session_lower_bound(test_server, b->access.session_id + 1),
    2
  );
  socks_session *second = b;

  u64 first_id = first->access.session_id;
  close(client_fd);
  client_fd = -1;
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  ck_assert_uint_eq(socks_session_count(test_server), 1);
  ck_assert_ptr_eq(socks_session_at(test_server, 0), second);
  ck_assert_ptr_null(socks_session_at(test_server, 1));
  ck_assert_uint_ne(second->access.session_id, first_id);
  ck_assert_uint_eq(
    socks_session_lower_bound(test_server, second->access.session_id),
    0
  );
  ck_assert_uint_eq(
    socks_session_lower_bound(test_server, second->access.session_id + 1),
    1
  );

  close(second_fd);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  ck_assert_uint_eq(socks_session_count(test_server), 0);
  ck_assert_ptr_null(socks_session_at(test_server, 0));
  ck_assert_uint_eq(socks_session_lower_bound(test_server, 0), 0);
}
END_TEST

START_TEST(test_kill_session_by_id) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);

  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  socks_session *first = socks_session_at(test_server, 0);
  u64 first_id = first->access.session_id;

  int second_fd = _try_connect(AF_INET, "127.0.0.1", port);
  ck_assert_int_ge(second_fd, 0);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  u64 second_id = socks_session_at(test_server, 1)->access.session_id;

  int third_fd = _try_connect(AF_INET, "127.0.0.1", port);
  ck_assert_int_ge(third_fd, 0);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  u64 third_id = socks_session_at(test_server, 2)->access.session_id;

  ck_assert(!socks_session_kill(test_server, 0));
  ck_assert(!socks_session_kill(test_server, third_id + 100));
  ck_assert_uint_eq(socks_session_count(test_server), 3);

  ck_assert(socks_session_kill(test_server, second_id));
  ck_assert_uint_eq(socks_session_count(test_server), 2);
  ck_assert_uint_eq(
    socks_session_at(test_server, 0)->access.session_id,
    first_id
  );
  ck_assert_uint_eq(
    socks_session_at(test_server, 1)->access.session_id,
    third_id
  );
  ck_assert(!socks_session_kill(test_server, second_id));
  ck_assert_uint_eq(socks_session_count(test_server), 2);

  u8 byte;
  ck_assert_int_eq(read(second_fd, &byte, 1), 0);

  close(client_fd);
  client_fd = -1;
  close(third_fd);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  ck_assert_uint_eq(socks_session_count(test_server), 0);
  close(second_fd);
}
END_TEST

START_TEST(test_timeout_sweep_expires_all_due_sessions) {
  u16 port = _available_port(AF_INET, false);
  _initialize_endpoint("127.0.0.1", port);
  test_server = socks_init(test_selector);
  ck_assert_ptr_nonnull(test_server);

  _connect_client(AF_INET, "127.0.0.1", port);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  int second_fd = _try_connect(AF_INET, "127.0.0.1", port);
  ck_assert_int_ge(second_fd, 0);
  ck_assert_int_eq(selector_select(test_selector), SELECTOR_SUCCESS);
  ck_assert_uint_eq(socks_session_count(test_server), 2);

  struct timespec now = get_monotonic_time();
  socks_session_at(test_server, 0)->deadline = now;
  socks_session_at(test_server, 1)->deadline = now;
  socks_check_timeouts(test_server);

  ck_assert_uint_eq(socks_session_count(test_server), 0);
  ck_assert_ptr_null(socks_session_at(test_server, 0));
  ck_assert_uint_eq(met_get().current_sessions, 0);

  close(second_fd);
}
END_TEST

static Suite *_server_config_suite() {
  Suite *s = suite_create("server_config_integration");
  TCase *tc = tcase_create("configured_startup");
  tcase_add_checked_fixture(tc, _fixture_init, _fixture_destroy);
  tcase_add_test(tc, test_initialization_has_no_test_credentials);
  tcase_add_test(tc, test_publish_file_and_cli_before_listen);
  tcase_add_test(tc, test_ipv6_configured_listener);
  tcase_add_test(tc, test_ipv4_wildcard_listener);
  tcase_add_test(tc, test_invalid_startup_preserves_services);
  tcase_add_test(tc, test_missing_file_preserves_services);
  tcase_add_test(tc, test_null_selector_does_not_open_a_listener);
  tcase_add_test(tc, test_bind_failure_cleanup);
  tcase_add_test(tc, test_registration_failure_cleanup);
  tcase_add_test(tc, test_shutdown_closes_active_sessions);
  tcase_add_test(tc, test_shutdown_unregisters_and_closes_listener);
  tcase_add_test(tc, test_session_metrics_lifecycle);
  tcase_add_test(tc, test_session_close_is_logged_with_reason_and_last_state);
  tcase_add_test(tc, test_sessions_closed_on_shutdown_are_logged_as_shutdown);
  tcase_add_test(tc, test_tracks_active_sessions);
  tcase_add_test(tc, test_kill_session_by_id);
  tcase_add_test(tc, test_timeout_sweep_expires_all_due_sessions);
  tcase_add_test(tc, test_killed_session_is_logged_as_killed_by_admin);
  tcase_add_test(tc, test_expired_handshake_is_logged_as_handshake_timeout);
  suite_add_tcase(s, tc);
  return s;
}

int main() {
  return _run_tests(_server_config_suite());
}
