#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/signal.h>

#include <server/access_log.h>
#include <server/admin.h>
#include <server/args.h>
#include <server/auth_store.h>
#include <server/config.h>
#include <server/config_startup.h>
#include <server/server_signals.h>
#include <server/socks.h>
#include <shared/selector.h>

static void report_access_log_error(log_store_status status) {
  if (status == LOG_STORE_OK) return;
  fprintf(
    stderr,
    "access log %s: %s, events will not be recorded\n",
    config_get().log_path,
    log_store_status_message(status)
  );
}

static void report_startup_error(
  config_startup_status status,
  const config_startup_error *error
) {
  fprintf(stderr, "configuration: %s\n", config_startup_status_message(status));
  if (status == CONFIG_STARTUP_FILE_ERROR) {
    fprintf(stderr, "  %s", config_file_status_message(error->file.status));
    if (error->file.details.line)
      fprintf(stderr, " at line %zu", error->file.details.line);
    if (error->file.details.key[0])
      fprintf(stderr, " (%s)", error->file.details.key);
    if (error->file.details.system_errno)
      fprintf(stderr, ": %s", strerror(error->file.details.system_errno));
    fputc('\n', stderr);
  } else if (
    status == CONFIG_STARTUP_INVALID_USER ||
    status == CONFIG_STARTUP_DUPLICATE_USER
  ) {
    fprintf(stderr, "  command-line user %zu\n", error->user_index);
  }
}


i32 main(i32 argc, char **argv) {
  i32 ret = 0;
  server_signals_install();

  // Configuration: defaults -> config file (-f) -> command line overrides
  config_startup_options options;
  auth_user cli_users[MAX_USERS];
  parse_args(argc, argv, &options, cli_users);

  config_init();
  auth_init();
  config_startup_error error;
  config_startup_status status = config_startup_initialize(&options, &error);
  if (status != CONFIG_STARTUP_SUCCESS) {
    report_startup_error(status, &error);
    auth_shutdown();
    return 1;
  }

  // Selector initialization
  struct selector_init init = {
    .signal = SIGUSR1,
    .select_timeout = {.tv_sec = 1, .tv_nsec = 0},
  };
  selector_status ss = selector_init(&init);
  if (ss != SELECTOR_SUCCESS) {
    auth_shutdown();
    return 1;
  }

  fd_selector s = selector_new(FD_SETSIZE);
  if (!s) {
    selector_close();
    auth_shutdown();
    return 1;
  }

  // Socks5 server
  socks_server *srv = socks_init(s);
  if (!srv) {
    perror("could not start SOCKS listener");
    selector_destroy(s);
    selector_close();
    auth_shutdown();
    return 1;
  }

  // Admin server
  admin_server *asrv = admin_init(s);
  if (!asrv) {
    perror("could not start admin listener");
    socks_shutdown(srv);
    selector_destroy(s);
    selector_close();
    auth_shutdown();
    return 1;
  }
  admin_set_socks_server(asrv, srv);

  config_finish_startup();
  report_access_log_error(access_log_init());

  // Run the server
  while (!server_signals_exit_requested()) {
    ss = selector_select(s);
    access_log_flush();
    if (ss != SELECTOR_SUCCESS) {
      ret = 1;
      break;
    }
    socks_check_resolves(srv);
    socks_check_timeouts(srv);
    admin_check_timeouts(asrv);
  }

  // Shutdown
  admin_shutdown(asrv);
  socks_shutdown(srv);
  access_log_shutdown();
  selector_destroy(s);
  selector_close();
  auth_shutdown();
  return ret;
}
