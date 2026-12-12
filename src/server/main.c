#include <stdio.h>
#include <string.h>
#include <sys/signal.h>

#include <server/access_log.h>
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

i32 main(i32 argc, char *const *argv) {
  i32 ret = 0;
  server_signals_install();

  // CLI handoff once args.c/args.h are integrated: call parse_args
  // before initialization and adapt its result to options below. The parser
  // needs a config-file option (options.file_path) and explicit flag presence.
  // Map socks_addr/socks_port to overrides.values.socks_address/socks_port and
  // mng_addr/mng_port to overrides.values.admin_address/admin_port. Copy
  // strings within the config arrays' bounds; set the matching
  // CONFIG_OVERRIDE_* bits only for supplied flags, leaving parser defaults
  // unmarked. Copy args.users into auth_user storage and pass it via
  // overrides.users/user_count; keep that storage alive until
  // config_startup_initialize returns. This preserves defaults -> file ->
  // explicit CLI precedence and merges users in startup; the adapter must not
  // register CLI users separately. Initialize both stores explicitly below.
  config_startup_options options = {0};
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
  }

  // Shutdown
  socks_shutdown(srv);
  access_log_shutdown();
  selector_destroy(s);
  selector_close();
  auth_shutdown();
  return ret;
}
