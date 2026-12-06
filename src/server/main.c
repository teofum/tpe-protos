#include <stdio.h>
#include <string.h>
#include <sys/signal.h>

#include <server/auth_store.h>
#include <server/config_startup.h>
#include <server/socks.h>
#include <shared/selector.h>

static bool exit_requested = false;

static void report_startup_error(
  config_startup_status status,
  const config_startup_error *error
) {
  fprintf(stderr, "configuration: %s\n", config_startup_status_message(status));
  if (status == CONFIG_STARTUP_FILE_ERROR) {
    fprintf(stderr, "  %s", config_file_status_message(error->file_status));
    if (error->file_error.line)
      fprintf(stderr, " at line %zu", error->file_error.line);
    if (error->file_error.key[0])
      fprintf(stderr, " (%s)", error->file_error.key);
    if (error->file_error.system_errno)
      fprintf(stderr, ": %s", strerror(error->file_error.system_errno));
    fputc('\n', stderr);
  } else if (error->user_index) {
    fprintf(stderr, "  command-line user %zu\n", error->user_index);
  }
}

i32 main(i32 argc, char *const *argv) {
  i32 ret = 0;

  // The CLI adapter will populate these options before initialization.
  config_startup_options options = {0};
  config_startup_error error;
  config_startup_status status = config_startup_initialize(&options, &error);
  if (status != CONFIG_STARTUP_SUCCESS) {
    report_startup_error(status, &error);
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

  // Run the server
  while (!exit_requested) {
    ss = selector_select(s);
    if (ss != SELECTOR_SUCCESS) {
      ret = 1;
      break;
    }
  }

  // Shutdown
  socks_shutdown(srv);
  selector_destroy(s);
  selector_close();
  auth_shutdown();
  return ret;
}
