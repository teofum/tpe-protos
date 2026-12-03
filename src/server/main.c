#include <stdio.h>
#include <sys/signal.h>

#include <server/auth_store.h>
#include <server/socks.h>
#include <shared/selector.h>

static bool exit = false;

i32 main(i32 argc, char *const *argv) {
  i32 ret = 0;

  // Selector initialization
  struct selector_init init = {
    .signal = SIGUSR1,
    .select_timeout = {.tv_sec = 1, .tv_nsec = 0},
  };
  selector_status ss = selector_init(&init);
  if (ss != SELECTOR_SUCCESS) return 1;

  fd_selector s = selector_new(FD_SETSIZE);
  if (!s) {
    selector_close();
    return 1;
  }

  // Socks5 server
  socks_server *srv = socks_init(s);
  if (!srv) {
    selector_destroy(s);
    selector_close();
    return 1;
  }

  // Authentication service
  auth_init();
  // Test user:pass. TODO: remove this!!
  auth_register_user("username", "password");

  // Run the server
  while (!exit) {
    ss = selector_select(s);
    if (ss != SELECTOR_SUCCESS) break;
  }

  // Shutdown
  auth_shutdown();
  socks_shutdown(srv);
  selector_destroy(s);
  selector_close();
  return ret;
}
