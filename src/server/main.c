#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/signal.h>

#include <server/args.h>
#include <server/auth_store.h>
#include <server/socks.h>
#include <shared/selector.h>

static bool exit = false;

i32 main(i32 argc, char **argv) {
  i32 ret = 0;

  // Command line arguments
  struct socks5args args;
  parse_args(argc, argv, &args);

  // Authentication service
  auth_init();
  for (usize i = 0; i < MAX_USERS && args.users[i].name != NULL; i++) {
    if (!auth_register_user(args.users[i].name, args.users[i].pass)) {
      fprintf(stderr, "duplicate user: %s\n", args.users[i].name);
      auth_shutdown();
      return 1;
    }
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
    auth_shutdown();
    selector_close();
    return 1;
  }

  // Socks5 server
  socks_server *srv = socks_init(s, args.socks_addr, args.socks_port);
  if (!srv) {
    fprintf(stderr, "cannot listen on %s:%d: %s\n", args.socks_addr,
            args.socks_port, strerror(errno));
    auth_shutdown();
    selector_destroy(s);
    selector_close();
    return 1;
  }

  // Run the server
  while (!exit) {
    ss = selector_select(s);
    if (ss != SELECTOR_SUCCESS)
      break;
  }

  // Shutdown
  auth_shutdown();
  socks_shutdown(srv);
  selector_destroy(s);
  selector_close();
  return ret;
}
