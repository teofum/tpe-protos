#include "server/socks.h"
#include <stdio.h>
#include <sys/signal.h>

#include <shared/selector.h>

int main(int argc, char *const *argv) {
  struct selector_init init = {
      .signal = SIGUSR1,
      .select_timeout = {.tv_sec = 1, .tv_nsec = 0},
  };
  selector_status ss = selector_init(&init);
  if (ss != SELECTOR_SUCCESS)
    return 1;

  socks_server *srv = socks_init();
  if (!srv) {
    selector_close();
    return 1;
  }

  socks_shutdown(srv);
  selector_close();
  return 0;
}
