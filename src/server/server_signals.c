#include <signal.h>
#include <string.h>

#include "server_signals.h"

static volatile sig_atomic_t exit_requested;

static void _request_exit(int signal_number) {
  (void) signal_number;
  exit_requested = true;
}

static void _set_handler(int signal_number, void (*handler)(int)) {
  struct sigaction action;
  memset(&action, 0, sizeof action);
  action.sa_handler = handler;
  sigemptyset(&action.sa_mask);
  sigaction(signal_number, &action, NULL);
}

void server_signals_install() {
  exit_requested = false;
  _set_handler(SIGTERM, _request_exit);
  _set_handler(SIGINT, _request_exit);
  _set_handler(SIGXFSZ, SIG_IGN);
}

bool server_signals_exit_requested() {
  return exit_requested;
}
