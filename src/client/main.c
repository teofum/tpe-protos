#include <assert.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>

#include <curses.h>

#include <client/args.h>
#include <client_shared/client.h>
#include <client/client_ui.h>
#include <client/request.h>
#include <client/response.h>
#include <client/state.h>
#include <client/ui.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/timer.h>
#include <shared/types.h>

int main(int argc, char **argv) {
  const char *address = NULL;
  u16 port = 0;
  client_parse_args(argc, argv, &address, &port);

  struct selector_init init = {
    .signal = SIGUSR2,
    .select_timeout = {.tv_sec = 0, .tv_nsec = 20 * 1000000},
  };
  selector_status ss = selector_init(&init);
  if (ss != SELECTOR_SUCCESS) return 1;

  fd_selector s = selector_new(FD_SETSIZE);
  if (!s) {
    selector_close();
    return 1;
  }

  client *cli = cl_init(s);
  if (!cli) {
    selector_destroy(s);
    selector_close();
    return 1;
  }
  cl_set_server(cli, address, port);

  cs_client *cs = cs_init(cli);
  ui_init();

  client_state prev_state = cl_state(cli);
  i32 ret = 0;
  while (!cs->exit_requested) {
    if (!cl_select(cli)) {
      const char *cli_error = cl_error(cli);
      fprintf(stderr, "client: %s\n", cli_error ? cli_error : "selector error");
      cl_clear_error(cli);
      ret = 1;
      break;
    }

    client_state state = cl_state(cli);
    if (prev_state == CS_READY && state != CS_READY) {
      cs_reset(cs, cli);
    } else if (prev_state != CS_READY && state == CS_READY) {
      cs_on_ready(cli, cs);
    }
    prev_state = state;

    const char *cli_error = cl_error(cli);
    if (!cs->error && cli_error) {
      cs->error = strdup(cli_error);
      cl_clear_error(cli);
    }

    bool stats_due = timer_update(&cs->stats.timer);
    if (cl_state(cli) == CS_READY && stats_due) req_stats(cli);
    req_logs_live_tick(cli, cs, cs_logs_pmax());

    if (!res_handle_responses(cli, cs) && !cs->error) {
      cs->error = strdup("Response handling failed");
    }

    cui_main(cli, cs);
  }

  ui_shutdown();
  cs_destroy(cs);
  cl_shutdown(cli);
  selector_destroy(s);
  selector_close();

  return ret;
}
