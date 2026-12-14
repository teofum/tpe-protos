#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include <curses.h>

#include <client/client.h>
#include <client/client_ui.h>
#include <client/request.h>
#include <client/response.h>
#include <client/state.h>
#include <client/ui.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/mem.h>
#include <shared/types.h>

int main(int argc, char *const *argv) {
  client *cli = cl_init();
  cs_client *cs = cs_init();
  ui_init();

  u32 i = 0;
  while (!cs->exit_requested) {
    cl_select(cli);
    cs->error = cl_error(cli);

    if (cl_state(cli) == CS_READY && i++ % 200 == 0) {
      cs->stats.data.current_sessions = i;
      req_stats(cli);
    }

    res_handle_responses(cli, cs);

    cui_main(cli, cs);
  }

  ui_shutdown();
  cs_destroy(cs);
  cl_shutdown(cli);

  return 0;
}
