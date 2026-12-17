#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <client_shared/client.h>
#include <client_shared/request.h>
#include <client_shared/response.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/mem.h>
#include <shared/netutils.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "args.h"
#include "backend.h"
#include "metrics.h"
#include "tester.h"
#include "workload.h"

static volatile sig_atomic_t g_stop_requested;

static void _handle_signal(i32 signum) {
  (void) signum;
  g_stop_requested = 1;
}

static void _install_signals(void) {
  struct sigaction action;
  memset(&action, 0, sizeof action);
  action.sa_handler = _handle_signal;
  sigemptyset(&action.sa_mask);
  sigaction(SIGINT, &action, NULL);
  sigaction(SIGTERM, &action, NULL);

  action.sa_handler = SIG_IGN;
  sigaction(SIGPIPE, &action, NULL);
}

static void _fill_pattern(tester *t) {
  for (usize i = 0; i < sizeof t->pattern; i++) {
    t->pattern[i] = (u8) (tester_rng_next(t) >> 32);
  }
}

static void _print_admin_error(tester *t, const char *message) {
  const char *err = cl_error(t->admin);
  fprintf(stderr, "tester: %s%s%s\n", message, err ? ": " : "", err ? err : "");
}

static bool _handle_admin_responses(tester *t) {
  client_response res = {0};
  while (cl_pop_response(t->admin, &res)) {
    bool failed = false;
    bool status_error = false;
    if (res.status != AR_SUCCESS) {
      const char *status_name = res.status <= AR_BAD_REQUEST
                                  ? admin_status_name[res.status]
                                  : "unknown status";
      fprintf(stderr, "tester: admin error response: %s\n", status_name);
      failed = true;
      status_error = true;
    } else if (res.method == AM_SET_CONFIG) {
      if (!res_decode_set_config(&res))
        failed = true;
      else
        t->config_done = true;
    } else if (res.method == AM_STATS) {
      cs_stats_data stats;
      u64 now = tester_now_ms();
      if (!res_decode_stats(&res, &stats)) {
        failed = true;
      } else {
        t->stats_inflight = false;
        metrics_emit(t, &stats, now);
        t->stats_due_ms = now + t->args.interval_ms;
      }
    } else {
      failed = true;
    }

    if (res.data) free(res.data);
    memset(&res, 0, sizeof res);
    if (failed) {
      if (!status_error) {
        fprintf(stderr, "tester: malformed admin response\n");
      }
      return false;
    }
  }
  return true;
}

int main(i32 argc, char **argv) {
  tester t = {
    .admin = NULL,
    .echo_fd = -1,
    .refused_fd = -1,
    .csv = NULL,
  };
  tester_parse_args(argc, argv, &t.args);
  if (t.args.seed == 0) t.args.seed = 1;
  t.rng = t.args.seed;
  _fill_pattern(&t);

  bool metrics_opened = false;
  bool selector_created = false;
  bool sessions_initialized = false;
  bool signals_installed = false;
  bool admin_created = false;
  bool backend_started = false;
  i32 ret = 1;

  if (!build_sockaddr(
        t.args.socks_address,
        t.args.socks_port,
        &t.socks_sa,
        &t.socks_sa_len
      )) {
    fprintf(stderr, "tester: invalid SOCKS address\n");
    goto cleanup;
  }
  if (!metrics_open(&t)) {
    fprintf(stderr, "tester: could not open output file\n");
    goto cleanup;
  }
  metrics_opened = true;

  struct selector_init init = {
    .signal = SIGUSR2,
    .select_timeout = {.tv_sec = 0, .tv_nsec = 10 * 1000000},
  };
  if (selector_init(&init) != SELECTOR_SUCCESS) {
    fprintf(stderr, "tester: selector initialization failed\n");
    goto cleanup;
  }
  t.selector = selector_new(FD_SETSIZE);
  if (!t.selector) {
    fprintf(stderr, "tester: could not create selector\n");
    selector_close();
    goto cleanup;
  }
  selector_created = true;

  da_init(&t.sessions);
  sessions_initialized = true;

  if (!backend_init(&t)) {
    fprintf(stderr, "tester: could not initialize local backend\n");
    goto cleanup;
  }
  backend_started = true;

  t.admin = cl_init(t.selector);
  if (!t.admin) {
    fprintf(stderr, "tester: could not create admin client\n");
    goto cleanup;
  }
  admin_created = true;
  cl_set_server(t.admin, t.args.admin_address, t.args.admin_port);
  if (!cl_connect(t.admin, t.args.admin_user, t.args.admin_pass)) {
    _print_admin_error(&t, "could not connect to admin service");
    goto cleanup;
  }

  workload_init(&t);
  _install_signals();
  signals_installed = true;

  bool failed = false;
  while (!g_stop_requested && !t.stopping) {
    selector_status ss = selector_select(t.selector);
    if (ss != SELECTOR_SUCCESS) {
      fprintf(stderr, "tester: selector error: %s\n", selector_error(ss));
      failed = true;
      break;
    }

    if (cl_error(t.admin)) {
      _print_admin_error(&t, "admin client error");
      cl_clear_error(t.admin);
      failed = true;
      break;
    }

    if (!t.admin_ready && cl_state(t.admin) == CS_READY) {
      t.admin_ready = true;
      if (cl_get_role(t.admin) != ROLE_ADMIN) {
        fprintf(stderr, "tester: admin user must have ADMIN role\n");
        failed = true;
        break;
      }
    }
    if (t.admin_ready && cl_state(t.admin) != CS_READY) {
      fprintf(stderr, "tester: admin connection lost\n");
      failed = true;
      break;
    }

    if (!_handle_admin_responses(&t)) {
      failed = true;
      break;
    }

    if (t.admin_ready && !t.config_sent) {
      admin_config_value value = {
        .key = AC_LOG_ENABLED,
        .type = AC_BOOL,
        .value.boolean = t.args.log_enabled,
      };
      if (!req_set_config(t.admin, &value)) {
        fprintf(stderr, "tester: could not send logging config\n");
        failed = true;
        break;
      }
      t.config_sent = true;
    }

    if (t.config_done && !t.workload_started) {
      u64 now = tester_now_ms();
      workload_start(&t, now);
      t.workload_started = true;
      t.stats_due_ms = now;
    }

    if (t.workload_started) {
      u64 now = tester_now_ms();
      workload_tick(&t, now);
      if (t.stopping) break;

      if (!t.stats_inflight && now >= t.stats_due_ms) {
        if (!req_stats(t.admin)) {
          fprintf(stderr, "tester: could not send stats request\n");
          failed = true;
          break;
        }
        t.stats_inflight = true;
      }
    }
  }

  if (!failed) ret = 0;

cleanup:
  if (signals_installed) {
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
  }
  if (backend_started || t.echo_fd != -1 || t.refused_fd != -1) {
    backend_shutdown(&t);
  }
  if (admin_created) cl_shutdown(t.admin);
  if (selector_created) {
    selector_destroy(t.selector);
    selector_close();
  }
  if (sessions_initialized) da_free(&t.sessions);
  if (metrics_opened) metrics_close(&t);
  return ret;
}
