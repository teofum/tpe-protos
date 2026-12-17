#ifndef TESTER_HEADER
#define TESTER_HEADER

#include <stdbool.h>
#include <stdio.h>
#include <sys/socket.h>

#include <client_shared/client.h>
#include <client_shared/types.h>
#include <shared/dyn_array.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "args.h"

#define TESTER_PATTERN_SIZE 16384
#define TESTER_MAX_SPAWNS_PER_TICK 1024

typedef enum {
  CTRL_SHORT,
  CTRL_RAMP,
  CTRL_PERSISTENT,
  CTRL_REAL,
} controller_kind;

typedef struct {
  controller_kind kind;
  u64 target;
  u64 active;
  u64 initial;
  u64 rate;
  u64 max;
  u64 next_spawn_ms;
} workload_controller;

typedef struct session session;

typedef struct tester {
  tester_args args;
  fd_selector selector;
  client *admin;
  bool admin_ready;
  bool config_sent;
  bool config_done;
  bool workload_started;
  bool stats_inflight;
  u64 stats_due_ms;

  // CSV baseline
  bool have_stats;
  cs_stats_data prev_stats;
  u64 prev_stats_ms;

  // Tester-side global counters
  u64 started;
  u64 active;
  u64 completed;
  u64 errors;
  u64 sent_bytes;
  u64 recv_bytes;

  // Workload state
  workload_controller ctrls[3];
  usize n_ctrls;
  u64 workload_start_ms;
  bool hold_started;
  u64 hold_start_ms;
  bool stopping;

  // Simulation state
  u64 rng;
  u8 pattern[TESTER_PATTERN_SIZE];
  dyn_array(session *) sessions;
  u64 next_timeout_sweep_ms;

  // Proxy/server addresses
  struct sockaddr_storage socks_sa;
  socklen_t socks_sa_len;

  // Local backend
  i32 echo_fd;
  u16 echo_port;
  i32 refused_fd;
  u16 refused_port;

  FILE *csv;
} tester;

u64 tester_rng_next(tester *t);
u64 tester_rng_range(tester *t, u64 min, u64 max);
u64 tester_now_ms(void);

#endif
