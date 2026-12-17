#ifndef TESTER_ARGS_HEADER
#define TESTER_ARGS_HEADER

#include <stdbool.h>

#include <shared/auth.h>
#include <shared/types.h>

#define MAX_TESTER_USERS 64

typedef enum {
  WL_SHORT,
  WL_RAMP,
  WL_PERSISTENT,
  WL_COMBINED,
  WL_REAL_WORLD,
} tester_workload;

typedef struct {
  char user[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char pass[AUTH_MAX_CREDENTIAL_LENGTH + 1];
} tester_user;

typedef struct {
  char admin_address[64];
  u16 admin_port;
  char admin_user[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char admin_pass[AUTH_MAX_CREDENTIAL_LENGTH + 1];

  char socks_address[64];
  u16 socks_port;
  tester_user users[MAX_TESTER_USERS];
  usize n_users;

  tester_workload workload;
  const char *output_path;
  u64 interval_ms;
  u64 duration_ms;
  u64 seed;
  bool log_enabled;

  u64 concurrency;
  u64 ramp_initial, ramp_rate, ramp_max;
  u64 persistent_initial, persistent_rate, persistent_max;
  u64 hold_ms;
  u64 timeout_ms;
  u64 think_ms;
  u64 data_min, data_max;
} tester_args;

void tester_parse_args(i32 argc, char **argv, tester_args *out);

#endif
