#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <shared/auth.h>
#include <shared/netutils.h>
#include <shared/types.h>

#include "args.h"

#define DEFAULT_ADMIN_ADDRESS "127.0.0.1"
#define DEFAULT_ADMIN_PORT 1081
#define DEFAULT_SOCKS_ADDRESS "127.0.0.1"
#define DEFAULT_SOCKS_PORT 1080
#define DEFAULT_INTERVAL_MS 250
#define DEFAULT_HOLD_MS 2000
#define DEFAULT_TIMEOUT_MS 5000
#define DEFAULT_THINK_MS 500
#define DEFAULT_RAMP_INITIAL 100
#define DEFAULT_RAMP_RATE 50
#define DEFAULT_RAMP_MAX 10000
#define DEFAULT_PERSISTENT_INITIAL 1
#define DEFAULT_PERSISTENT_RATE 1
#define DEFAULT_PERSISTENT_MAX 100
#define DEFAULT_SHORT_CONCURRENCY 500
#define DEFAULT_REAL_CONCURRENCY 2
#define DEFAULT_DATA_MIN 1024
#define DEFAULT_DATA_MAX 8192

static u64 parse_u64(const char *s, const char *name) {
  if (!s || *s == '\0' || *s == '-') {
    fprintf(stderr, "invalid %s: %s\n", name, s ? s : "(null)");
    exit(1);
  }
  errno = 0;
  char *end = NULL;
  unsigned long long value = strtoull(s, &end, 10);
  if (errno != 0 || end == s || *end != '\0') {
    fprintf(stderr, "invalid %s: %s\n", name, s);
    exit(1);
  }
  return (u64) value;
}

static u16 parse_port(const char *s) {
  u64 value = parse_u64(s, "port");
  if (value < 1 || value > UINT16_MAX) {
    fprintf(stderr, "port should be in the range of 1-65535: %s\n", s);
    exit(1);
  }
  return (u16) value;
}

static const char *parse_address(const char *s, const char *name) {
  struct sockaddr_storage ss;
  socklen_t len;
  if (!build_sockaddr(s, 1, &ss, &len)) {
    fprintf(stderr, "invalid %s: %s\n", name, s);
    exit(1);
  }
  if (strlen(s) >= 64) {
    fprintf(stderr, "%s is too long\n", name);
    exit(1);
  }
  return s;
}

static bool parse_credential(const char *value, const char *name) {
  if (!value || !auth_credential_is_valid(value)) {
    fprintf(
      stderr,
      "invalid %s: must be 1-%u bytes\n",
      name,
      AUTH_MAX_CREDENTIAL_LENGTH
    );
    return false;
  }
  return true;
}

static void parse_proxy_user(tester_args *a, const char *value) {
  if (a->n_users >= MAX_TESTER_USERS) {
    fprintf(stderr, "too many proxy users (maximum %d)\n", MAX_TESTER_USERS);
    exit(1);
  }
  const char *colon = strchr(value, ':');
  if (!colon) {
    fprintf(stderr, "invalid user record: expected <user>:<pass>\n");
    exit(1);
  }
  usize ulen = (usize) (colon - value);
  usize plen = strlen(colon + 1);
  if (
    ulen == 0 || ulen > AUTH_MAX_CREDENTIAL_LENGTH || plen == 0 ||
    plen > AUTH_MAX_CREDENTIAL_LENGTH
  ) {
    fprintf(
      stderr,
      "invalid user record: user and password must be 1-%u bytes\n",
      AUTH_MAX_CREDENTIAL_LENGTH
    );
    exit(1);
  }
  tester_user *u = &a->users[a->n_users++];
  memcpy(u->user, value, ulen);
  u->user[ulen] = '\0';
  memcpy(u->pass, colon + 1, plen);
  u->pass[plen] = '\0';
}

static void usage(const char *progname, i32 status) {
  fprintf(
    status == 0 ? stdout : stderr,
    "Usage: %s [OPTION]...\n"
    "\n"
    "   -a, --address <addr>       Admin service address (default %s).\n"
    "   -p, --port <port>          Admin service port (default %d).\n"
    "       --admin-user <user>    Admin username.\n"
    "       --admin-pass <pass>    Admin password.\n"
    "       --socks-addr <addr>    SOCKS proxy address (default %s).\n"
    "       --socks-port <port>    SOCKS proxy port (default %d).\n"
    "   -u, --user <user>:<pass>   Valid SOCKS user (repeatable).\n"
    "   -w, --workload <name>      short|ramp|persistent|combined|real-world.\n"
    "   -o, --output <path>        CSV output path (default stdout).\n"
    "       --interval <ms>        Stats polling interval (default %d).\n"
    "       --duration <sec>       Run duration (0 = until signal/max).\n"
    "       --log <on|off>         Enable/disable access logging (default "
    "on).\n"
    "       --seed <n>             PRNG seed.\n"
    "   -c, --concurrency <n>      Concurrent sessions (short/real-world).\n"
    "       --ramp-initial <n>     Ramp initial sessions (default %d).\n"
    "       --ramp-rate <n>        Ramp sessions per second (default %d).\n"
    "       --ramp-max <n>         Ramp max sessions (default %d).\n"
    "       --persistent-initial <n>  Persistent initial sessions (default "
    "%d).\n"
    "       --persistent-rate <n>     Persistent sessions per second (default "
    "%d).\n"
    "       --persistent-max <n>      Persistent max sessions (default %d).\n"
    "       --hold-ms <ms>         Hold time at max concurrency (default %d).\n"
    "       --timeout-ms <ms>      Per-session timeout (default %d).\n"
    "       --think-ms <ms>        Real-world spawn delay (default %d).\n"
    "       --min-bytes <n>        Minimum short payload bytes (default %d).\n"
    "       --max-bytes <n>        Maximum short payload bytes (default %d).\n"
    "   -h, --help                 Print help and exit.\n"
    "\n",
    progname,
    DEFAULT_ADMIN_ADDRESS,
    DEFAULT_ADMIN_PORT,
    DEFAULT_SOCKS_ADDRESS,
    DEFAULT_SOCKS_PORT,
    DEFAULT_INTERVAL_MS,
    DEFAULT_RAMP_INITIAL,
    DEFAULT_RAMP_RATE,
    DEFAULT_RAMP_MAX,
    DEFAULT_PERSISTENT_INITIAL,
    DEFAULT_PERSISTENT_RATE,
    DEFAULT_PERSISTENT_MAX,
    DEFAULT_HOLD_MS,
    DEFAULT_TIMEOUT_MS,
    DEFAULT_THINK_MS,
    DEFAULT_DATA_MIN,
    DEFAULT_DATA_MAX
  );
  exit(status);
}

void tester_parse_args(i32 argc, char **argv, tester_args *out) {
  *out = (tester_args){
    .admin_port = DEFAULT_ADMIN_PORT,
    .socks_port = DEFAULT_SOCKS_PORT,
    .interval_ms = DEFAULT_INTERVAL_MS,
    .hold_ms = DEFAULT_HOLD_MS,
    .timeout_ms = DEFAULT_TIMEOUT_MS,
    .think_ms = DEFAULT_THINK_MS,
    .ramp_initial = DEFAULT_RAMP_INITIAL,
    .ramp_rate = DEFAULT_RAMP_RATE,
    .ramp_max = DEFAULT_RAMP_MAX,
    .persistent_initial = DEFAULT_PERSISTENT_INITIAL,
    .persistent_rate = DEFAULT_PERSISTENT_RATE,
    .persistent_max = DEFAULT_PERSISTENT_MAX,
    .data_min = DEFAULT_DATA_MIN,
    .data_max = DEFAULT_DATA_MAX,
    .log_enabled = true,
    .seed = (u64) time(NULL),
  };
  strlcpy(out->admin_address, DEFAULT_ADMIN_ADDRESS, sizeof out->admin_address);
  strlcpy(out->socks_address, DEFAULT_SOCKS_ADDRESS, sizeof out->socks_address);

  enum {
    OPT_ADMIN_USER = 1000,
    OPT_ADMIN_PASS,
    OPT_SOCKS_ADDR,
    OPT_SOCKS_PORT,
    OPT_INTERVAL,
    OPT_DURATION,
    OPT_LOG,
    OPT_SEED,
    OPT_RAMP_INITIAL,
    OPT_RAMP_RATE,
    OPT_RAMP_MAX,
    OPT_PERSISTENT_INITIAL,
    OPT_PERSISTENT_RATE,
    OPT_PERSISTENT_MAX,
    OPT_HOLD_MS,
    OPT_TIMEOUT_MS,
    OPT_THINK_MS,
    OPT_MIN_BYTES,
    OPT_MAX_BYTES,
  };
  static const struct option long_options[] = {
    {"address", required_argument, NULL, 'a'},
    {"port", required_argument, NULL, 'p'},
    {"admin-user", required_argument, NULL, OPT_ADMIN_USER},
    {"admin-pass", required_argument, NULL, OPT_ADMIN_PASS},
    {"socks-addr", required_argument, NULL, OPT_SOCKS_ADDR},
    {"socks-port", required_argument, NULL, OPT_SOCKS_PORT},
    {"user", required_argument, NULL, 'u'},
    {"workload", required_argument, NULL, 'w'},
    {"output", required_argument, NULL, 'o'},
    {"interval", required_argument, NULL, OPT_INTERVAL},
    {"duration", required_argument, NULL, OPT_DURATION},
    {"log", required_argument, NULL, OPT_LOG},
    {"seed", required_argument, NULL, OPT_SEED},
    {"concurrency", required_argument, NULL, 'c'},
    {"ramp-initial", required_argument, NULL, OPT_RAMP_INITIAL},
    {"ramp-rate", required_argument, NULL, OPT_RAMP_RATE},
    {"ramp-max", required_argument, NULL, OPT_RAMP_MAX},
    {"persistent-initial", required_argument, NULL, OPT_PERSISTENT_INITIAL},
    {"persistent-rate", required_argument, NULL, OPT_PERSISTENT_RATE},
    {"persistent-max", required_argument, NULL, OPT_PERSISTENT_MAX},
    {"hold-ms", required_argument, NULL, OPT_HOLD_MS},
    {"timeout-ms", required_argument, NULL, OPT_TIMEOUT_MS},
    {"think-ms", required_argument, NULL, OPT_THINK_MS},
    {"min-bytes", required_argument, NULL, OPT_MIN_BYTES},
    {"max-bytes", required_argument, NULL, OPT_MAX_BYTES},
    {"help", no_argument, NULL, 'h'},
    {NULL, 0, NULL, 0},
  };

  bool workload_set = false;
  optind = 1;
  i32 c;
  while ((c = getopt_long(argc, argv, "a:p:u:w:o:c:h", long_options, NULL)) !=
         -1) {
    switch (c) {
    case 'a':
      strlcpy(
        out->admin_address,
        parse_address(optarg, "admin address"),
        sizeof out->admin_address
      );
      break;
    case 'p':
      out->admin_port = parse_port(optarg);
      break;
    case OPT_ADMIN_USER:
      if (!parse_credential(optarg, "admin username")) exit(1);
      strlcpy(out->admin_user, optarg, sizeof out->admin_user);
      break;
    case OPT_ADMIN_PASS:
      if (!parse_credential(optarg, "admin password")) exit(1);
      strlcpy(out->admin_pass, optarg, sizeof out->admin_pass);
      break;
    case OPT_SOCKS_ADDR:
      strlcpy(
        out->socks_address,
        parse_address(optarg, "SOCKS address"),
        sizeof out->socks_address
      );
      break;
    case OPT_SOCKS_PORT:
      out->socks_port = parse_port(optarg);
      break;
    case 'u':
      parse_proxy_user(out, optarg);
      break;
    case 'w':
      if (strcmp(optarg, "short") == 0)
        out->workload = WL_SHORT;
      else if (strcmp(optarg, "ramp") == 0)
        out->workload = WL_RAMP;
      else if (strcmp(optarg, "persistent") == 0)
        out->workload = WL_PERSISTENT;
      else if (strcmp(optarg, "combined") == 0)
        out->workload = WL_COMBINED;
      else if (
        strcmp(optarg, "real-world") == 0 || strcmp(optarg, "realworld") == 0
      )
        out->workload = WL_REAL_WORLD;
      else {
        fprintf(stderr, "unknown workload: %s\n", optarg);
        exit(1);
      }
      workload_set = true;
      break;
    case 'o':
      out->output_path = optarg;
      break;
    case OPT_INTERVAL:
      out->interval_ms = parse_u64(optarg, "interval");
      break;
    case OPT_DURATION: {
      u64 seconds = parse_u64(optarg, "duration");
      out->duration_ms = seconds * 1000;
      break;
    }
    case OPT_LOG:
      if (strcmp(optarg, "on") == 0)
        out->log_enabled = true;
      else if (strcmp(optarg, "off") == 0)
        out->log_enabled = false;
      else {
        fprintf(stderr, "--log must be 'on' or 'off'\n");
        exit(1);
      }
      break;
    case OPT_SEED:
      out->seed = parse_u64(optarg, "seed");
      break;
    case 'c':
      out->concurrency = parse_u64(optarg, "concurrency");
      break;
    case OPT_RAMP_INITIAL:
      out->ramp_initial = parse_u64(optarg, "ramp initial");
      break;
    case OPT_RAMP_RATE:
      out->ramp_rate = parse_u64(optarg, "ramp rate");
      break;
    case OPT_RAMP_MAX:
      out->ramp_max = parse_u64(optarg, "ramp max");
      break;
    case OPT_PERSISTENT_INITIAL:
      out->persistent_initial = parse_u64(optarg, "persistent initial");
      break;
    case OPT_PERSISTENT_RATE:
      out->persistent_rate = parse_u64(optarg, "persistent rate");
      break;
    case OPT_PERSISTENT_MAX:
      out->persistent_max = parse_u64(optarg, "persistent max");
      break;
    case OPT_HOLD_MS:
      out->hold_ms = parse_u64(optarg, "hold");
      break;
    case OPT_TIMEOUT_MS:
      out->timeout_ms = parse_u64(optarg, "timeout");
      break;
    case OPT_THINK_MS:
      out->think_ms = parse_u64(optarg, "think");
      break;
    case OPT_MIN_BYTES:
      out->data_min = parse_u64(optarg, "min bytes");
      break;
    case OPT_MAX_BYTES:
      out->data_max = parse_u64(optarg, "max bytes");
      break;
    case 'h':
      usage(argv[0], 0);
      break;
    default:
      usage(argv[0], 1);
    }
  }

  if (optind < argc) {
    fprintf(stderr, "argument not accepted: ");
    while (optind < argc) { fprintf(stderr, "%s ", argv[optind++]); }
    fprintf(stderr, "\n");
    exit(1);
  }
  if (!workload_set) {
    fprintf(stderr, "missing workload (-w)\n");
    exit(1);
  }
  if (!parse_credential(out->admin_user, "admin username")) exit(1);
  if (!parse_credential(out->admin_pass, "admin password")) exit(1);
  if (out->n_users == 0) {
    fprintf(stderr, "at least one SOCKS user (-u user:pass) is required\n");
    exit(1);
  }
  if (out->interval_ms == 0) {
    fprintf(stderr, "interval must be > 0\n");
    exit(1);
  }
  if (out->timeout_ms == 0) {
    fprintf(stderr, "timeout must be > 0\n");
    exit(1);
  }
  if (out->data_min == 0 || out->data_min > out->data_max) {
    fprintf(stderr, "invalid payload byte range\n");
    exit(1);
  }
  if (out->concurrency == 0) {
    out->concurrency = out->workload == WL_REAL_WORLD
                         ? DEFAULT_REAL_CONCURRENCY
                         : DEFAULT_SHORT_CONCURRENCY;
  }
  if (
    out->ramp_initial == 0 || out->ramp_max < out->ramp_initial ||
    out->persistent_initial == 0 ||
    out->persistent_max < out->persistent_initial
  ) {
    fprintf(stderr, "invalid ramp/persistent concurrency bounds\n");
    exit(1);
  }
}
