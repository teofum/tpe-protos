#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <shared/netutils.h>
#include <shared/types.h>

#include "args.h"

#define DEFAULT_ADDRESS "127.0.0.1"
#define DEFAULT_PORT 1081

static u16 port(const char *s) {
  char *end = 0;
  const long sl = strtol(s, &end, 10);

  if (end == s || '\0' != *end || sl < 1 || sl > UINT16_MAX) {
    fprintf(stderr, "port should be in the range of 1-65535: %s\n", s);
    exit(1);
  }
  return (u16) sl;
}

static const char *address(const char *s) {
  struct sockaddr_storage ss;
  socklen_t len;
  if (!build_sockaddr(s, 1, &ss, &len)) {
    fprintf(stderr, "invalid address: %s\n", s);
    exit(1);
  }
  return s;
}

static void usage(const char *progname, i32 status) {
  fprintf(
    status == 0 ? stdout : stderr,
    "Usage: %s [OPTION]...\n"
    "\n"
    "   -a, --address <addr>   Dirección del servicio de administración "
    "(default %s).\n"
    "   -p, --port <port>      Puerto del servicio de administración "
    "(default %d).\n"
    "   -h, --help             Imprime la ayuda y termina.\n"
    "\n",
    progname,
    DEFAULT_ADDRESS,
    DEFAULT_PORT
  );
  exit(status);
}

void client_parse_args(
  i32 argc,
  char **argv,
  const char **out_address,
  u16 *out_port
) {
  *out_address = DEFAULT_ADDRESS;
  *out_port = DEFAULT_PORT;

  static const struct option long_options[] = {
    {"address", required_argument, NULL, 'a'},
    {"port", required_argument, NULL, 'p'},
    {"help", no_argument, NULL, 'h'},
    {NULL, 0, NULL, 0},
  };

  optind = 1;

  i32 c;
  while ((c = getopt_long(argc, argv, "a:p:h", long_options, NULL)) != -1) {
    switch (c) {
    case 'a':
      *out_address = address(optarg);
      break;
    case 'p':
      *out_port = port(optarg);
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
}
