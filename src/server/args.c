/*
 * Basado en args.c provisto por la catedra
 */

#include <getopt.h>
#include <stdio.h>  /* for printf */
#include <stdlib.h> /* for exit */
#include <string.h>

#include "args.h"
#include "config_file.h"

static u16 port(const char *s) {
  char *end = 0;
  const long sl = strtol(s, &end, 10);

  if (end == s || '\0' != *end || sl < 1 || sl > UINT16_MAX) {
    fprintf(stderr, "port should be in the range of 1-65535: %s\n", s);
    exit(1);
    return 1;
  }
  return (u16) sl;
}

static void address(const char *s, char *dst, usize capacity) {
  if (strlcpy(dst, s, capacity) >= capacity) {
    fprintf(stderr, "invalid address: %s\n", s);
    exit(1);
  }
}

static void user(char *s, auth_user *user) {
  // User records use the configuration file's username:password[:ROLE] syntax.
  // The parser consumes s, which is the mutable optarg string.
  config_file_status status = config_user_parse(s, user);
  if (status == CONFIG_FILE_SUCCESS) return;
  // Do not echo the record: it contains a password.
  if (status == CONFIG_FILE_SYNTAX_ERROR) {
    fprintf(
      stderr,
      "invalid user: expected <username>:<password>[:ROLE]; escape ':' inside "
      "a username or password as \\:\n"
    );
  } else {
    fprintf(
      stderr,
      "invalid user: credentials must be 1-%u bytes and ROLE must be USER, "
      "MONITOR or ADMIN; escape ':' inside a username or password as \\:\n",
      AUTH_MAX_CREDENTIAL_LENGTH
    );
  }
  exit(1);
}

static void version(void) {
  printf(
    "socks5v version 1.0\n"
    "ITBA Protocolos de Comunicación 2026/2 -- Grupo 8\n"
  );
}

static void usage(const char *progname, i32 status) {
  fprintf(
    status == 0 ? stdout : stderr,
    "Usage: %s [OPTION]...\n"
    "\n"
    "   -f, --config <file>             Archivo de configuración.\n"
    "   -h, --help                      Imprime la ayuda y termina.\n"
    "   -l, --socks-addr <SOCKS addr>   Dirección donde servirá el proxy "
    "SOCKS.\n"
    "   -L, --mng-addr <conf  addr>     Dirección donde servirá el servicio de "
    "management.\n"
    "   -N, --no-dissectors             Deshabilita los disectores de "
    "credenciales.\n"
    "   -p, --socks-port <SOCKS port>   Puerto entrante conexiones SOCKS.\n"
    "   -P, --mng-port <conf port>      Puerto entrante conexiones "
    "configuracion\n"
    "   -u, --user <name>:<pass>[:ROLE]\n"
    "                                   Usuario que puede usar el proxy. ROLE "
    "es USER (por defecto), MONITOR o ADMIN. Hasta 10.\n"
    "   -v, --version                   Imprime información sobre la versión y "
    "termina.\n"

    "\n",
    progname
  );
  exit(status);
}

void parse_args(
  const i32 argc,
  char **argv,
  config_startup_options *options,
  auth_user users[MAX_USERS]
) {
  *options = (config_startup_options){0};
  config_startup_overrides *ov = &options->overrides;
  ov->users = users;

  i32 c;

  static const struct option long_options[] = {
    {"config", required_argument, NULL, 'f'},
    {"help", no_argument, NULL, 'h'},
    {"socks-addr", required_argument, NULL, 'l'},
    {"mng-addr", required_argument, NULL, 'L'},
    {"no-dissectors", no_argument, NULL, 'N'},
    {"socks-port", required_argument, NULL, 'p'},
    {"mng-port", required_argument, NULL, 'P'},
    {"user", required_argument, NULL, 'u'},
    {"version", no_argument, NULL, 'v'},
    {NULL, 0, NULL, 0},
  };

  while (true) {
    i32 option_index = 0;
    c = getopt_long(argc, argv, "f:hl:L:Np:P:u:v", long_options, &option_index);

    if (c == -1) break;

    switch (c) {
    case 'f':
      options->file_path = optarg;
      break;
    case 'h':
      usage(argv[0], 0);
      break;
    case 'l':
      address(
        optarg,
        ov->values.socks_address,
        sizeof ov->values.socks_address
      );
      ov->fields |= CONFIG_OVERRIDE_SOCKS_ADDRESS;
      break;
    case 'L':
      address(
        optarg,
        ov->values.admin_address,
        sizeof ov->values.admin_address
      );
      ov->fields |= CONFIG_OVERRIDE_ADMIN_ADDRESS;
      break;
    case 'N':
      ov->values.dissectors_enabled = false;
      ov->fields |= CONFIG_OVERRIDE_DISSECTORS;
      break;
    case 'p':
      ov->values.socks_port = port(optarg);
      ov->fields |= CONFIG_OVERRIDE_SOCKS_PORT;
      break;
    case 'P':
      ov->values.admin_port = port(optarg);
      ov->fields |= CONFIG_OVERRIDE_ADMIN_PORT;
      break;
    case 'u':
      if (ov->user_count >= MAX_USERS) {
        fprintf(
          stderr,
          "maximum number of command line users reached: %d.\n",
          MAX_USERS
        );
        exit(1);
      }
      user(optarg, &users[ov->user_count++]);
      break;
    case 'v':
      version();
      exit(0);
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
