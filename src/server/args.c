/*
 * Basado en args.c provisto por la catedra
 */

#include <getopt.h>
#include <stdio.h>  /* for printf */
#include <stdlib.h> /* for exit */
#include <string.h> /* memset */

#include "args.h"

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

static void user(char *s, struct users *user) {
  char *p = strchr(s, ':');
  if (p == NULL) {
    fprintf(stderr, "password not found\n");
    exit(1);
  } else {
    *p = 0;
    p++;
    const usize name_len = strlen(s);
    const usize pass_len = strlen(p);
    if (
      name_len < 1 || name_len > MAX_CRED_LEN || pass_len < 1 ||
      pass_len > MAX_CRED_LEN
    ) {
      fprintf(
        stderr,
        "username and password must be 1-%d bytes long\n",
        MAX_CRED_LEN
      );
      exit(1);
    }
    user->name = s;
    user->pass = p;
  }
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
    "   -l, --socks-addr <SOCKS addr>   Dirección donde servirá el proxy SOCKS.\n"
    "   -L, --mng-addr <conf  addr>     Dirección donde servirá el servicio de management.\n"
    "   -N, --no-dissectors             Deshabilita los disectores de credenciales.\n"
    "   -p, --socks-port <SOCKS port>   Puerto entrante conexiones SOCKS.\n"
    "   -P, --mng-port <conf port>      Puerto entrante conexiones configuracion\n"
    "   -u, --user <name>:<pass>        Usuario y contraseña de usuario que puede usar el "
    "proxy. Hasta 10.\n"
    "   -v, --version                   Imprime información sobre la versión y termina.\n"

    "\n",
    progname
  );
  exit(status);
}

void parse_args(const i32 argc, char **argv, struct socks5args *args) {
  memset(
    args,
    0,
    sizeof(*args)
  ); // sobre todo para setear en null los punteros de users

  args->disectors_enabled = true;

  i32 c;
  i32 nusers = 0;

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
      args->config_path = optarg;
      break;
    case 'h':
      usage(argv[0], 0);
      break;
    case 'l':
      args->socks_addr = optarg;
      break;
    case 'L':
      args->mng_addr = optarg;
      break;
    case 'N':
      args->disectors_enabled = false;
      break;
    case 'p':
      args->socks_port = port(optarg);
      break;
    case 'P':
      args->mng_port = port(optarg);
      break;
    case 'u':
      if (nusers >= MAX_USERS) {
        fprintf(
          stderr,
          "maximun number of command line users reached: %d.\n",
          MAX_USERS
        );
        exit(1);
      } else {
        user(optarg, args->users + nusers);
        nusers++;
      }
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
