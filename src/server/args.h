#ifndef ARGS_H_kFlmYm1tW9p5npzDr2opQJ9jM8
#define ARGS_H_kFlmYm1tW9p5npzDr2opQJ9jM8

#include <shared/types.h>
#include <stdbool.h>

#define MAX_USERS 10
#define MAX_CRED_LEN 255 // RFC 1929: ULEN y PLEN van de 1 a 255

struct users {
  char *name;
  char *pass;
};

struct socks5args {
  // NULL / 0 means "not given on the command line": config_startup then keeps
  // the value from the config file or its defaults.
  char *socks_addr;
  u16 socks_port;

  char *mng_addr;
  u16 mng_port;

  char *config_path; // -f, NULL if not given

  bool disectors_enabled;

  struct users users[MAX_USERS];
};

/**
 * Interpreta la linea de comandos (argc, argv) llenando
 * args con las opciones recibidas (NULL/0 las que no se pasaron).
 * Puede cortar la ejecución.
 */
void parse_args(const i32 argc, char **argv, struct socks5args *args);

#endif
