#ifndef ARGS_H_kFlmYm1tW9p5npzDr2opQJ9jM8
#define ARGS_H_kFlmYm1tW9p5npzDr2opQJ9jM8

#include <server/auth_store.h>
#include <server/config_startup.h>
#include <shared/types.h>

#define MAX_USERS 10

/**
 * Interpreta la línea de comandos como overrides de config_startup: solo se
 * marcan (overrides.fields) las opciones que se pasaron, así el archivo de
 * configuración y los defaults conservan el resto.
 * Los -u se guardan en users (MAX_USERS entradas), que tiene que vivir hasta
 * config_startup_initialize. Puede cortar la ejecución (-h, -v o error).
 */
void parse_args(
  i32 argc,
  char **argv,
  config_startup_options *options,
  auth_user users[MAX_USERS]
);

#endif
