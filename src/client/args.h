#ifndef CLIENT_ARGS_H
#define CLIENT_ARGS_H

#include <shared/types.h>

/**
 * Interpreta la línea de comandos del cliente de administración.
 * Deja en address y port la dirección y puerto del servicio de administración
 * (por defecto 127.0.0.1:1081). Puede cortar la ejecución (-h o error).
 */
void client_parse_args(i32 argc, char **argv, const char **address, u16 *port);

#endif
