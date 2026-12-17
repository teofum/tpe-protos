#ifndef NETUTILS_H_CTCyWGhkVt1pazNytqIRptmAi5U
#define NETUTILS_H_CTCyWGhkVt1pazNytqIRptmAi5U

#include <netinet/in.h>
#include <stdbool.h>

#include "types.h"

/**
 * Construye un sockaddr a partir de una dirección (IPv4 o IPv6) y un puerto.
 * Escribe la dirección en ss y su tamaño real en len.
 * Retorna false si addr no es una dirección válida.
 */
bool build_sockaddr(
  const char *addr,
  u16 port,
  struct sockaddr_storage *out_ss,
  socklen_t *out_len
);

/**
 * Copia una direccion AF_INET o AF_INET6; dst debe tener lugar para un
 * sockaddr_in6. Retorna false para otras familias.
 */
bool copy_inet_sockaddr(struct sockaddr *dst, const struct sockaddr *src);

#endif
