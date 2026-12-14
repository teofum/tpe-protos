#ifndef NETUTILS_H_CTCyWGhkVt1pazNytqIRptmAi5U
#define NETUTILS_H_CTCyWGhkVt1pazNytqIRptmAi5U

#include <netinet/in.h>

#include "buffer.h"
#include "types.h"

#define SOCKADDR_TO_HUMAN_MIN (INET6_ADDRSTRLEN + 5 + 1)

/**
 * Describe de forma humana un sockaddr:
 *
 * @param buff     el buffer de escritura
 * @param buffsize el tamaño del buffer  de escritura
 *
 * @param af    address family
 * @param addr  la dirección en si
 * @param nport puerto en network byte order
 *
 */
const char *sockaddr_to_human(
  char *buff,
  const size_t buffsize,
  const struct sockaddr *addr
);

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

/**
 * Escribe n bytes de buff en fd de forma bloqueante
 *
 * Retorna 0 si se realizó sin problema y errno si hubo problemas
 */
int sock_blocking_write(const int fd, buffer *b);

/**
 * copia todo el contenido de source a dest de forma bloqueante.
 *
 * Retorna 0 si se realizó sin problema y errno si hubo problemas
 */
int sock_blocking_copy(const int source, const int dest);

#endif
