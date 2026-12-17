#include <stdbool.h>
#include <string.h>

#include <arpa/inet.h>

#include "netutils.h"

bool build_sockaddr(
  const char *addr,
  u16 port,
  struct sockaddr_storage *out_ss,
  socklen_t *out_len
) {
  memset(out_ss, 0, sizeof(*out_ss));

  struct sockaddr_in *sin = (struct sockaddr_in *) out_ss;
  if (inet_pton(AF_INET, addr, &sin->sin_addr) == 1) {
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    *out_len = sizeof(*sin);
    return true;
  }

  struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) out_ss;
  if (inet_pton(AF_INET6, addr, &sin6->sin6_addr) == 1) {
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(port);
    *out_len = sizeof(*sin6);
    return true;
  }

  return false;
}

bool copy_inet_sockaddr(struct sockaddr *dst, const struct sockaddr *src) {
  switch (src->sa_family) {
  case AF_INET:
    memcpy(dst, src, sizeof(struct sockaddr_in));
    return true;
  case AF_INET6:
    memcpy(dst, src, sizeof(struct sockaddr_in6));
    return true;
  default:
    return false;
  }
}
