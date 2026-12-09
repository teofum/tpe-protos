#include <string.h>

#include "session_access.h"

static u64 next_session_id = SESSION_FIRST_ID;

u64 session_access_next_id() {
  return next_session_id++;
}

static void
_copy_sockaddr_to_address(socks_address *out, const struct sockaddr *in) {
  switch (in->sa_family) {
  case AF_INET:
    out->type = S5ADDR_IPV4;
    memcpy(&out->ipv4, in, sizeof out->ipv4);
    break;
  case AF_INET6:
    out->type = S5ADDR_IPV6;
    memcpy(&out->ipv6, in, sizeof out->ipv6);
    break;
  default:
    break;
  }
}

void session_access_init(
  socks_access_info *access,
  u64 session_id,
  const struct sockaddr *client_addr
) {
  memset(access, 0, sizeof *access);
  access->session_id = session_id;
  _copy_sockaddr_to_address(&access->client, client_addr);
}
