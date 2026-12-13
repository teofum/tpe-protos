#include <string.h>

#include <shared/netutils.h>

#include "session_access.h"

static u64 next_session_id = SESSION_FIRST_ID;

static u64 _next_session_id() {
  return next_session_id++;
}

static void
_copy_sockaddr_to_address(socks_address *out, const struct sockaddr *in) {
  if (!copy_inet_sockaddr(&out->sa, in)) return;
  out->type = in->sa_family == AF_INET6 ? S5ADDR_IPV6 : S5ADDR_IPV4;
}

void session_access_init(
  socks_access_info *access,
  const struct sockaddr *client_addr
) {
  memset(access, 0, sizeof *access);
  access->session_id = _next_session_id();
  access->auth_result = AUTH_INVALID_CREDENTIAL;
  _copy_sockaddr_to_address(&access->client, client_addr);
}
