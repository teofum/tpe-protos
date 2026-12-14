#ifndef SESSION_ACCESS_HEADER
#define SESSION_ACCESS_HEADER

#include <sys/socket.h>

#include <server/socks.h>
#include <shared/types.h>

#define SESSION_FIRST_ID 1u

void session_access_init(
  socks_access_info *access,
  const struct sockaddr *client_addr
);

#endif
