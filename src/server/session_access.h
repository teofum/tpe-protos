#pragma once

#include <sys/socket.h>

#include <server/socks.h>
#include <shared/types.h>

#define SESSION_FIRST_ID 1u

u64 session_access_next_id();

void session_access_init(
  socks_access_info *access,
  u64 session_id,
  const struct sockaddr *client_addr
);
