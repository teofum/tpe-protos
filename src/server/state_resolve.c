#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/time_utils.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "state_resolve.h"

// Portability for macOS systems: macOS defines AI_UNUSABLE to mean "no flags"
// and 0 defaults to AI_ADDRCONFIG | AI_V4MAPPED_CFG; on Linux/BSD 0 means "no
// flags" as expected.
#ifndef AI_UNUSABLE
#define AI_UNUSABLE 0
#endif

// Similar portability stuff; macOS defines NODATA and ADDRFAMILY, Linux does
// not.
#ifndef EAI_NODATA
#define EAI_NODATA EAI_NONAME
#endif

#ifndef EAI_ADDRFAMILY
#define EAI_ADDRFAMILY EAI_NONAME
#endif

/* -- DNS Resolution -------------------------------------------------------- */

static void _resolve(selector_key *key) {
  socks_session *session = get_session(key);

  struct addrinfo *out = NULL;
  struct addrinfo hints = {
    .ai_family = AF_UNSPEC,
    .ai_socktype = SOCK_STREAM,
    .ai_protocol = IPPROTO_TCP,
    // Default ADDRCONFIG may hide valid addresses; this also makes IPv6 only
    // remotes fail with a more accurate network unreachable if the server
    // doesn't have IPv6 configured.
    .ai_flags = AI_UNUSABLE,
  };

  i32 res = getaddrinfo(session->fqdn, NULL, &hints, &out);
  free(session->fqdn);
  session->fqdn = NULL;

  if (res != 0) {
    if (res == EAI_NONAME || res == EAI_NODATA || res == EAI_ADDRFAMILY) {
      session->request_status = S5R_UNREACHABLE_HOST;
    } else {
      session->request_status = S5R_SERVFAIL;
    }
    goto end;
  }

  for (struct addrinfo *ai = out; ai; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET || ai->ai_family == AF_INET6) {
      session->addr_count++;
    }
  }
  if (session->addr_count == 0) {
    session->request_status = S5R_SERVFAIL;
    goto end;
  }
  session->addrs = new_array(socks_address, session->addr_count);

  u32 idx = 0;
  for (struct addrinfo *ai = out; ai; ai = ai->ai_next) {
    if (ai->ai_family == AF_INET6) {
      socks_address *addr = &session->addrs[idx++];
      addr->type = S5ADDR_IPV6;
      memcpy(&addr->ipv6, ai->ai_addr, ai->ai_addrlen);
      addr->ipv6.sin6_port = htons(session->port);
    } else if (ai->ai_family == AF_INET) {
      socks_address *addr = &session->addrs[idx++];
      addr->type = S5ADDR_IPV4;
      memcpy(&addr->ipv4, ai->ai_addr, ai->ai_addrlen);
      addr->ipv4.sin_port = htons(session->port);
    }
  }

end:
  if (out) freeaddrinfo(out);
  // TODO: Handle selector_notify_block failure; the session would otherwise be
  // left blocked forever.
  selector_notify_block(key->s, key->fd);
  free(key);
}

static void *_resolve_thread(void *key) {
  _resolve((selector_key *) key);
  return NULL;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_resolve_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Check invariants
  assert(session->addr_count == 0);
  assert(session->fqdn != NULL);

  // Resolve doesn't need internal state

  // The state machine API is designed around the idea that arrival/departure
  // handlers should not do fallible work; we use a writable event on the client
  // FD as the place to resolve and dispatch the correct state.
  selector_set_interest_key(key, OP_WRITE);
}

void sh_resolve_end(u32 state, selector_key *key) {
  // Nothing to clean up
}

socks_state sh_resolve_write(selector_key *key) {
  socks_session *session = get_session(key);

  selector_set_interest_key(key, OP_NOOP);

  session->resolve_started_at = get_monotonic_time();
  session->did_resolve = true;

  // Spawn worker thread for DNS resolve
  pthread_t thread;
  selector_key *key_clone = new(selector_key);
  *key_clone = *key;
  i32 res = pthread_create(&thread, NULL, _resolve_thread, key_clone);
  if (res != 0) {
    free(key_clone);
    free(session->fqdn);
    session->fqdn = NULL;
    session->request_status = S5R_SERVFAIL;
    return ST_SOCKS_REPLY;
  }

  // Detach it; thread will notify selector when done
  pthread_detach(thread);
  return ST_RESOLVE;
}

socks_state sh_resolve_block(selector_key *key) {
  socks_session *session = get_session(key);
  return session->request_status == S5R_SUCCESS ? ST_CONNECT : ST_SOCKS_REPLY;
}
