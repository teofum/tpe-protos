#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "state_connect.h"

/* -- Internal state -------------------------------------------------------- */

struct sd_connect {
  u32 next_addr;
};

static sd_connect *_sd_init() {
  sd_connect *sd = new(sd_connect);
  sd->next_addr = 0;
  return sd;
}

static void _sd_destroy(sd_connect *sd) {
  if (!sd) return;
  free(sd);
}

/* -- Connection ------------------------------------------------------------ */

static socks_state _connect(socks_session *session, selector_key *key) {
  sd_connect *sd = session->state_data.connect;

  u32 active_addr = 0;
  bool immediate_success = false;
  while (sd->next_addr < session->addr_count) {
    active_addr = sd->next_addr++;
    immediate_success = false;

    const socks_address *addr = &session->addrs[active_addr];
    assert(addr->type != S5ADDR_DNAME);

    // Create remote socket and set nonblocking
    i32 remote_fd = socket(addr->sa.sa_family, SOCK_STREAM, 0);
    if (remote_fd == -1 || selector_fd_set_nio(remote_fd) == -1) {
      session->request_status = S5R_SERVFAIL;
      if (remote_fd != -1) close(remote_fd);
      continue;
    }

    // Connect remote socket
    usize addr_size =
      addr->type == S5ADDR_IPV6 ? sizeof(addr->ipv6) : sizeof(addr->ipv4);
    i32 res = connect(remote_fd, &addr->sa, addr_size);
    if (res == 0) {
      session->request_status = S5R_SUCCESS;
      immediate_success = true;
    } else {
      switch (errno) {
      case EINPROGRESS:
        session->request_status = S5R_SUCCESS;
        break;
      case EHOSTUNREACH:
        session->request_status = S5R_UNREACHABLE_HOST;
        break;
      case ENETUNREACH:
        session->request_status = S5R_UNREACHABLE_NETWORK;
        break;
      case ECONNREFUSED:
        session->request_status = S5R_CONN_REFUSED;
        break;
      default:
        session->request_status = S5R_SERVFAIL;
        break;
      }
    }

    if (session->request_status != S5R_SUCCESS) {
      close(remote_fd);
      continue;
    }

    // Successful connection: add remote to session and register
    fd_interest interest = immediate_success ? OP_NOOP : OP_WRITE;
    if (!session_add_remote(session, key->s, remote_fd, interest)) {
      session->request_status = S5R_SERVFAIL;
      continue;
    };

    session->access.connected_addr = *addr;
    session->timeout_restart = true; // New attempt: new connect deadline
    break;
  }

  // On error, jump to error response
  if (session->request_status != S5R_SUCCESS) {
    free(session->addrs);
    session->addr_count = 0;
    session->addrs = NULL;
    return ST_SOCKS_REPLY;
  }

  // Otherwise wait for remote writable, except for rare immediate-success case
  return immediate_success ? ST_SOCKS_REPLY : ST_CONNECT;
}

static socks_state _confirm(socks_session *session, selector_key *key) {
  i32 err = 0;
  socklen_t len = sizeof(err);
  i32 res = getsockopt(session->remote_fd, SOL_SOCKET, SO_ERROR, &err, &len);
  if (res != 0) err = errno;

  socks_address bnd_addr = {0};
  if (!err) {
    len = sizeof(struct sockaddr_in6);
    res =
      getsockname(session->remote_fd, (struct sockaddr *) &bnd_addr.sa, &len);
    if (res != 0) err = errno;
  }

  // Successful connection: jump to reply state
  if (!err) {
    bnd_addr.type =
      bnd_addr.sa.sa_family == AF_INET6 ? S5ADDR_IPV6 : S5ADDR_IPV4;

    free(session->addrs);
    session->addr_count = 1;
    session->addrs = new_array(socks_address, 1);
    session->addrs[0] = bnd_addr;

    return ST_SOCKS_REPLY;
  }

  // Error: clean up
  selector_unregister_fd(key->s, session->remote_fd);
  close(session->remote_fd);
  session->remote_fd = -1;

  // If there are more addresses, try connecting to those
  sd_connect *sd = session->state_data.connect;
  if (sd->next_addr < session->addr_count) {
    selector_set_interest(key->s, session->client_fd, OP_WRITE);
    return ST_CONNECT;
  }

  // Otherwise, set the error status and jump to reply state
  switch (err) {
  case EHOSTUNREACH:
    session->request_status = S5R_UNREACHABLE_HOST;
    break;
  case ENETUNREACH:
    session->request_status = S5R_UNREACHABLE_NETWORK;
    break;
  case ECONNREFUSED:
    session->request_status = S5R_CONN_REFUSED;
    break;
  default:
    session->request_status = S5R_SERVFAIL;
    break;
  }

  free(session->addrs);
  session->addr_count = 0;
  session->addrs = NULL;
  return ST_SOCKS_REPLY;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_connect_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Check invariants
  assert(session->addr_count >= 1);

  // State data MUST be null on handoff
  assert(session->state_data.connect == NULL);
  session->state_data.connect = _sd_init();

  // The state machine API is designed around the idea that arrival/departure
  // handlers should not do fallible work; we use a writable event on the client
  // FD as the place to do the connection and dispatch the correct state.
  selector_set_interest_key(key, OP_WRITE);
}

void sh_connect_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  sd_connect *sd = session->state_data.connect;

  _sd_destroy(sd);
  session->state_data.connect = NULL;
}

socks_state sh_connect_write(selector_key *key) {
  socks_session *session = get_session(key);

  selector_set_interest_key(key, OP_NOOP);
  socks_state next;
  if (key->fd == session->client_fd) {
    next = _connect(session, key);
  } else if (key->fd == session->remote_fd) {
    next = _confirm(session, key);
  } else {
    assert(false); // Unreachable
    return ST_ERROR;
  }

  if (next == ST_SOCKS_REPLY && session->request_status == S5R_SUCCESS) {
    assert(session->remote_fd != -1);
  }
  return next;
}

socks_state sh_connect_timeout(selector_key *key) {
  socks_session *session = get_session(key);
  sd_connect *sd = session->state_data.connect;

  // Abort the attempt in flight, if any
  if (session->remote_fd != -1) {
    selector_unregister_fd(key->s, session->remote_fd);
    close(session->remote_fd);
    session->remote_fd = -1;
  }

  // More addresses: try the next one on the next client writable event
  if (sd->next_addr < session->addr_count) {
    selector_set_interest(key->s, session->client_fd, OP_WRITE);
    return ST_CONNECT;
  }

  // No address answered in time: reply TTL expired
  session->request_status = S5R_TTL_EXPIRED;
  free(session->addrs);
  session->addr_count = 0;
  session->addrs = NULL;
  return ST_SOCKS_REPLY;
}
