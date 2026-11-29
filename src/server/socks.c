#include <assert.h>
#include <stdlib.h>
#include <sys/socket.h>

#include <shared/buffer.h>
#include <shared/netutils.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "socks.h"

/* -- Types ----------------------------------------------------------------- */

typedef enum {
  ST_AWAIT_GREETING,
  ST_AWAIT_AUTH,
  ST_REQUEST,
  ST_RESOLVE,
  ST_CONNECT,
  ST_RELAY,
  ST_DONE,
} socks_state;

struct socks_session {
  i32 client_fd, remote_fd;
  buffer c2r, r2c;
  state_machine stm;
};

struct socks_server {
  i32 passive_fd;
  fd_selector selector;
};

/* -- Session handlers ------------------------------------------------------ */

// TODO
static fd_handler _session_handler = {
  .handle_read = NULL,
  .handle_write = NULL,
  .handle_close = NULL,
};

/* -- Session --------------------------------------------------------------- */

static socks_session *session_new(i32 client_fd) {
  assert(false); // TODO
}

static void session_destroy(socks_session *ses) {
  assert(false); // TODO
}

/* -- Passive socket handlers ----------------------------------------------- */

static void _passive_accept(selector_key *key) {
  struct sockaddr client_addr;
  socklen_t client_addr_len = sizeof(client_addr);

  i32 client_fd = accept(key->fd, &client_addr, &client_addr_len);
  if (client_fd == -1) goto on_error;

  socks_session *session = session_new(client_fd);
  if (!session) goto on_error;

  selector_status ss =
    selector_register(key->s, client_fd, &_session_handler, OP_READ, session);
  if (ss != SELECTOR_SUCCESS) goto on_error;
  return;

on_error:
  if (client_fd != -1) close(client_fd);
  if (session) session_destroy(session);
}

static fd_handler _passive_handler = {
  .handle_read = _passive_accept,
  .handle_write = NULL,
  .handle_close = NULL,
};

/* -- Server lifecycle ------------------------------------------------------ */

socks_server *socks_init(fd_selector s) {
  assert(s != NULL); // Obviously

  // Initialize passive socket to accept connections
  i32 passive = socket(AF_INET, SOCK_STREAM, 0);
  if (passive == -1) goto on_error;

  struct sockaddr srv_addr;
  if (!build_sockaddr("127.0.0.1", 1080, &srv_addr)) goto on_error;
  if (bind(passive, &srv_addr, sizeof(srv_addr)) != 0) goto on_error;
  if (listen(passive, 10) != 0) goto on_error;

  selector_fd_set_nio(passive);

  // Register the passive socket with the selector
  selector_status ss =
    selector_register(s, passive, &_passive_handler, OP_READ, NULL);
  if (ss != SELECTOR_SUCCESS) goto on_error;

  // Create the server
  socks_server *srv = new (socks_server);
  *srv = (socks_server) {
    .passive_fd = passive,
    .selector = s,
  };

  return srv;

on_error:
  if (passive != -1) close(passive);
  return NULL;
}

void socks_shutdown(socks_server *srv) {
  close(srv->passive_fd);
  selector_unregister_fd(srv->selector, srv->passive_fd);
  // free(srv->sessions);
  free(srv);
}
