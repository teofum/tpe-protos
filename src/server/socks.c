#include <stdlib.h>
#include <sys/socket.h>

#include <shared/buffer.h>
#include <shared/netutils.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "socks.h"

struct socks_session {
  i32 client_fd, remote_fd;
  buffer c2r, r2c;
  state_machine stm;
};

struct socks_server {
  i32 passive_fd;
  fd_selector selector;
};

static void _passive_accept(selector_key *key) {}

static fd_handler _passive_handler = {
    .handle_read = _passive_accept,
    .handle_write = NULL,
    .handle_close = NULL,
};

socks_server *socks_init() {
  // Initialize passive socket to accept connections
  i32 passive = socket(AF_INET, SOCK_STREAM, 0);
  if (passive == -1)
    goto on_error;

  struct sockaddr srv_addr;
  if (!build_sockaddr("127.0.0.1", 1080, &srv_addr))
    goto on_error;

  if (bind(passive, &srv_addr, sizeof(srv_addr)) != 0)
    goto on_error;

  if (listen(passive, 10) != 0)
    goto on_error;

  selector_fd_set_nio(passive);

  fd_selector s = selector_new(FD_SETSIZE);
  if (!s)
    goto on_error;

  selector_status ss =
      selector_register(s, passive, &_passive_handler, OP_READ, NULL);
  if (ss != SELECTOR_SUCCESS)
    goto on_error;

  socks_server *srv = new (socks_server);
  *srv = (socks_server){
      .passive_fd = passive,
      .selector = s,
  };

  return srv;

on_error:
  if (s)
    selector_destroy(s);
  if (passive != -1)
    close(passive);
  return NULL;
}

void socks_shutdown(socks_server *srv) {
  selector_destroy(srv->selector);
  close(srv->passive_fd);
  // free(srv->sessions);
  free(srv);
}
