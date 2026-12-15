#include <errno.h>
#include <sys/socket.h>

#include <shared/netutils.h>
#include <shared/selector.h>

#include "init.h"

i32 init_passive(
  const char *addr,
  u16 port,
  fd_selector s,
  fd_handler *handler,
  void *data
) {
  i32 passive = -1;
  struct sockaddr_storage sa;
  socklen_t len;
  if (!build_sockaddr(addr, port, &sa, &len)) {
    errno = EINVAL;
    goto on_error;
  }

  passive = socket(sa.ss_family, SOCK_STREAM, 0);
  if (passive == -1) goto on_error;
  if (selector_fd_set_nio(passive) != 0) goto on_error;

  // Allow restarting the server right away (port in TIME_WAIT)
  i32 reuse = 1;
  setsockopt(passive, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

  if (bind(passive, (struct sockaddr *) &sa, len) != 0) goto on_error;
  if (listen(passive, SOMAXCONN) != 0) goto on_error;

  // Register the passive socket with the selector
  selector_status ss = selector_register(s, passive, handler, OP_READ, data);
  if (ss != SELECTOR_SUCCESS) {
    switch (ss) {
    case SELECTOR_ENOMEM:
      errno = ENOMEM;
      break;
    case SELECTOR_MAXFD:
      errno = EMFILE;
      break;
    case SELECTOR_FDINUSE:
      errno = EBUSY;
      break;
    default:
      errno = EINVAL;
      break;
    }
    goto on_error;
  }

  return passive;

on_error:
  if (passive != -1) {
    int number = errno;
    close(passive);
    errno = number;
  }
  return -1;
}
