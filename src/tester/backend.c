#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "backend.h"

#define ECHO_BUF_SIZE 4096

typedef struct {
  tester *t;
  i32 fd;
  u8 buf[ECHO_BUF_SIZE];
  usize len;
  usize off;
  bool eof;
} echo_conn;

static void echo_conn_close(selector_key *key) {
  echo_conn *c = key->data;
  if (c->fd >= 0) close(c->fd);
  free(c);
}

static void echo_conn_update(echo_conn *c) {
  bool want_read = !c->eof && c->len < sizeof c->buf;
  bool want_write = c->len > c->off;
  if (!want_read && !want_write) {
    selector_unregister_fd(c->t->selector, c->fd);
    return;
  }
  fd_interest interest = OP_NOOP;
  if (want_read) interest |= OP_READ;
  if (want_write) interest |= OP_WRITE;
  selector_set_interest(c->t->selector, c->fd, interest);
}

static void echo_conn_read(selector_key *key) {
  echo_conn *c = key->data;
  if (c->len < sizeof c->buf) {
    isize n = recv(c->fd, c->buf + c->len, sizeof c->buf - c->len, 0);
    if (n > 0) {
      c->len += (usize) n;
      echo_conn_update(c);
      return;
    }
    if (n == 0) {
      c->eof = true;
      echo_conn_update(c);
      return;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
      return;
    selector_unregister_fd(c->t->selector, c->fd);
  }
}

static void echo_conn_write(selector_key *key) {
  echo_conn *c = key->data;
  if (c->len <= c->off) {
    echo_conn_update(c);
    return;
  }
  isize n = send(c->fd, c->buf + c->off, c->len - c->off, MSG_NOSIGNAL);
  if (n > 0) {
    c->off += (usize) n;
    if (c->off == c->len) {
      c->off = 0;
      c->len = 0;
    }
    echo_conn_update(c);
    return;
  }
  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
    return;
  selector_unregister_fd(c->t->selector, c->fd);
}

static const fd_handler echo_conn_handler = {
  .handle_read = echo_conn_read,
  .handle_write = echo_conn_write,
  .handle_block = NULL,
  .handle_close = echo_conn_close,
};

static void echo_accept(selector_key *key) {
  tester *t = key->data;
  for (;;) {
    i32 fd = accept(t->echo_fd, NULL, NULL);
    if (fd == -1) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return;
      return;
    }
    if (selector_fd_set_nio(fd) != 0) {
      close(fd);
      continue;
    }
    echo_conn *c = new(echo_conn);
    c->t = t;
    c->fd = fd;
    selector_status ss =
      selector_register(t->selector, fd, &echo_conn_handler, OP_READ, c);
    if (ss != SELECTOR_SUCCESS) {
      close(fd);
      free(c);
    }
  }
}

static const fd_handler echo_passive_handler = {
  .handle_read = echo_accept,
  .handle_write = NULL,
  .handle_block = NULL,
  .handle_close = NULL,
};

static bool _bind_loopback(i32 *out_fd, u16 *out_port, bool do_listen) {
  i32 fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd == -1) return false;

  struct sockaddr_in addr = {
    .sin_family = AF_INET,
    .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    .sin_port = 0,
  };
  if (bind(fd, (struct sockaddr *) &addr, sizeof addr) != 0) {
    close(fd);
    return false;
  }
  socklen_t len = sizeof addr;
  if (getsockname(fd, (struct sockaddr *) &addr, &len) != 0) {
    close(fd);
    return false;
  }
  if (do_listen && listen(fd, 65535) != 0) {
    close(fd);
    return false;
  }
  *out_fd = fd;
  *out_port = ntohs(addr.sin_port);
  return true;
}

bool backend_init(tester *t) {
  t->echo_fd = -1;
  t->refused_fd = -1;
  t->echo_port = 0;
  t->refused_port = 0;

  if (!_bind_loopback(&t->echo_fd, &t->echo_port, true)) return false;
  if (selector_fd_set_nio(t->echo_fd) != 0) return false;
  if (
    selector_register(
      t->selector,
      t->echo_fd,
      &echo_passive_handler,
      OP_READ,
      t
    ) != SELECTOR_SUCCESS
  )
    return false;

  if (!_bind_loopback(&t->refused_fd, &t->refused_port, false)) return false;
  return true;
}

void backend_shutdown(tester *t) {
  if (t->echo_fd != -1) {
    selector_unregister_fd(t->selector, t->echo_fd);
    close(t->echo_fd);
    t->echo_fd = -1;
  }
  if (t->refused_fd != -1) {
    close(t->refused_fd);
    t->refused_fd = -1;
  }
}
