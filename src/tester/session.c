#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <shared/auth.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/socks_types.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "session.h"
#include "workload.h"

#define SESSION_OUT_MAX 600
#define SESSION_IN_MAX 600
#define RELAY_SCRATCH_SIZE 8192
#define DNS_QUERY_ID_SIZE 2

typedef enum {
  PH_CONNECTING,
  PH_GREETING_SEND,
  PH_GREETING_RECV,
  PH_AUTH_SEND,
  PH_AUTH_RECV,
  PH_REQUEST_SEND,
  PH_REPLY_RECV,
  PH_REAL_SEND,
  PH_REAL_RECV,
  PH_RELAY_SHORT,
  PH_RELAY_PERSISTENT,
} session_phase;

struct session {
  tester *t;
  i32 fd;
  usize list_idx;
  controller_kind owner;
  session_kind kind;
  session_phase ph;

  u8 user_index;
  u8 abort_mode;
  bool abort_after_send;
  bool abort_after_greeting;

  u8 out[SESSION_OUT_MAX];
  usize out_len, out_off;
  u8 in[SESSION_IN_MAX];
  usize in_len;

  u64 send_total;
  u64 send_done;
  u64 recv_done;

  u8 dns_id[DNS_QUERY_ID_SIZE];
  u64 deadline_ms;
};

static void session_end(session *s, bool ok);
static void session_after_connect(session *s);
static void session_after_reply_ok(session *s);

static bool session_is_invalid(session_kind kind) {
  switch (kind) {
  case SK_SHORT_BAD_AUTH:
  case SK_SHORT_CONNECT_REFUSED:
  case SK_SHORT_NO_METHODS:
  case SK_SHORT_BAD_REQUEST:
  case SK_SHORT_ABORT_EARLY:
    return true;
  default:
    return false;
  }
}

static void session_set_interest(session *s, fd_interest interest) {
  selector_set_interest(s->t->selector, s->fd, interest);
}

static void session_unlist(session *s) {
  tester *t = s->t;
  usize n = da_size(&t->sessions);
  if (s->list_idx >= n) return;
  if (s->list_idx != n - 1) {
    session *last = *da_get(&t->sessions, n - 1);
    *da_get(&t->sessions, s->list_idx) = last;
    last->list_idx = s->list_idx;
  }
  da_pop(&t->sessions);
  s->list_idx = (usize) -1;
}

static void session_close_handler(selector_key *key) {
  session *s = key->data;
  if (s->fd >= 0) close(s->fd);
  session_unlist(s);
  free(s);
}

static void session_report_end(session *s, bool ok) {
  tester *t = s->t;
  assert(t->active > 0);
  t->active--;
  t->completed++;
  if (!ok) t->errors++;
  workload_session_ended(t, s->owner);
}

static void session_end(session *s, bool ok) {
  session_report_end(s, ok);
  selector_unregister_fd(s->t->selector, s->fd);
}

static void session_discard(session *s) {
  session_report_end(s, false);
  if (s->fd >= 0) close(s->fd);
  free(s);
}

static int session_fill_in(session *s, usize cap) {
  if (s->in_len >= cap) return 1;
  isize n = recv(s->fd, s->in + s->in_len, cap - s->in_len, 0);
  if (n > 0) {
    s->in_len += (usize) n;
    return 1;
  }
  if (n == 0) return 0;
  if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return -1;
  return -2;
}

static void session_on_eof(session *s) {
  session_end(s, session_is_invalid(s->kind));
}

static void session_build_greeting(session *s) {
  s->out_off = 0;
  if (s->kind == SK_SHORT_NO_METHODS) {
    u64 variant = tester_rng_next(s->t) % 3;
    if (variant == 0) {
      const u8 greeting[] = {5, 1, 0};
      memcpy(s->out, greeting, sizeof greeting);
      s->out_len = sizeof greeting;
    } else if (variant == 1) {
      const u8 greeting[] = {5, 2, 0, 1};
      memcpy(s->out, greeting, sizeof greeting);
      s->out_len = sizeof greeting;
    } else {
      const u8 greeting[] = {5, 1, 0xFF};
      memcpy(s->out, greeting, sizeof greeting);
      s->out_len = sizeof greeting;
    }
  } else {
    const u8 greeting[] = {5, 1, 2};
    memcpy(s->out, greeting, sizeof greeting);
    s->out_len = sizeof greeting;
  }
  s->ph = PH_GREETING_SEND;
  session_set_interest(s, OP_WRITE);
}

static void session_build_auth(session *s) {
  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char pass[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  const tester_user *u = &s->t->args.users[s->user_index];

  strlcpy(uname, u->user, sizeof uname);
  strlcpy(pass, u->pass, sizeof pass);

  if (s->kind == SK_SHORT_BAD_AUTH) {
    if ((tester_rng_next(s->t) & 1) == 0) {
      usize len = strlen(pass);
      pass[len - 1] = pass[len - 1] == 'x' ? 'y' : 'x';
    } else {
      strlcpy(uname, "tester-no-such-user", sizeof uname);
    }
  }

  usize ulen = strlen(uname);
  usize plen = strlen(pass);
  assert(1 + 1 + ulen + 1 + plen <= sizeof s->out);
  u8 *p = s->out;
  *p++ = 1;
  *p++ = (u8) ulen;
  memcpy(p, uname, ulen);
  p += ulen;
  *p++ = (u8) plen;
  memcpy(p, pass, plen);
  p += plen;
  s->out_off = 0;
  s->out_len = (usize) (p - s->out);
  s->ph = PH_AUTH_SEND;
  session_set_interest(s, OP_WRITE);
}

static void session_put_port(u8 *p, u16 port) {
  port = htons(port);
  memcpy(p, &port, sizeof port);
}

static void session_build_request(session *s) {
  u8 *p = s->out;

  if (s->kind == SK_SHORT_BAD_REQUEST) {
    p[0] = 5;
    p[2] = 0;
    if (tester_rng_next(s->t) & 1) {
      // Unsupported BIND command.
      p[1] = 2;
      p[3] = S5ADDR_IPV4;
    } else {
      // Unknown address type.
      p[1] = 1;
      p[3] = 9;
    }
    p[4] = 127;
    p[5] = 0;
    p[6] = 0;
    p[7] = 1;
    session_put_port(p + 8, 80);
    s->out_len = 10;
  } else {
    const char *domain = NULL;
    u8 ipv4[4] = {127, 0, 0, 1};
    u16 port = s->t->echo_port;

    switch (s->kind) {
    case SK_SHORT_CONNECT_REFUSED:
      port = s->t->refused_port;
      if ((tester_rng_next(s->t) % 4) == 0) domain = "localhost";
      break;
    case SK_HTTP:
      domain = "google.com";
      port = 80;
      break;
    case SK_DNS:
      ipv4[0] = 1;
      ipv4[1] = 1;
      ipv4[2] = 1;
      ipv4[3] = 1;
      port = 53;
      break;
    case SK_PERSISTENT:
      port = s->t->echo_port;
      break;
    default:
      port = s->t->echo_port;
      if ((tester_rng_next(s->t) % 7) == 0) domain = "localhost";
      break;
    }

    p[0] = 5;
    p[1] = 1;
    p[2] = 0;
    p += 3;
    if (domain != NULL) {
      usize len = strlen(domain);
      *p++ = S5ADDR_DNAME;
      *p++ = (u8) len;
      memcpy(p, domain, len);
      p += len;
    } else {
      *p++ = S5ADDR_IPV4;
      memcpy(p, ipv4, 4);
      p += 4;
    }
    session_put_port(p, port);
    p += 2;
    s->out_len = (usize) (p - s->out);
  }

  s->out_off = 0;
  s->ph = PH_REQUEST_SEND;
  session_set_interest(s, OP_WRITE);
}

static void session_build_http_request(session *s) {
  static const char req[] =
    "GET / HTTP/1.0\r\nHost: google.com\r\nConnection: close\r\n\r\n";
  usize len = sizeof req - 1;
  assert(len <= sizeof s->out);
  memcpy(s->out, req, len);
  s->out_off = 0;
  s->out_len = len;
  s->ph = PH_REAL_SEND;
  session_set_interest(s, OP_WRITE);
}

static void session_build_dns_query(session *s) {
  static const char qname[] = "\7example\3com";
  u16 id = (u16) (tester_rng_next(s->t) & 0xFFFF);
  s->dns_id[0] = (u8) (id >> 8);
  s->dns_id[1] = (u8) (id & 0xFF);

  u8 *p = s->out;
  usize body_len = 12 + sizeof qname + 4;
  u16 net_len = htons((u16) body_len);
  memcpy(p, &net_len, sizeof net_len);
  p += 2;
  *p++ = s->dns_id[0];
  *p++ = s->dns_id[1];
  *p++ = 0x01; // RD
  *p++ = 0x00;
  *p++ = 0x00;
  *p++ = 0x01;     // QDCOUNT=1
  memset(p, 0, 6); // AN/NS/AR counts
  p += 6;
  memcpy(p, qname, sizeof qname);
  p += sizeof qname;
  *p++ = 1; // QTYPE A
  *p++ = 0;
  *p++ = 1; // QCLASS IN
  *p++ = 0;
  s->out_off = 0;
  s->out_len = (usize) (p - s->out);
  s->ph = PH_REAL_SEND;
  session_set_interest(s, OP_WRITE);
}

static void session_after_reply_ok(session *s) {
  switch (s->kind) {
  case SK_PERSISTENT:
    s->deadline_ms = tester_now_ms() + s->t->args.timeout_ms;
    s->ph = PH_RELAY_PERSISTENT;
    session_set_interest(s, OP_READ | OP_WRITE);
    break;
  case SK_HTTP:
    session_build_http_request(s);
    break;
  case SK_DNS:
    session_build_dns_query(s);
    break;
  default:
    s->send_total =
      tester_rng_range(s->t, s->t->args.data_min, s->t->args.data_max);
    s->send_done = 0;
    s->recv_done = 0;
    s->in_len = 0;
    s->ph = PH_RELAY_SHORT;
    session_set_interest(s, OP_READ | OP_WRITE);
    break;
  }
}

static void session_after_connect(session *s) {
  i32 err = 0;
  socklen_t len = sizeof err;
  if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0) {
    session_end(s, false);
    return;
  }

  if (s->kind == SK_SHORT_ABORT_EARLY) {
    if (s->abort_mode == 0) {
      session_end(s, true);
      return;
    }
    if (s->abort_mode == 1) {
      s->out[0] = 5;
      s->out[1] = 1;
      s->out_off = 0;
      s->out_len = 2;
      s->abort_after_send = true;
      s->ph = PH_GREETING_SEND;
      session_set_interest(s, OP_WRITE);
      return;
    }
    s->abort_after_greeting = true;
  }

  session_build_greeting(s);
}

static bool session_flush_out(session *s, u64 *sent_now) {
  *sent_now = 0;
  while (s->out_off < s->out_len) {
    isize n =
      send(s->fd, s->out + s->out_off, s->out_len - s->out_off, MSG_NOSIGNAL);
    if (n > 0) {
      s->out_off += (usize) n;
      *sent_now += (u64) n;
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
    return false;
  }
  return true;
}

static void session_out_flushed(session *s) {
  switch (s->ph) {
  case PH_GREETING_SEND:
    if (s->abort_after_send) {
      session_end(s, true);
      return;
    }
    s->ph = PH_GREETING_RECV;
    s->in_len = 0;
    session_set_interest(s, OP_READ);
    break;
  case PH_AUTH_SEND:
    s->ph = PH_AUTH_RECV;
    s->in_len = 0;
    session_set_interest(s, OP_READ);
    break;
  case PH_REQUEST_SEND:
    s->ph = PH_REPLY_RECV;
    s->in_len = 0;
    session_set_interest(s, OP_READ);
    break;
  case PH_REAL_SEND:
    s->ph = PH_REAL_RECV;
    s->in_len = 0;
    session_set_interest(s, OP_READ);
    break;
  default:
    break;
  }
}

static void session_greeting_received(session *s) {
  if (s->in_len < 2) return;
  if (s->abort_after_greeting) {
    session_end(s, true);
    return;
  }
  if (s->kind == SK_SHORT_NO_METHODS) {
    session_end(s, s->in[0] == 5 && s->in[1] == 0xFF);
    return;
  }
  if (s->in[0] != 5 || s->in[1] != 2) {
    session_end(s, false);
    return;
  }
  session_build_auth(s);
}

static void session_auth_received(session *s) {
  if (s->in_len < 2) return;
  if (s->kind == SK_SHORT_BAD_AUTH) {
    session_end(s, s->in[0] == 1 && s->in[1] != 0);
    return;
  }
  if (s->in[0] != 1 || s->in[1] != 0) {
    session_end(s, false);
    return;
  }
  session_build_request(s);
}

static void session_reply_received(session *s) {
  if (s->in_len < 4) return;
  if (s->in[0] != 5) {
    session_end(s, false);
    return;
  }

  usize reply_len;
  switch (s->in[3]) {
  case S5ADDR_IPV4:
    reply_len = 10;
    break;
  case S5ADDR_IPV6:
    reply_len = 22;
    break;
  case S5ADDR_DNAME:
    if (s->in_len < 5) return;
    reply_len = 7 + s->in[4];
    break;
  default:
    session_end(s, false);
    return;
  }
  if (reply_len > sizeof s->in) {
    session_end(s, false);
    return;
  }
  if (s->in_len < reply_len) return;

  u8 rep = s->in[1];
  if (s->kind == SK_SHORT_CONNECT_REFUSED || s->kind == SK_SHORT_BAD_REQUEST) {
    session_end(s, rep != 0);
    return;
  }
  if (rep != 0) {
    session_end(s, false);
    return;
  }
  session_after_reply_ok(s);
}

static void session_short_maybe_done(session *s) {
  if (s->send_done >= s->send_total && s->recv_done >= s->send_total) {
    session_end(s, true);
  }
}

static void session_short_read(session *s) {
  u8 buf[RELAY_SCRATCH_SIZE];
  isize n = recv(s->fd, buf, sizeof buf, 0);
  if (n > 0) {
    s->recv_done += (u64) n;
    s->t->recv_bytes += (u64) n;
    session_short_maybe_done(s);
    return;
  }
  if (n == 0) {
    session_end(
      s,
      s->send_done >= s->send_total && s->recv_done >= s->send_total
    );
    return;
  }
  if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
  session_end(s, false);
}

static void session_short_write(session *s) {
  if (s->send_done >= s->send_total) return;
  usize remaining =
    (usize) min(s->send_total - s->send_done, (u64) TESTER_PATTERN_SIZE);
  isize n = send(s->fd, s->t->pattern, remaining, MSG_NOSIGNAL);
  if (n > 0) {
    s->send_done += (u64) n;
    s->t->sent_bytes += (u64) n;
    if (s->kind == SK_SHORT_ABRUPT) {
      session_end(s, true);
      return;
    }
    if (s->send_done >= s->send_total) {
      selector_clear_interest(s->t->selector, s->fd, OP_WRITE);
    }
    session_short_maybe_done(s);
    return;
  }
  if (n == 0) {
    session_end(s, false);
    return;
  }
  if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
  session_end(s, false);
}

static void session_persistent_read(session *s) {
  u8 buf[RELAY_SCRATCH_SIZE];
  isize n = recv(s->fd, buf, sizeof buf, 0);
  if (n > 0) {
    s->t->recv_bytes += (u64) n;
    s->deadline_ms = tester_now_ms() + s->t->args.timeout_ms;
    return;
  }
  if (n == 0) {
    session_end(s, false);
    return;
  }
  if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
  session_end(s, false);
}

static void session_persistent_write(session *s) {
  isize n = send(s->fd, s->t->pattern, TESTER_PATTERN_SIZE, MSG_NOSIGNAL);
  if (n > 0) {
    s->t->sent_bytes += (u64) n;
    s->deadline_ms = tester_now_ms() + s->t->args.timeout_ms;
    return;
  }
  if (n == 0) {
    session_end(s, false);
    return;
  }
  if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
  session_end(s, false);
}

static void session_real_recv(session *s) {
  if (s->in_len >= sizeof s->in) {
    session_end(s, false);
    return;
  }
  isize n = recv(s->fd, s->in + s->in_len, sizeof s->in - s->in_len, 0);
  if (n > 0) {
    s->in_len += (usize) n;
    s->t->recv_bytes += (u64) n;

    if (s->kind == SK_HTTP) {
      if (s->in_len >= 5) { session_end(s, memcmp(s->in, "HTTP/", 5) == 0); }
      return;
    }

    if (s->in_len >= 14) {
      u16 payload_len = (u16) (((u16) s->in[0] << 8) | s->in[1]);
      bool ok = payload_len >= 12 && s->in[2] == s->dns_id[0] &&
                s->in[3] == s->dns_id[1] && (s->in[4] & 0x80) != 0;
      session_end(s, ok);
    }
    return;
  }
  if (n == 0) {
    session_end(s, false);
    return;
  }
  if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
  session_end(s, false);
}

static void session_read_handler(selector_key *key) {
  session *s = key->data;

  switch (s->ph) {
  case PH_GREETING_RECV:
  case PH_AUTH_RECV:
  case PH_REPLY_RECV: {
    usize cap = (s->ph == PH_REPLY_RECV) ? sizeof s->in : 2;
    int r = session_fill_in(s, cap);
    if (r == -1) return;
    if (r == 0) {
      session_on_eof(s);
      return;
    }
    if (r == -2) {
      session_end(s, false);
      return;
    }
    if (s->ph == PH_GREETING_RECV)
      session_greeting_received(s);
    else if (s->ph == PH_AUTH_RECV)
      session_auth_received(s);
    else
      session_reply_received(s);
    return;
  }
  case PH_REAL_RECV:
    session_real_recv(s);
    return;
  case PH_RELAY_SHORT:
    session_short_read(s);
    return;
  case PH_RELAY_PERSISTENT:
    session_persistent_read(s);
    return;
  default:
    return;
  }
}

static void session_write_handler(selector_key *key) {
  session *s = key->data;

  switch (s->ph) {
  case PH_CONNECTING:
    session_after_connect(s);
    return;
  case PH_GREETING_SEND:
  case PH_AUTH_SEND:
  case PH_REQUEST_SEND:
  case PH_REAL_SEND: {
    u64 sent = 0;
    if (!session_flush_out(s, &sent)) {
      session_end(s, false);
      return;
    }
    if (s->ph == PH_REAL_SEND) s->t->sent_bytes += sent;
    if (s->out_off < s->out_len) return;
    session_out_flushed(s);
    return;
  }
  case PH_RELAY_SHORT:
    session_short_write(s);
    return;
  case PH_RELAY_PERSISTENT:
    session_persistent_write(s);
    return;
  default:
    return;
  }
}

static const fd_handler session_handler = {
  .handle_read = session_read_handler,
  .handle_write = session_write_handler,
  .handle_block = NULL,
  .handle_close = session_close_handler,
};

void session_start(tester *t, controller_kind owner, session_kind kind) {
  session *s = new(session);
  s->t = t;
  s->fd = -1;
  s->list_idx = (usize) -1;
  s->owner = owner;
  s->kind = kind;
  s->ph = PH_CONNECTING;
  s->user_index = (u8) (tester_rng_next(t) % t->args.n_users);
  s->abort_mode = (u8) (tester_rng_next(t) % 3);
  s->deadline_ms = tester_now_ms() + t->args.timeout_ms;

  t->started++;
  t->active++;
  workload_session_started(t, owner);

  i32 fd = socket(t->socks_sa.ss_family, SOCK_STREAM, 0);
  if (fd == -1) {
    session_discard(s);
    return;
  }
  s->fd = fd;
  if (selector_fd_set_nio(fd) != 0) {
    session_discard(s);
    return;
  }

  i32 res = connect(fd, (struct sockaddr *) &t->socks_sa, t->socks_sa_len);
  if (res == -1 && errno != EINPROGRESS && errno != EINTR) {
    session_discard(s);
    return;
  }

  selector_status ss =
    selector_register(t->selector, fd, &session_handler, OP_WRITE, s);
  if (ss != SELECTOR_SUCCESS) {
    session_discard(s);
    return;
  }

  s->list_idx = da_size(&t->sessions);
  da_push(&t->sessions, &s);
}

void session_sweep_timeouts(tester *t, u64 now_ms) {
  for (usize i = da_size(&t->sessions); i > 0; i--) {
    session *s = *da_get(&t->sessions, i - 1);
    if (s->deadline_ms != 0 && now_ms >= s->deadline_ms) {
      session_end(s, false);
    }
  }
}
