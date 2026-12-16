#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <server/access_log.h>
#include <server/config.h>
#include <server/init.h>
#include <server/metrics_store.h>
#include <server/session_access.h>
#include <server/session_buffers.h>
#include <server/session_close.h>
#include <server/state_auth.h>
#include <server/state_auth_reply.h>
#include <server/state_connect.h>
#include <server/state_hello.h>
#include <server/state_hello_reply.h>
#include <server/state_relay.h>
#include <server/state_reply.h>
#include <server/state_request.h>
#include <server/state_resolve.h>
#include <shared/buffer.h>
#include <shared/dyn_array.h>
#include <shared/mem.h>
#include <shared/netutils.h>
#include <shared/selector.h>
#include <shared/stm.h>
#include <shared/time_utils.h>
#include <shared/types.h>

#include "socks.h"

#define MS_PER_SECOND 1000ll
#define NS_PER_MS 1000000ll

/* -- Types ----------------------------------------------------------------- */

struct socks_server {
  i32 passive_fd;
  fd_selector selector;
  dyn_array(socks_session *) sessions;
};

static bool server_shutting_down;

/* -- Timeout policy -------------------------------------------------------- */

typedef enum {
  TP_NONE,      // No timeout in this state
  TP_KEEP,      // Keep the previous state's deadline (same phase)
  TP_HANDSHAKE, // New deadline: handshake_timeout_seconds
  TP_CONNECT,   // New deadline: connect_timeout_seconds, (DNS or per attempt)
  TP_RELAY,     // New deadline: relay_timeout_seconds, restarted on progress
} timeout_policy;

static const timeout_policy state_timeouts[N_SOCKS_STATES] = {
  [ST_HELLO] = TP_KEEP, // Armed in session_new
  [ST_HELLO_REPLY] = TP_KEEP,
  [ST_AUTH] = TP_HANDSHAKE,
  [ST_AUTH_REPLY] = TP_KEEP,
  [ST_REQUEST] = TP_HANDSHAKE,
  [ST_RESOLVE] = TP_CONNECT,
  [ST_CONNECT] = TP_CONNECT,
  [ST_SOCKS_REPLY] = TP_HANDSHAKE,
  [ST_RELAY] = TP_RELAY,
  [ST_ERROR] = TP_NONE,
  [ST_DONE] = TP_NONE,
};

static void session_apply_timeout(socks_session *ses, socks_state st) {
  server_config cfg = config_get();
  struct timespec now = get_monotonic_time();

  switch (state_timeouts[st]) {
  case TP_NONE:
    ses->deadline = DEADLINE_NONE;
    break;
  case TP_KEEP:
    break;
  case TP_HANDSHAKE:
    ses->deadline = deadline_after(now, cfg.handshake_timeout_seconds);
    break;
  case TP_CONNECT:
    ses->deadline = deadline_after(now, cfg.connect_timeout_seconds);
    break;
  case TP_RELAY:
    ses->deadline = deadline_after(now, cfg.relay_timeout_seconds);
    break;
  }
}


/* -- Session handlers ------------------------------------------------------ */

static void session_destroy(socks_session *ses);

static void _remember_active_state(socks_session *session) {
  session->access.last_state = stm_state(&session->stm);
}

static void session_finish(selector_key *key) {
  socks_session *session = get_session(key);
  // Unregistering the last fd invokes the close handler and frees the session.
  i32 client_fd = session->client_fd, remote_fd = session->remote_fd;
  if (client_fd != -1) { selector_unregister_fd(key->s, client_fd); }
  if (remote_fd != -1) { selector_unregister_fd(key->s, remote_fd); }
}

/** Common tail of every selector event: close the session if it finished,
 * otherwise update its deadline for the state it is in now. */
static void
session_after_event(selector_key *key, socks_state prev, socks_state st) {
  socks_session *ses = get_session(key);
  bool restart = ses->timeout_restart;
  ses->timeout_restart = false;

  if (st == ST_ERROR || st == ST_DONE) {
    session_finish(key); // Frees ses
    return;
  }
  if (st != prev || restart) { session_apply_timeout(ses, st); }
}

static void session_read_handler(selector_key *key) {
  socks_session *session = get_session(key);
  _remember_active_state(session);
  socks_state prev = stm_state(&session->stm);
  socks_state st = stm_handler_read(&session->stm, key);
  session_after_event(key, prev, st);
}

static void session_write_handler(selector_key *key) {
  socks_session *session = get_session(key);
  _remember_active_state(session);
  socks_state prev = stm_state(&session->stm);
  socks_state st = stm_handler_write(&session->stm, key);
  session_after_event(key, prev, st);
}

static void session_close_handler(selector_key *key) {
  socks_session *session = get_session(key);
  assert(session->registered_fds > 0);
  session->registered_fds--;
  if (session->registered_fds > 0) return;

  stm_handler_close(&session->stm, key);
  session_destroy(session);
}

static fd_handler session_handler = {
  .handle_read = session_read_handler,
  .handle_write = session_write_handler,
  .handle_block = NULL,
  .handle_close = session_close_handler,
};

/* -- Session states -------------------------------------------------------- */
/* Naming convention: sh_<state>_<event>
 *  sh stands for "state handler"
 *  <state> is a short name representing the state
 *  <event> is one of: begin, end, read, write, block
 * begin/end are mandatory for all states and handle transitions.
 * Each state may have one or more of read/write/block.
 */

/* Formatting is forced off below: clang-format breaks after the `=` of every
 * element of a braced initializer (except the last one), i.e. turns `[X] = {`
 * into `[X] =` + `{` on the next line. Where that brace goes is not controlled
 * by any style option, so it can't be fixed from .clang-format.
 * See https://github.com/llvm/llvm-project/issues/134539 (primary)
 * and https://github.com/llvm/llvm-project/issues/59809 (related).
 */
// clang-format off
static const state_def session_states[N_SOCKS_STATES] = {
  [ST_HELLO] = {
    .state = ST_HELLO,
    .on_arrival = sh_hello_begin,
    .on_departure = sh_hello_end,
    .on_read_ready = sh_hello_read,
  },
  [ST_HELLO_REPLY] = {
    .state = ST_HELLO_REPLY,
    .on_arrival = sh_hello_reply_begin,
    .on_departure = sh_hello_reply_end,
    .on_write_ready = sh_hello_reply_write,
  },
  [ST_AUTH] = {
    .state = ST_AUTH,
    .on_arrival = sh_auth_begin,
    .on_departure = sh_auth_end,
    .on_read_ready = sh_auth_read,
  },
  [ST_AUTH_REPLY] = {
    .state = ST_AUTH_REPLY,
    .on_arrival = sh_auth_reply_begin,
    .on_departure = sh_auth_reply_end,
    .on_write_ready = sh_auth_reply_write,
  },
  [ST_REQUEST] = {
    .state = ST_REQUEST,
    .on_arrival = sh_request_begin,
    .on_departure = sh_request_end,
    .on_read_ready = sh_request_read,
  },
  [ST_RESOLVE] = {
    .state = ST_RESOLVE,
    .on_arrival = sh_resolve_begin,
    .on_departure = sh_resolve_end,
    .on_write_ready = sh_resolve_write,
    .on_block_ready = sh_resolve_block,
    .on_timeout = sh_resolve_timeout,
  },
  [ST_CONNECT] = {
    .state = ST_CONNECT,
    .on_arrival = sh_connect_begin,
    .on_departure = sh_connect_end,
    .on_write_ready = sh_connect_write,
    .on_timeout = sh_connect_timeout,
  },
  [ST_SOCKS_REPLY] = {
    .state = ST_SOCKS_REPLY,
    .on_arrival = sh_reply_begin,
    .on_departure = sh_reply_end,
    .on_write_ready = sh_reply_write,
  },
  [ST_RELAY] = {
    .state = ST_RELAY,
    .on_arrival = sh_relay_begin,
    .on_departure = sh_relay_end,
    .on_read_ready = sh_relay_read,
    .on_write_ready = sh_relay_write,
  },
  [ST_ERROR] = { .state = ST_ERROR },
  [ST_DONE] = { .state = ST_DONE },
};
// clang-format on

/* -- Session lifecycle ----------------------------------------------------- */

static u64 _ms_since(struct timespec start) {
  struct timespec now = get_monotonic_time();
  i64 elapsed_ms = (now.tv_sec - start.tv_sec) * MS_PER_SECOND +
                   (now.tv_nsec - start.tv_nsec) / NS_PER_MS;
  return elapsed_ms > 0 ? (u64) elapsed_ms : 0;
}

static bool _is_terminal_state(socks_state state) {
  return state == ST_ERROR || state == ST_DONE;
}

static void _log_session_close(socks_session *ses) {
  socks_state final_state = stm_state(&ses->stm);
  if (!_is_terminal_state(final_state)) ses->access.last_state = final_state;
  log_close_reason reason =
    session_close_reason(ses, final_state, server_shutting_down);
  access_log_close(&ses->access, reason, _ms_since(ses->accepted_at));
}

static i32
_compare_session_id(const socks_session *const *slot, const u64 *session_id) {
  u64 id = (*slot)->access.session_id;
  if (id < *session_id) return -1;
  if (id > *session_id) return 1;
  return 0;
}

static void session_list_add(socks_server *srv, socks_session *session) {
  da_push(&srv->sessions, &session);
}

static void session_list_remove(socks_server *srv, socks_session *session) {
  u64 id = session->access.session_id;
  usize index = da_bsearch(&srv->sessions, &id, _compare_session_id);
  assert(index < da_size(&srv->sessions));
  socks_session **slot = da_get(&srv->sessions, index);
  assert(slot != NULL && *slot == session);
  da_remove(&srv->sessions, index);
}

static void session_destroy(socks_session *ses) {
  assert(ses->server != NULL);
  session_list_remove(ses->server, ses);
  met_session_destroyed(ses);
  _log_session_close(ses);

  if (ses->client_fd != -1) close(ses->client_fd);
  if (ses->remote_fd != -1) close(ses->remote_fd);
  socks_session_free_buffers(ses);

  if (ses->addr_count > 0)
    free(ses->addrs);
  else if (ses->fqdn)
    free(ses->fqdn);

  free(ses);
}

static socks_session *session_new(
  socks_server *srv,
  i32 client_fd,
  const struct sockaddr *client_addr
) {
  fd_selector s = srv->selector;
  // Set the client socket to nonblocking
  if (selector_fd_set_nio(client_fd) == -1) return NULL;

  // Create session. The HELLO phase deadline starts now, HELLO's on_arrival
  // only runs with the first event, which may never come
  struct timespec now = get_monotonic_time();
  socks_session *session = new(socks_session);
  *session = (socks_session){
    .server = srv,
    .client_fd = client_fd,
    .remote_fd = -1,
    .registered_fds = 1,
    .request_status = S5R_SUCCESS,
    .outcome = SES_ABORTED,
    .accepted_at = now,
    .deadline = deadline_after(now, config_get().handshake_timeout_seconds),
    .stm = {
      .max_state = N_SOCKS_STATES - 1,
      .initial = ST_HELLO,
      .states = session_states,
    },
  };
  session_access_init(&session->access, client_addr);
  socks_session_init_buffers(session);
  stm_init(&session->stm);
  met_session_created();
  session_list_add(srv, session);

  // Register session with the selector
  selector_status ss =
    selector_register(s, client_fd, &session_handler, OP_READ, session);
  if (ss != SELECTOR_SUCCESS) {
    session_destroy(session);
    return NULL;
  }

  return session;
}

bool session_add_remote(
  socks_session *session,
  fd_selector s,
  i32 remote_fd,
  fd_interest interest
) {
  // Register remote with the selector
  selector_status ss =
    selector_register(s, remote_fd, &session_handler, interest, session);
  if (ss != SELECTOR_SUCCESS) {
    close(remote_fd);
    return false;
  }

  session->remote_fd = remote_fd;
  session->registered_fds++;
  return true;
}

/* -- Passive socket handlers ----------------------------------------------- */

static void passive_accept(selector_key *key) {
  struct sockaddr_storage client_addr;
  socklen_t client_addr_len = sizeof(client_addr);

  i32 client_fd =
    accept(key->fd, (struct sockaddr *) &client_addr, &client_addr_len);
  if (client_fd == -1) goto on_error;
  if (selector_fd_set_nio(client_fd) != 0) goto on_error;

  // session_new takes ownership of client_fd, including registration failure.
  session_new(key->data, client_fd, (struct sockaddr *) &client_addr);
  return;

on_error:
  if (client_fd != -1) close(client_fd);
}

static fd_handler passive_handler = {
  .handle_read = passive_accept,
  .handle_write = NULL,
  .handle_close = NULL,
};

/* -- Server lifecycle ------------------------------------------------------ */

socks_server *socks_init(fd_selector s) {
  server_shutting_down = false;
  server_config cfg = config_get();
  if (!s || config_validate(&cfg) != CONFIG_SUCCESS) {
    errno = EINVAL;
    return NULL;
  }

  // Create the server before the listener so passive_accept can reach it
  socks_server *srv = new(socks_server);
  *srv = (socks_server){
    .passive_fd = -1,
    .selector = s,
  };
  da_init(&srv->sessions);

  // Initialize passive socket to accept connections
  i32 passive =
    init_passive(cfg.socks_address, cfg.socks_port, s, &passive_handler, srv);
  if (passive == -1) {
    i32 err = errno;
    da_free(&srv->sessions);
    free(srv);
    errno = err;
    return NULL;
  }
  srv->passive_fd = passive;
  return srv;
}

usize socks_session_count(socks_server *srv) {
  return srv ? da_size(&srv->sessions) : 0;
}

usize socks_session_lower_bound(socks_server *srv, u64 session_id) {
  if (!srv) return 0;
  return da_bsearch(&srv->sessions, &session_id, _compare_session_id);
}

socks_session *socks_session_at(socks_server *srv, usize index) {
  if (!srv) return NULL;
  socks_session **slot = da_get(&srv->sessions, index);
  return slot ? *slot : NULL;
}

bool socks_session_kill(socks_server *srv, u64 session_id) {
  if (!srv || session_id == 0) return false;
  usize index = socks_session_lower_bound(srv, session_id);
  socks_session *session = socks_session_at(srv, index);
  if (session == NULL || session->access.session_id != session_id) return false;

  session_force_end(session, SES_END_KILLED);
  selector_key key = {
    .s = srv->selector,
    .fd = session->client_fd,
    .data = session,
  };
  session_finish(&key);
  return true;
}

void socks_shutdown(socks_server *srv) {
  if (!srv) return;
  server_shutting_down = true;
  selector_unregister_fd(srv->selector, srv->passive_fd);
  close(srv->passive_fd);

  while (da_size(&srv->sessions) > 0) {
    socks_session *session = NULL;
    socks_session **slot = da_get(&srv->sessions, da_size(&srv->sessions) - 1);
    if (slot) session = *slot;
    assert(session != NULL);
    selector_key key = {.s = srv->selector, .data = session};
    session_finish(&key);
  }

  resolve_wait_workers(); // Wait for any DNS worker threads to finish

  da_free(&srv->sessions);
  free(srv);
}

void socks_check_resolves(socks_server *srv) {
  if (!srv) return;

  // Iterate backwards because finishing a session removes it from the list.
  for (usize i = da_size(&srv->sessions); i > 0; i--) {
    socks_session *session = socks_session_at(srv, i - 1);
    if (session == NULL || stm_state(&session->stm) != ST_RESOLVE) continue;

    selector_key key = {
      .s = srv->selector,
      .fd = session->client_fd,
      .data = session,
    };
    socks_state prev = stm_state(&session->stm);
    socks_state st = stm_handler_block(&session->stm, &key);
    session_after_event(&key, prev, st);
  }
}

/* -- Timeouts -------------------------------------------------------------- */

static socks_end_cause _timeout_end_cause(socks_state timed_out_in) {
  switch (timed_out_in) {
  case ST_RESOLVE:
  case ST_CONNECT:
    return SES_END_CONNECT_TIMEOUT;
  case ST_RELAY:
    return SES_END_RELAY_TIMEOUT;
  default:
    return SES_END_HANDSHAKE_TIMEOUT;
  }
}

static void session_timeout(socks_session *ses, fd_selector s) {
  selector_key key = {
    .s = s,
    .fd = ses->client_fd,
    .data = ses,
  };

  ses->deadline = DEADLINE_NONE; // Disarm first: so the expired deadline never
                                 // survives the transition
  socks_state timed_out_in = stm_state(&ses->stm);
  ses->access.last_state = timed_out_in;
  socks_state st = stm_handler_timeout(&ses->stm, &key, ST_ERROR);
  if (st == ST_ERROR || st == ST_DONE) {
    session_force_end(ses, _timeout_end_cause(timed_out_in));
    session_finish(&key); // Frees ses
    return;
  }
  // Still alive: arm the new state's timeout, even if the state didn't change
  session_apply_timeout(ses, st);
}

void socks_check_timeouts(socks_server *srv) {
  if (!srv) return;

  struct timespec now = get_monotonic_time();
  // Iterate backwards: a timed-out session may be removed, and ordered removal
  // shifts only elements after the removed index.
  for (usize i = da_size(&srv->sessions); i > 0; i--) {
    socks_session *ses = socks_session_at(srv, i - 1);
    if (ses != NULL && deadline_expired(ses->deadline, now)) {
      session_timeout(ses, srv->selector);
    }
  }
}
