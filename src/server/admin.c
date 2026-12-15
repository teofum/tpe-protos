#include <assert.h>
#include <errno.h>

#include <server/admin_handshake.h>
#include <server/admin_handshake_reply.h>
#include <server/admin_request.h>
#include <server/admin_response.h>
#include <server/config.h>
#include <server/dyn_array.h>
#include <server/init.h>
#include <shared/mem.h>
#include <shared/netutils.h>
#include <shared/time_utils.h>


#include "admin.h"

/* -- Types ----------------------------------------------------------------- */

struct admin_server {
  i32 passive_fd;
  fd_selector selector;
  socks_server *socks;
  dyn_array(admin_session *) sessions;
};

/* -- Timeout policy -------------------------------------------------------- */

typedef enum {
  TP_NONE,      // No timeout in this state
  TP_KEEP,      // Keep the previous state's deadline (same phase)
  TP_HANDSHAKE, // New deadline: handshake_timeout_seconds
  TP_IDLE,      // New deadline: relay_timeout_seconds (wait for next request)
} timeout_policy;

static const timeout_policy state_timeouts[N_ADMIN_STATES] = {
  [AS_HANDSHAKE] = TP_KEEP, // Armed in session_new
  [AS_HANDSHAKE_REPLY] = TP_KEEP,
  [AS_REQUEST] = TP_IDLE, // Re-armed after every response
  [AS_RESPONSE] = TP_HANDSHAKE,
  [AS_ERROR] = TP_NONE,
  [AS_DONE] = TP_NONE,
};

static void session_apply_timeout(admin_session *ses, admin_state st) {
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
  case TP_IDLE:
    ses->deadline = deadline_after(now, cfg.relay_timeout_seconds);
    break;
  }
}


/* -- Session handlers ------------------------------------------------------ */

static void session_destroy(admin_session *ses);

static void session_finish(selector_key *key) {
  admin_session *session = get_admin_session(key);
  // Unregistering the fd invokes the close handler and frees the session.
  i32 client_fd = session->client_fd;
  if (client_fd != -1) { selector_unregister_fd(key->s, client_fd); }
}

/** Common tail of every selector event: close the session if it finished,
 * otherwise arm the new state's deadline when the state changed */
static void
session_after_event(selector_key *key, admin_state prev, admin_state st) {
  if (st == AS_ERROR || st == AS_DONE) {
    session_finish(key); // Frees ses
    return;
  }
  if (st != prev) session_apply_timeout(get_admin_session(key), st);
}

static void session_read_handler(selector_key *key) {
  state_machine *stm = &get_admin_session(key)->stm;
  admin_state prev = stm_state(stm);
  admin_state st = stm_handler_read(stm, key);
  session_after_event(key, prev, st);
}

static void session_write_handler(selector_key *key) {
  state_machine *stm = &get_admin_session(key)->stm;
  admin_state prev = stm_state(stm);
  admin_state st = stm_handler_write(stm, key);
  session_after_event(key, prev, st);
}

static void session_block_handler(selector_key *key) {
  state_machine *stm = &get_admin_session(key)->stm;
  admin_state prev = stm_state(stm);
  // Block notifications carry only a fd. One meant for a session
  // can reach a new session that reused the fd. Only REQUEST handles them.
  if (prev != AS_REQUEST) return;
  admin_state st = stm_handler_block(stm, key);
  session_after_event(key, prev, st);
}

static void session_close_handler(selector_key *key) {
  admin_session *session = get_admin_session(key);
  stm_handler_close(&session->stm, key);
  session_destroy(session);
}

static fd_handler session_handler = {
  .handle_read = session_read_handler,
  .handle_write = session_write_handler,
  .handle_block = session_block_handler,
  .handle_close = session_close_handler,
};

/* -- Session states -------------------------------------------------------- */
/* Naming convention: ash_<state>_<event>
 *  ash stands for "admin state handler"
 *  <state> is a short name representing the state
 *  <event> is one of: begin, end, read, write, block
 * begin/end are mandatory for all states and handle transitions.
 * Each state may have one or more of read/write/block.
 */

// clang-format off
static const state_def session_states[N_ADMIN_STATES] = {
  [AS_HANDSHAKE] = {
    .state = AS_HANDSHAKE,
    .on_arrival = ash_handshake_begin,
    .on_departure = ash_handshake_end,
    .on_read_ready = ash_handshake_read,
  },
  [AS_HANDSHAKE_REPLY] = {
    .state = AS_HANDSHAKE_REPLY,
    .on_arrival = ash_handshake_reply_begin,
    .on_departure = ash_handshake_reply_end,
    .on_write_ready = ash_handshake_reply_write,
  },
  [AS_REQUEST] = {
    .state = AS_REQUEST,
    .on_arrival = ash_request_begin,
    .on_departure = ash_request_end,
    .on_read_ready = ash_request_read,
    .on_write_ready = ash_request_write,
    .on_block_ready = ash_request_block,
  },
  [AS_RESPONSE] = {
    .state = AS_RESPONSE,
    .on_arrival = ash_response_begin,
    .on_departure = ash_response_end,
    .on_write_ready = ash_response_write,
  },
  [AS_ERROR] = { .state = AS_ERROR },
  [AS_DONE] = { .state = AS_DONE },
};
// clang-format on

/* -- Session lifecycle ----------------------------------------------------- */

static void session_list_add(admin_server *srv, admin_session *session) {
  da_push(&srv->sessions, &session);
}

static void session_list_remove(admin_server *srv, admin_session *session) {
  // Admin sessions are few and their order does not matter: linear search and
  // move the last element into the hole.
  for (usize i = 0; i < da_size(&srv->sessions); i++) {
    admin_session **slot = da_get(&srv->sessions, i);
    if (*slot == session) {
      da_remove_unordered(&srv->sessions, i);
      return;
    }
  }
  assert(false); // Every session is added in session_new
}


static void session_destroy(admin_session *ses) {
  assert(ses->server != NULL);
  session_list_remove(ses->server, ses);
  if (ses->client_fd != -1) close(ses->client_fd);

  if (ses->in.data) free(ses->in.data);
  ses->in = (buffer){0};
  if (ses->out.data) free(ses->out.data);
  ses->out = (buffer){0};

  free(ses);
}

static admin_session *
session_new(i32 client_fd, fd_selector s, admin_server *srv) {
  // Set the client socket to nonblocking
  if (selector_fd_set_nio(client_fd) == -1) return NULL;

  // Create session. Here starts the handshake deadline.
  // HANDSHAKE's on_arrival only runs with the first event, which may never
  // come.
  struct timespec now = get_monotonic_time();
  admin_session *session = new(admin_session);
  *session = (admin_session){
    .server = srv,
    .client_fd = client_fd,
    .socks = srv->socks,
    .request_status = AR_SUCCESS,
    .deadline = deadline_after(now, config_get().handshake_timeout_seconds),
    .stm = {
      .max_state = N_ADMIN_STATES - 1,
      .initial = AS_HANDSHAKE,
      .states = session_states,
    },
  };
  stm_init(&session->stm);

  usize buf_size = config_get().handshake_buffer_size;
  buffer_inita(&session->in, buf_size);
  buffer_inita(&session->out, buf_size);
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

/* -- Passive socket handlers ----------------------------------------------- */

static void passive_accept(selector_key *key) {
  struct sockaddr_storage client_addr;
  socklen_t client_addr_len = sizeof(client_addr);

  i32 client_fd =
    accept(key->fd, (struct sockaddr *) &client_addr, &client_addr_len);
  if (client_fd == -1) goto on_error;
  if (selector_fd_set_nio(client_fd) != 0) goto on_error;

  // session_new takes ownership of client_fd, including registration failure.
  session_new(client_fd, key->s, (admin_server *) key->data);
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

admin_server *admin_init(fd_selector s) {
  // TODO: this validates the config twice; snapshot+validate once and pass to
  // both socks and admin servers
  server_config cfg = config_get();
  if (!s || config_validate(&cfg) != CONFIG_SUCCESS) {
    errno = EINVAL;
    return NULL;
  }

  // Create the server before the listener so passive_accept can reach it
  admin_server *srv = new(admin_server);
  *srv = (admin_server){
    .passive_fd = -1,
    .selector = s,
  };
  da_init(&srv->sessions);

  // Initialize passive socket to accept connections
  i32 passive =
    init_passive(cfg.admin_address, cfg.admin_port, s, &passive_handler, srv);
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

void admin_set_socks_server(admin_server *srv, socks_server *socks) {
  if (srv) srv->socks = socks;
}

void admin_shutdown(admin_server *srv) {
  if (!srv) return;
  selector_unregister_fd(srv->selector, srv->passive_fd);
  close(srv->passive_fd);
  while (da_size(&srv->sessions) > 0) {
    admin_session **slot = da_get(&srv->sessions, da_size(&srv->sessions) - 1);
    assert(slot != NULL && *slot != NULL);
    selector_key key = {.s = srv->selector, .data = *slot};
    session_finish(&key);
  }
  da_free(&srv->sessions);
  free(srv);
}

/* -- Timeouts -------------------------------------------------------------- */

void admin_check_timeouts(admin_server *srv) {
  if (!srv) return;

  struct timespec now = get_monotonic_time();
  // Iterate backwards: removing index i-1 moves the last element (already
  // checked) into the hole, so no unchecked session is skipped.
  for (usize i = da_size(&srv->sessions); i > 0; i--) {
    admin_session **slot = da_get(&srv->sessions, i - 1);
    admin_session *ses = slot ? *slot : NULL;
    if (ses != NULL && deadline_expired(ses->deadline, now)) {
      // No admin state answers a timeout: close without a reply
      selector_key key = {.s = srv->selector, .data = ses};
      session_finish(&key);
    }
  }
}