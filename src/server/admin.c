#include <errno.h>

#include <server/admin_handshake.h>
#include <server/admin_handshake_reply.h>
#include <server/admin_request.h>
#include <server/admin_response.h>
#include <server/config.h>
#include <shared/mem.h>
#include <shared/netutils.h>

#include "admin.h"

const u8 admin_magic[ADMIN_MAGIC_LEN] = {'A', 'B', 'F', 'R'};

/* -- Types ----------------------------------------------------------------- */

struct admin_server {
  i32 passive_fd;
  fd_selector selector;
};

/* -- Session handlers ------------------------------------------------------ */

static void session_destroy(admin_session *ses);

static void session_finish(selector_key *key) {
  admin_session *session = get_admin_session(key);
  // Unregistering the fd invokes the close handler and frees the session.
  i32 client_fd = session->client_fd;
  if (client_fd != -1) { selector_unregister_fd(key->s, client_fd); }
}

static void session_read_handler(selector_key *key) {
  state_machine *stm = &get_admin_session(key)->stm;
  admin_state st = stm_handler_read(stm, key);
  if (st == AS_ERROR || st == AS_DONE) session_finish(key);
}

static void session_write_handler(selector_key *key) {
  state_machine *stm = &get_admin_session(key)->stm;
  admin_state st = stm_handler_write(stm, key);
  if (st == AS_ERROR || st == AS_DONE) session_finish(key);
}

static void session_block_handler(selector_key *key) {
  state_machine *stm = &get_admin_session(key)->stm;
  admin_state st = stm_handler_block(stm, key);
  if (st == AS_ERROR || st == AS_DONE) session_finish(key);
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

static void session_destroy(admin_session *ses) {
  if (ses->client_fd != -1) close(ses->client_fd);

  if (ses->in.data) free(ses->in.data);
  ses->in = (buffer){0};
  if (ses->out.data) free(ses->out.data);
  ses->out = (buffer){0};

  free(ses);
}

static admin_session *session_new(i32 client_fd, fd_selector s) {
  // Set the client socket to nonblocking
  if (selector_fd_set_nio(client_fd) == -1) return NULL;

  // Create session
  admin_session *session = new(admin_session);
  *session = (admin_session){
    .client_fd = client_fd,
    .request_status = AR_SUCCESS,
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
  session_new(client_fd, key->s);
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

  // Initialize passive socket to accept connections
  i32 passive = -1;
  struct sockaddr_storage sa;
  socklen_t len;
  if (!build_sockaddr(cfg.admin_address, (u16) cfg.admin_port, &sa, &len)) {
    errno = EINVAL;
    goto on_error;
  }
  passive = socket(sa.ss_family, SOCK_STREAM, 0);
  if (passive == -1) goto on_error;
  if (selector_fd_set_nio(passive) != 0) goto on_error;
  if (bind(passive, (struct sockaddr *) &sa, len) != 0) goto on_error;
  if (listen(passive, 10) != 0) goto on_error;
  if (selector_fd_set_nio(passive) == -1) goto on_error;

  // Register the passive socket with the selector
  selector_status ss =
    selector_register(s, passive, &passive_handler, OP_READ, NULL);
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

  // Create the server
  admin_server *srv = new(admin_server);
  *srv = (admin_server){
    .passive_fd = passive,
    .selector = s,
  };
  return srv;

on_error:
  if (passive != -1) {
    int number = errno;
    close(passive);
    errno = number;
  }
  return NULL;
}

void admin_shutdown(admin_server *srv) {
  if (!srv) return;
  selector_unregister_fd(srv->selector, srv->passive_fd);
  close(srv->passive_fd);
  free(srv);
}
