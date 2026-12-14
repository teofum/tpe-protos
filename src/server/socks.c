#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include <server/access_log.h>
#include <server/config.h>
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
#include <shared/mem.h>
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
};

static void session_destroy(socks_session *ses);

static bool server_shutting_down;

/* -- Session handlers ------------------------------------------------------ */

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

static void session_read_handler(selector_key *key) {
  socks_session *session = get_session(key);
  _remember_active_state(session);
  socks_state st = stm_handler_read(&session->stm, key);
  if (st == ST_ERROR || st == ST_DONE) session_finish(key);
}

static void session_write_handler(selector_key *key) {
  socks_session *session = get_session(key);
  _remember_active_state(session);
  socks_state st = stm_handler_write(&session->stm, key);
  if (st == ST_ERROR || st == ST_DONE) session_finish(key);
}

static void session_block_handler(selector_key *key) {
  socks_session *session = get_session(key);
  _remember_active_state(session);
  socks_state st = stm_handler_block(&session->stm, key);
  if (st == ST_ERROR || st == ST_DONE) session_finish(key);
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
  .handle_block = session_block_handler,
  .handle_close = session_close_handler,
};

/* -- Session state handlers ------------------------------------------------ */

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
  },
  [ST_CONNECT] = {
    .state = ST_CONNECT,
    .on_arrival = sh_connect_begin,
    .on_departure = sh_connect_end,
    .on_write_ready = sh_connect_write,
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

static void session_destroy(socks_session *ses) {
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

static socks_session *
session_new(i32 client_fd, const struct sockaddr *client_addr, fd_selector s) {
  // Set the client socket to nonblocking
  if (selector_fd_set_nio(client_fd) == -1) return NULL;

  // Create session
  socks_session *session = new(socks_session);
  *session = (socks_session){
    .client_fd = client_fd,
    .remote_fd = -1,
    .registered_fds = 1,
    .request_status = S5R_SUCCESS,
    .outcome = SES_ABORTED,
    .accepted_at = get_monotonic_time(),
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
  session_new(client_fd, (struct sockaddr *) &client_addr, key->s);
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

static bool listener_address(
  const server_config *settings,
  struct sockaddr_storage *address,
  socklen_t *length
) {
  memset(address, 0, sizeof(*address));
  u16 port = htons((u16) settings->socks_port);
  if (strchr(settings->socks_address, ':')) {
    struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *) address;
    ipv6->sin6_family = AF_INET6;
    ipv6->sin6_port = port;
    *length = sizeof(*ipv6);
    return inet_pton(AF_INET6, settings->socks_address, &ipv6->sin6_addr) == 1;
  }
  struct sockaddr_in *ipv4 = (struct sockaddr_in *) address;
  ipv4->sin_family = AF_INET;
  ipv4->sin_port = port;
  *length = sizeof(*ipv4);
  return inet_pton(AF_INET, settings->socks_address, &ipv4->sin_addr) == 1;
}

socks_server *socks_init(fd_selector s) {
  server_shutting_down = false;
  server_config settings = config_get();
  if (!s || config_validate(&settings) != CONFIG_SUCCESS) {
    errno = EINVAL;
    return NULL;
  }

  // Initialize passive socket to accept connections
  i32 passive = -1;
  struct sockaddr_storage address;
  socklen_t address_length;
  if (!listener_address(&settings, &address, &address_length)) {
    errno = EINVAL;
    goto on_error;
  }
  passive = socket(address.ss_family, SOCK_STREAM, 0);
  if (passive == -1) goto on_error;
  if (selector_fd_set_nio(passive) != 0) goto on_error;
  if (bind(passive, (struct sockaddr *) &address, address_length) != 0)
    goto on_error;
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
  socks_server *srv = new(socks_server);
  *srv = (socks_server){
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

void socks_shutdown(socks_server *srv) {
  if (!srv) return;
  server_shutting_down = true;
  selector_unregister_fd(srv->selector, srv->passive_fd);
  close(srv->passive_fd);
  free(srv);
}
