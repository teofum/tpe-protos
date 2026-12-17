#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signal.h>

#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/netutils.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "client.h"

#define CLIENT_BUF_SIZE 1024
#define REQUEST_BUF_SIZE 16
#define RESPONSE_BUF_SIZE 16
#define RES_HEADER_SIZE 6

#define get_client(key) ((client *) key->data)

static const char *_status_msg[] = {
  [AR_SUCCESS] = "Success",
  [AR_SERVFAIL] = "Server error",
  [AR_INVALID_LOGIN] = "Incorrect username or password",
  [AR_UNAUTHORIZED] = "Unauthorized",
  [AR_UNAVAILABLE] = "Request method is not available",
  [AR_BAD_REQUEST] = "Request is ill-formed or contains invalid data",
};

/* -- Types ----------------------------------------------------------------- */

typedef enum {
  REQ_METHOD,
  REQ_DLEN,
  REQ_DATA,
} cl_req_buf_state;

typedef struct {
  u8 *data;
  usize len, sent;
} client_request_internal;

struct client {
  fd_selector s;
  i32 fd;
  buffer in, out;
  usize hs_recvd;

  char address[64];
  u16 port;

  char uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char passwd[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_role role;

  client_state state;
  admin_status status;
  char *error;

  client_request_internal req_buffer[REQUEST_BUF_SIZE];
  u32 req_write, req_read;

  client_response res_buffer[RESPONSE_BUF_SIZE];
  u32 res_write, res_read;

  u8 res_header_buf[RES_HEADER_SIZE];
  u8 *res_data_buf;
  u32 res_header_recvd, res_data_recvd, res_dlen;
};

/* -- Client helpers -------------------------------------------------------- */

static void _set_error(client *cli, const char *message) {
  if (cli->error) free(cli->error);
  cli->error = safe_strdup(message);
}

static void _prepare_auth(client *cli) {
  buffer_reset(&cli->in);
  buffer_reset(&cli->out);

  // Write auth request body to buffer
  usize avail, cur = 0;
  u8 *write_ptr = buffer_write_ptr(&cli->out, &avail);
  assert(avail == CLIENT_BUF_SIZE);

  memcpy(write_ptr, admin_magic, ADMIN_MAGIC_LEN);
  cur += ADMIN_MAGIC_LEN;

  u8 ulen = strlen(cli->uname);
  write_ptr[cur++] = ulen;
  strncpy((char *) write_ptr + cur, cli->uname, ulen);
  cur += ulen;

  u8 plen = strlen(cli->passwd);
  write_ptr[cur++] = plen;
  strncpy((char *) write_ptr + cur, cli->passwd, plen);
  cur += plen;

  buffer_write_adv(&cli->out, ADMIN_MAGIC_LEN + 2 + ulen + plen);
}

/* -- Request buffering ----------------------------------------------------- */

static bool _queue_request(client *cli, client_request *req) {
  assert(cli->state == CS_READY);

  usize next_write = (cli->req_write + 1) % REQUEST_BUF_SIZE;
  if (next_write == cli->req_read) return false;

  cli->req_buffer[cli->req_write] = (client_request_internal){
    .data = req->data,
    .len = req->len,
  };
  cli->req_write = next_write;

  selector_append_interest(cli->s, cli->fd, OP_WRITE);
  return true;
}

// Returns true if more requests are queued
static bool _consume_request(client *cli) {
  client_request_internal *req = &cli->req_buffer[cli->req_read];
  free(req->data);
  memset(req, 0, sizeof(client_request_internal));

  cli->req_read = (cli->req_read + 1) % REQUEST_BUF_SIZE;
  return cli->req_read != cli->req_write;
}

static void _send_request_data(client *cli) {
  if (cli->req_read == cli->req_write) {
    selector_clear_interest(cli->s, cli->fd, OP_WRITE);
    return;
  }

  client_request_internal *req = &cli->req_buffer[cli->req_read];
  u8 *read_head = req->data + req->sent;

  isize sent;
  do {
    sent = send(cli->fd, read_head, req->len - req->sent, MSG_NOSIGNAL);
  } while (sent == -1 && errno == EINTR);

  if (sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return;

    _set_error(cli, strerror(errno));
    cl_disconnect(cli);
  } else {
    req->sent += sent;
    if (req->sent == req->len && !_consume_request(cli)) {
      // Request buffer empty
      selector_clear_interest(cli->s, cli->fd, OP_WRITE);
    }
  }
}

/* -- Response buffering ---------------------------------------------------- */

// Returns true if there is space for more responses, false if buffer is full
// after queueing
static bool _queue_response(client *cli) {
  usize next_write = (cli->res_write + 1) % RESPONSE_BUF_SIZE;
  assert(next_write != cli->res_read);

  u8 method = cli->res_header_buf[0];
  u8 status = cli->res_header_buf[1];

  cli->res_buffer[cli->res_write] = (client_response){
    .data = cli->res_data_buf,
    .dlen = cli->res_dlen,
    .method = method,
    .status = status,
  };

  // Reset recv buffers
  cli->res_data_buf = NULL;
  cli->res_data_recvd = 0;
  cli->res_dlen = 0;
  cli->res_header_recvd = 0;
  memset(cli->res_header_buf, 0, RES_HEADER_SIZE);

  cli->res_write = next_write;
  next_write = (cli->res_write + 1) % RESPONSE_BUF_SIZE;
  return next_write != cli->res_read;
}

static void _recv_response_data(client *cli) {
  if (cli->res_read == (cli->res_write + 1) % RESPONSE_BUF_SIZE) {
    selector_clear_interest(cli->s, cli->fd, OP_READ);
    return;
  }

  bool header = cli->res_header_recvd < RES_HEADER_SIZE;

  u8 *write_head = header ? (cli->res_header_buf + cli->res_header_recvd)
                          : (cli->res_data_buf + cli->res_data_recvd);
  usize remaining = header ? (RES_HEADER_SIZE - cli->res_header_recvd)
                           : (cli->res_dlen - cli->res_data_recvd);

  isize recvd;
  do {
    recvd = recv(cli->fd, write_head, remaining, 0);
  } while (recvd == -1 && errno == EINTR);

  if (recvd == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return;

    _set_error(cli, strerror(errno));
    cl_disconnect(cli);
  } else if (recvd == 0) {
    _set_error(cli, "Unexpected EOF; truncated server response");
    cl_disconnect(cli);
  } else {
    if (header) {
      cli->res_header_recvd += recvd;
      if (cli->res_header_recvd == RES_HEADER_SIZE) {
        memcpy(&cli->res_dlen, &cli->res_header_buf[2], sizeof(u32));
        cli->res_dlen = ntohl(cli->res_dlen);
        cli->res_data_recvd = 0;
        if (cli->res_dlen > ADMIN_MAX_DLEN) {
          _set_error(cli, "Invalid DLEN (>1MiB), connection closed");
          cl_disconnect(cli);
        } else if (cli->res_dlen > 0) {
          cli->res_data_buf = safe_calloc(1, cli->res_dlen);
        } else if (!_queue_response(cli)) {
          // Response buffer full after queuing
          selector_clear_interest(cli->s, cli->fd, OP_READ);
        }
      }
    } else {
      cli->res_data_recvd += recvd;
      if (cli->res_data_recvd == cli->res_dlen && !_queue_response(cli)) {
        // Response buffer full after queuing
        selector_clear_interest(cli->s, cli->fd, OP_READ);
      }
    }
  }
}

/* -- Client handlers ------------------------------------------------------- */

static void _handshake_recv(client *cli) {
  // Receive auth response
  isize recvd = bp_recv(&cli->in, cli->fd);
  if (recvd == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return;
    _set_error(cli, strerror(errno));
    cl_disconnect(cli);
    return;
  } else if (recvd == 0) {
    _set_error(cli, "Unexpected EOF; truncated server response");
    cl_disconnect(cli);
    return;
  }
  cli->hs_recvd += recvd;
  if (cli->hs_recvd < 6) return;

  usize avail;
  u8 *read_ptr = buffer_read_ptr(&cli->in, &avail);
  assert(avail >= 6);

  i32 res = memcmp(read_ptr, admin_magic, ADMIN_MAGIC_LEN);
  if (res != 0) {
    _set_error(cli, "Unrecognized handshake response");
    cl_disconnect(cli);
    return;
  }

  cli->status = (admin_status) read_ptr[ADMIN_MAGIC_LEN];
  cli->role = (auth_role) read_ptr[ADMIN_MAGIC_LEN + 1];

  buffer_read_adv(&cli->in, 6);

  if (cli->status == AR_SUCCESS) {
    selector_set_interest(cli->s, cli->fd, OP_READ | OP_WRITE);
    cli->state = CS_READY;
  } else {
    _set_error(
      cli,
      cli->status <= AR_BAD_REQUEST ? _status_msg[cli->status]
                                    : "Unrecognized handshake response"
    );
    cl_disconnect(cli);
  }
}

static void client_read_handler(selector_key *key) {
  client *cli = get_client(key);
  switch (cli->state) {
  case CS_HANDSHAKE:
    _handshake_recv(cli);
    break;
  case CS_READY:
    _recv_response_data(cli);
    break;
  default:
    assert(false); // Unreachable
  }
}

static void _finish_connection(client *cli) {
  i32 err = 0;
  socklen_t len = sizeof(err);
  i32 res = getsockopt(cli->fd, SOL_SOCKET, SO_ERROR, &err, &len);
  if (res != 0) err = errno;

  if (err) {
    _set_error(cli, strerror(err));
    cl_disconnect(cli);
  } else {
    _prepare_auth(cli);
    selector_set_interest(cli->s, cli->fd, OP_WRITE);
    cli->state = CS_HANDSHAKE;
  }
}

static void _handshake_send(client *cli) {
  // Send auth request
  isize sent = bp_send(&cli->out, cli->fd);
  if (sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return; // Try again when writable
    } else {
      _set_error(cli, strerror(errno));
      cl_disconnect(cli);
    }
  }

  if (!buffer_can_read(&cli->out)) {
    // Set read interest to read auth response
    selector_set_interest(cli->s, cli->fd, OP_READ);
  }
}

static void client_write_handler(selector_key *key) {
  client *cli = get_client(key);
  switch (cli->state) {
  case CS_CONNECT:
    _finish_connection(cli);
    break;
  case CS_HANDSHAKE:
    _handshake_send(cli);
    break;
  case CS_READY:
    _send_request_data(cli);
    break;
  default:
    assert(false); // Unreachable
  }
}

static void client_block_handler(selector_key *key) {
  assert(false); // Unreachable (handler unused)
}

static void client_close_handler(selector_key *key) {
  client *cli = get_client(key);

  if (cli->fd != -1) {
    close(cli->fd);
    cli->fd = -1;
  }

  for_range(i, 0, REQUEST_BUF_SIZE) {
    client_request_internal *req = &cli->req_buffer[i];
    if (req->data) free(req->data);
    memset(req, 0, sizeof(client_request_internal));
  }

  for_range(i, 0, RESPONSE_BUF_SIZE) {
    client_response *res = &cli->res_buffer[i];
    if (res->data) free(res->data);
    memset(res, 0, sizeof(client_response));
  }

  if (cli->res_data_buf) free(cli->res_data_buf);
  cli->res_data_buf = NULL;
  cli->res_header_recvd = cli->res_data_recvd = cli->res_dlen = 0;
  cli->res_read = cli->res_write = 0;
  cli->req_read = cli->req_write = 0;
  memset(cli->res_buffer, 0, sizeof(cli->res_buffer));
  memset(cli->req_buffer, 0, sizeof(cli->req_buffer));

  cli->hs_recvd = 0;
  cli->role = 0;
  cli->state = CS_DISCONNECTED;
}

static fd_handler client_handler = {
  .handle_read = client_read_handler,
  .handle_write = client_write_handler,
  .handle_block = client_block_handler,
  .handle_close = client_close_handler,
};

/* -- Client lifecycle ------------------------------------------------------ */

client *cl_init() {
  struct selector_init init = {
    .signal = SIGUSR2,
    .select_timeout = {.tv_sec = 0, .tv_nsec = 20 * 1000000},
  };
  selector_status ss = selector_init(&init);
  if (ss != SELECTOR_SUCCESS) return NULL;

  client *cli = new(client);
  *cli = (client){
    .fd = -1,
    .port = 1081,
    .state = CS_DISCONNECTED,
  };
  strlcpy(cli->address, "127.0.0.1", sizeof cli->address);

  cli->s = selector_new(FD_SETSIZE);
  if (!cli->s) {
    free(cli);
    return NULL;
  }

  buffer_inita(&cli->in, CLIENT_BUF_SIZE);
  buffer_inita(&cli->out, CLIENT_BUF_SIZE);

  return cli;
}

void cl_shutdown(client *cli) {
  if (cli->in.data) free(cli->in.data);
  cli->in = (buffer){0};
  if (cli->out.data) free(cli->out.data);
  cli->out = (buffer){0};
  if (cli->error) free(cli->error);
  cli->error = NULL;

  selector_destroy(cli->s);
  selector_close();

  free(cli);
}

bool cl_select(client *cli) {
  selector_status ss = selector_select(cli->s);
  if (ss != SELECTOR_SUCCESS) {
    _set_error(cli, selector_error(ss));
    return false;
  }
  return true;
}

void cl_set_server(client *cli, const char *address, u16 port) {
  strlcpy(cli->address, address, sizeof cli->address);
  cli->port = port;
}

bool cl_connect(client *cli, const char *uname, const char *passwd) {
  if (cli->state != CS_DISCONNECTED) return true;

  // Assert valid credentials
  // UI should validate; this is just a defensive check
  assert(auth_credential_is_valid(uname));
  assert(auth_credential_is_valid(passwd));

  strncpy(cli->uname, uname, AUTH_MAX_CREDENTIAL_LENGTH);
  strncpy(cli->passwd, passwd, AUTH_MAX_CREDENTIAL_LENGTH);

  struct sockaddr_storage sa;
  socklen_t len;
  if (!build_sockaddr(cli->address, cli->port, &sa, &len)) {
    _set_error(cli, "invalid server address");
    return false;
  }

  cli->fd = socket(sa.ss_family, SOCK_STREAM, IPPROTO_TCP);
  if (cli->fd == -1) {
    _set_error(cli, strerror(errno));
    return false;
  }

  i32 res = selector_fd_set_nio(cli->fd);
  if (res == -1) {
    _set_error(cli, strerror(errno));
    close(cli->fd);
    cli->fd = -1;
    return false;
  }

  res = selector_register(cli->s, cli->fd, &client_handler, OP_WRITE, cli);
  if (res != 0) {
    _set_error(cli, selector_error((selector_status) res));
    close(cli->fd);
    cli->fd = -1;
    return false;
  }

  res = connect(cli->fd, (struct sockaddr *) &sa, len);
  if (res == 0) {
    _prepare_auth(cli);
    cli->state = CS_HANDSHAKE;
  } else if (errno == EINPROGRESS || errno == EINTR) {
    cli->state = CS_CONNECT;
  } else {
    _set_error(cli, strerror(errno));
    cl_disconnect(cli);
    return false;
  }

  return true;
}

void cl_disconnect(client *cli) {
  selector_unregister_fd(cli->s, cli->fd); // Close handler handles cleanup
}

bool cl_push_request(client *cli, client_request *req) {
  return _queue_request(cli, req);
}

bool cl_pop_response(client *cli, client_response *out_res) {
  if (cli->res_write == cli->res_read) return false;

  client_response *res = &cli->res_buffer[cli->res_read];
  memcpy(out_res, res, sizeof(client_response));
  memset(res, 0, sizeof(client_response));

  cli->res_read = (cli->res_read + 1) % RESPONSE_BUF_SIZE;
  selector_append_interest(cli->s, cli->fd, OP_READ);
  return true;
}

/* -- Client utils ---------------------------------------------------------- */

auth_role cl_get_role(client *cli) {
  return cli->role;
}

const char *cl_get_username(client *cli) {
  return cli->uname;
}

client_state cl_state(client *cli) {
  return cli->state;
}

const char *cl_error(client *cli) {
  return cli->error;
}

void cl_clear_error(client *cli) {
  if (cli->error) free(cli->error);
  cli->error = NULL;
}
