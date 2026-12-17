#include <assert.h>
#include <stdio.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/time_utils.h>
#include <shared/types.h>
#include <shared/utils.h>
#include <string.h>

#include "state_request.h"

#define ADDR_MAX_LEN 255

/* -- Internal state -------------------------------------------------------- */

/**
 * Implementation note: the ERROR state is used for internal, unrecoverable
 * errors; it will jump to ST_ERROR and close the connection abruptly.
 * Since this step has a defined error response as per RFC 1928, errors that can
 * be handled should instead set sd->status and use the DONE state; a
 * non-success status will jump to the reply step directly.
 */
typedef enum {
  READ_VER,
  READ_CMD,
  READ_RSV,
  READ_ATYP,
  READ_ADDR_LEN,
  READ_ADDR,
  READ_PORT,
  DONE,
  ERROR,
} request_state;

struct sd_request {
  request_state state;
  socks_cmd cmd;
  socks_address_type address_type;
  u8 addr_len, addr_read;
  u8 addr[ADDR_MAX_LEN + 1];
  u16 port;
  socks_status status;
};

static sd_request *_sd_init() {
  sd_request *sd = new(sd_request);
  sd->state = READ_VER;
  sd->status = S5R_SUCCESS;
  return sd;
}

static void _sd_destroy(sd_request *sd) {
  if (!sd) return;
  free(sd);
}

/* -- Helpers --------------------------------------------------------------- */

static void _sockaddr_v4(const u8 *addr, u16 port, struct sockaddr_in *sa) {
  *sa = (struct sockaddr_in){
    .sin_family = AF_INET,
    .sin_port = htons(port),
  };
  memcpy(&sa->sin_addr, addr, IPV4_LEN);
}

static void _sockaddr_v6(const u8 *addr, u16 port, struct sockaddr_in6 *sa) {
  *sa = (struct sockaddr_in6){
    .sin6_family = AF_INET6,
    .sin6_port = htons(port),
  };
  memcpy(&sa->sin6_addr, addr, IPV6_LEN);
}

static bool _is_valid_cmd(socks_cmd cmd) {
  return cmd == S5CMD_CONNECT;
}

static request_state _cmd_next_state(sd_request *sd) {
  if (!_is_valid_cmd(sd->cmd)) {
    sd->status = S5R_BAD_COMMAND;
    return DONE;
  }

  return READ_RSV;
}

static request_state _atype_next_state(sd_request *sd) {
  switch (sd->address_type) {
  case S5ADDR_IPV4:
    sd->addr_len = IPV4_LEN;
    return READ_ADDR;
  case S5ADDR_IPV6:
    sd->addr_len = IPV6_LEN;
    return READ_ADDR;
  case S5ADDR_DNAME:
    return READ_ADDR_LEN;
  default:
    sd->status = S5R_BAD_ATYPE;
    return DONE;
  }
}

/* -- Input parsing --------------------------------------------------------- */

#define _parse_array_step(buf, len, n_read, NEXT_STATE)                        \
  u8 *write_ptr = buf + n_read;                                                \
  u8 left_to_read = len - n_read;                                              \
  usize read;                                                                  \
  res = bp_read_u8_array(input_buf, left_to_read, &read, write_ptr);           \
  switch (res) {                                                               \
  case BP_OK:                                                                  \
    n_read += read;                                                            \
    buf[n_read] = 0; /* Null terminate */                                      \
    sd->state = NEXT_STATE;                                                    \
    break;                                                                     \
  case BP_NEED_MORE:                                                           \
    n_read += read;                                                            \
    break;                                                                     \
  default:                                                                     \
    sd->state = ERROR;                                                         \
    break;                                                                     \
  }

static bp_result _parse(buffer *input_buf, sd_request *sd) {
  bp_result res = BP_OK;

  switch (sd->state) {
  case READ_VER: {
    res = bp_expect_u8(input_buf, SOCKS_VER);
    if (res == BP_NEED_MORE) return res;
    if (res == BP_OK) {
      sd->state = READ_CMD;
    } else {
      sd->status = S5R_SERVFAIL;
      sd->state = DONE;
    }
    break;
  }
  case READ_CMD: {
    u8 cmd;
    res = bp_read_u8(input_buf, &cmd);
    if (res == BP_NEED_MORE) return res;
    if (res == BP_OK) {
      sd->cmd = cmd;
      sd->state = _cmd_next_state(sd);
    } else {
      sd->state = ERROR;
    }
    break;
  }
  case READ_RSV: {
    res = bp_expect_u8(input_buf, 0x00);
    if (res == BP_NEED_MORE) return res;
    if (res == BP_OK) {
      sd->state = READ_ATYP;
    } else {
      sd->status = S5R_SERVFAIL;
      sd->state = DONE;
    }
    break;
  }
  case READ_ATYP: {
    u8 address_type;
    res = bp_read_u8(input_buf, &address_type);
    if (res == BP_NEED_MORE) return res;
    if (res == BP_OK) {
      sd->address_type = address_type;
      sd->state = _atype_next_state(sd);
    } else {
      sd->state = ERROR;
    }
    break;
  }
  case READ_ADDR_LEN: {
    res = bp_read_u8(input_buf, &sd->addr_len);
    if (res == BP_NEED_MORE) return res;
    if (res == BP_OK && sd->addr_len > 0) {
      sd->state = READ_ADDR;
    } else {
      sd->status = S5R_SERVFAIL;
      sd->state = DONE;
    }
    break;
  }
  case READ_ADDR: {
    _parse_array_step(sd->addr, sd->addr_len, sd->addr_read, READ_PORT);
    break;
  }
  case READ_PORT: {
    res = bp_read_u16(input_buf, &sd->port);
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) sd->status = S5R_SERVFAIL;
    sd->state = DONE;
    break;
  }
  case DONE:
  case ERROR:
    assert(false); // Unreachable
  }

  return res;
}

static socks_state _next_state(const sd_request *sd) {
  switch (sd->state) {
  case READ_VER:
  case READ_CMD:
  case READ_RSV:
  case READ_ATYP:
  case READ_ADDR_LEN:
  case READ_ADDR:
  case READ_PORT:
    return ST_REQUEST;
  case DONE:
    if (sd->status != S5R_SUCCESS) return ST_SOCKS_REPLY;
    if (sd->address_type == S5ADDR_DNAME) return ST_RESOLVE;
    return ST_CONNECT;
  default:
    return ST_ERROR;
  }
}

/* -- Handlers -------------------------------------------------------------- */

void sh_request_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.request == NULL);
  session->state_data.request = _sd_init();

  // Notify read interest
  selector_set_interest_key(key, OP_READ);
}

static void
_record_requested_target(socks_session *session, const sd_request *sd) {
  socks_access_info *access = &session->access;
  access->requested_port = sd->port;
  if (sd->address_type == S5ADDR_DNAME) {
    access->requested_addr.type = S5ADDR_DNAME;
    strlcpy(
      access->requested_fqdn,
      (const char *) sd->addr,
      sizeof access->requested_fqdn
    );
  } else {
    access->requested_addr = session->addrs[0];
  }
}

void sh_request_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  sd_request *sd = session->state_data.request;
  if (sd->state == DONE) {
    session->request_status = sd->status;
    session->connect_started_at = get_monotonic_time();

    if (sd->status == S5R_SUCCESS) {
      switch (sd->address_type) {
      case S5ADDR_IPV4:
        session->addr_count = 1;
        session->addrs = new_array(socks_address, 1);
        session->addrs[0].type = S5ADDR_IPV4;
        _sockaddr_v4(sd->addr, sd->port, &session->addrs[0].ipv4);
        break;
      case S5ADDR_IPV6:
        session->addr_count = 1;
        session->addrs = new_array(socks_address, 1);
        session->addrs[0].type = S5ADDR_IPV6;
        _sockaddr_v6(sd->addr, sd->port, &session->addrs[0].ipv6);
        break;
      case S5ADDR_DNAME:
        sd->addr[sd->addr_len] = 0;
        session->addr_count = 0;
        session->fqdn = strdup((char *) sd->addr);
        break;
      default:
        assert(false); // Unreachable
      }

      session->port = sd->port;
      _record_requested_target(session, sd);
    }
  }

  _sd_destroy(sd);
  session->state_data.request = NULL;
}

socks_state sh_request_read(selector_key *key) {
  socks_session *session = get_session(key);

  // Receive bytes
  isize recvd = bp_recv(&session->hs_in, key->fd);
  if (recvd <= 0) return session_fail_receive(session, recvd);

  // Parse available data
  sd_request *sd = session->state_data.request;
  while (buffer_can_read(&session->hs_in)) {
    bp_result res = _parse(&session->hs_in, sd);
    if (res == BP_NEED_MORE) return ST_REQUEST;
    if (sd->state == DONE || sd->state == ERROR) break;
  }

  return _next_state(sd);
}
