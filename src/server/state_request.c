#include <assert.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>
#include <string.h>

#include "state_request.h"

#define ADDR_MAX_LEN 255

/* -- Internal state -------------------------------------------------------- */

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
};

static sd_request *_sd_init() {
  sd_request *sd = new(sd_request);
  sd->state = READ_VER;
  return sd;
}

static void _sd_destroy(sd_request *sd) {
  if (!sd) return;
  free(sd);
}

/* -- Helpers --------------------------------------------------------------- */

static bool _is_valid_cmd(socks_cmd cmd) {
  return cmd == S5CMD_CONNECT || cmd == S5CMD_BIND || cmd == S5CMD_UDP_ASSOC;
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
    return ERROR;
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
    sd->state = res == BP_OK ? READ_CMD : ERROR;
    break;
  }
  case READ_CMD: {
    res = bp_read_u8(input_buf, (u8 *) &sd->cmd);
    if (res == BP_NEED_MORE) return res;
    sd->state = (res == BP_OK && _is_valid_cmd(sd->cmd)) ? READ_RSV : ERROR;
    break;
  }
  case READ_RSV: {
    res = bp_expect_u8(input_buf, 0x00);
    if (res == BP_NEED_MORE) return res;
    sd->state = res == BP_OK ? READ_ATYP : ERROR;
    break;
  }
  case READ_ATYP: {
    res = bp_read_u8(input_buf, (u8 *) &sd->address_type);
    if (res == BP_NEED_MORE) return res;
    sd->state = res == BP_OK ? _atype_next_state(sd) : ERROR;
    break;
  }
  case READ_ADDR_LEN: {
    res = bp_read_u8(input_buf, &sd->addr_len);
    if (res == BP_NEED_MORE) return res;
    sd->state = (res == BP_OK && sd->addr_len != 0) ? READ_ADDR : ERROR;
    break;
  }
  case READ_ADDR: {
    _parse_array_step(sd->addr, sd->addr_len, sd->addr_read, READ_PORT);
    break;
  }
  case READ_PORT: {
    res = bp_read_u16(input_buf, &sd->port);
    if (res == BP_NEED_MORE) return res;
    sd->state = res == BP_OK ? DONE : ERROR;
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

void sh_request_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  sd_request *sd = session->state_data.request;
  switch (sd->address_type) {
  case S5ADDR_IPV4:
    session->addr_count = 1;
    session->addrs = new_array(socks_address, 1);
    session->addrs[0].type = S5ADDR_IPV4;
    memcpy(session->addrs[0].ipv4, sd->addr, IPV4_LEN);
    break;
  case S5ADDR_IPV6:
    session->addr_count = 1;
    session->addrs = new_array(socks_address, 1);
    session->addrs[0].type = S5ADDR_IPV6;
    memcpy(session->addrs[0].ipv6, sd->addr, IPV6_LEN);
    break;
  case S5ADDR_DNAME:
    sd->addr[sd->addr_len] = 0;
    session->addr_count = 0;
    session->fqdn = strdup((char *) sd->addr);
    break;
  default:
    assert(false); // Unreachable
  }

  _sd_destroy(sd);
  session->state_data.request = NULL;
}

socks_state sh_request_read(selector_key *key) {
  socks_session *session = get_session(key);

  // Receive bytes
  isize recvd = bp_recv(&session->hs_in, key->fd);
  if (recvd <= 0) return ST_ERROR;

  // Parse available data
  sd_request *sd = session->state_data.request;
  while (buffer_can_read(&session->hs_in)) {
    bp_result res = _parse(&session->hs_in, sd);
    if (res == BP_NEED_MORE) return ST_REQUEST;
    if (sd->state == DONE || sd->state == ERROR) break;
  }

  return _next_state(sd);
}
