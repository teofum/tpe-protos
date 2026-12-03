#include <assert.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "shared/utils.h"
#include "state_hello.h"

/* -- Internal state -------------------------------------------------------- */

// Acceptable authentication methods, ordered by descending priority.
// Terminated with -1.
static socks_auth_method acceptable_auth_methods[] = {S5A_USER_PASS, -1};

typedef enum {
  READ_VER,
  READ_NMETHODS,
  READ_METHODS,
  DONE,
  ERROR,
} hello_state;

struct sd_hello {
  hello_state state;
  u8 n_methods, methods_read;
  u8 methods[255];
};

static sd_hello *_sd_init() {
  sd_hello *sd = new(sd_hello);
  sd->state = READ_VER;
  return sd;
}

static void _sd_destroy(sd_hello *sd) {
  if (!sd) return;
  free(sd);
}

/* -- Input parsing --------------------------------------------------------- */

static bp_result _parse(buffer *input_buf, sd_hello *sd) {
  bp_result res = BP_OK;

  switch (sd->state) {
  case READ_VER: {
    res = bp_expect_u8(input_buf, SOCKS_VER);
    if (res == BP_NEED_MORE) return res;
    sd->state = res == BP_OK ? READ_NMETHODS : ERROR;
    break;
  }
  case READ_NMETHODS: {
    res = bp_read_u8(input_buf, &sd->n_methods);
    if (res == BP_NEED_MORE) return res;
    sd->state = (res == BP_OK && sd->n_methods != 0) ? READ_METHODS : ERROR;
    break;
  }
  case READ_METHODS: {
    u8 *methods_write_ptr = sd->methods + sd->methods_read;
    u8 left_to_read = sd->n_methods - sd->methods_read;
    usize read;
    res = bp_read_u8_array(input_buf, left_to_read, &read, methods_write_ptr);
    switch (res) {
    case BP_OK:
      sd->state = DONE;
      break;
    case BP_NEED_MORE:
      sd->methods_read += read;
      break;
    default:
      sd->state = ERROR;
      break;
    }
    break;
  }
  case DONE:
  case ERROR:
    assert(false); // Unreachable
  }

  return res;
}

static socks_state _next_state(const sd_hello *sd) {
  switch (sd->state) {
  case READ_VER:
  case READ_METHODS:
  case READ_NMETHODS:
    return ST_HELLO;
  case DONE:
    return ST_HELLO_REPLY;
  default:
    return ST_ERROR;
  }
}

/* -- Auth method choice ---------------------------------------------------- */

static socks_auth_method _get_auth_method(const sd_hello *sd) {
  for (u32 i = 0; acceptable_auth_methods[i] != -1; i++) {
    for_range(j, 0, sd->n_methods) {
      if (acceptable_auth_methods[i] == sd->methods[j]) return sd->methods[j];
    }
  }

  return S5A_NO_ACCEPTABLE_METHODS;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_hello_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Initialize handshake input buffer
  // TODO free when leaving the last state that uses them
  buffer_inita(&session->hs_in, 512);

  // State data MUST be null on handoff
  assert(session->state_data.hello == NULL);
  session->state_data.hello = _sd_init();

  // Notify read interest
  selector_set_interest_key(key, OP_READ);
}

void sh_hello_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Choose an acceptable method
  session->auth_method = _get_auth_method(session->state_data.hello);

  _sd_destroy(session->state_data.hello);
  session->state_data.hello = NULL;
}

socks_state sh_hello_read(selector_key *key) {
  socks_session *session = get_session(key);

  // Receive bytes
  isize recvd = bp_recv(&session->hs_in, key->fd);
  if (recvd <= 0) return ST_ERROR;

  // Parse available data
  sd_hello *sd = session->state_data.hello;
  while (buffer_can_read(&session->hs_in)) {
    bp_result res = _parse(&session->hs_in, sd);
    if (res == BP_NEED_MORE) return ST_HELLO;
    if (sd->state == DONE || sd->state == ERROR) break;
  }

  return _next_state(sd);
}
