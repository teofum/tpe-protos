#include <assert.h>
#include <stdio.h>

#include <server/auth_store.h>
#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>
#include <string.h>

#include "state_auth.h"

#define AUTH_MAX_LEN 255

/* -- Internal state -------------------------------------------------------- */

typedef enum {
  READ_VER,
  READ_ULEN,
  READ_UNAME,
  READ_PLEN,
  READ_PASSWD,
  DONE,
  ERROR,
} auth_state;

struct sd_auth {
  auth_state state;
  u8 uname_len, uname_read;
  u8 passwd_len, passwd_read;
  u8 uname[AUTH_MAX_LEN + 1];
  u8 passwd[AUTH_MAX_LEN + 1];
};

static sd_auth *_sd_init() {
  sd_auth *sd = new(sd_auth);
  sd->state = READ_VER;
  return sd;
}

static void _sd_destroy(sd_auth *sd) {
  if (!sd) return;
  free(sd);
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

static bp_result _parse(buffer *input_buf, sd_auth *sd) {
  bp_result res = BP_OK;

  switch (sd->state) {
  case READ_VER: {
    res = bp_expect_u8(input_buf, AUTH_VER);
    if (res == BP_NEED_MORE) return res;
    sd->state = res == BP_OK ? READ_ULEN : ERROR;
    break;
  }
  case READ_ULEN: {
    res = bp_read_u8(input_buf, &sd->uname_len);
    if (res == BP_NEED_MORE) return res;
    sd->state = (res == BP_OK && sd->uname_len != 0) ? READ_UNAME : ERROR;
    break;
  }
  case READ_UNAME: {
    _parse_array_step(sd->uname, sd->uname_len, sd->uname_read, READ_PLEN);
    break;
  }
  case READ_PLEN: {
    res = bp_read_u8(input_buf, &sd->passwd_len);
    if (res == BP_NEED_MORE) return res;
    sd->state = (res == BP_OK && sd->passwd_len != 0) ? READ_PASSWD : ERROR;
    break;
  }
  case READ_PASSWD: {
    _parse_array_step(sd->passwd, sd->passwd_len, sd->passwd_read, DONE);
    break;
  }
  case DONE:
  case ERROR:
    assert(false); // Unreachable
  }

  return res;
}

static socks_state _next_state(const sd_auth *sd) {
  switch (sd->state) {
  case READ_VER:
  case READ_ULEN:
  case READ_UNAME:
  case READ_PLEN:
  case READ_PASSWD:
    return ST_AUTH;
  case DONE:
    return ST_AUTH_REPLY;
  default:
    return ST_ERROR;
  }
}

/* -- Authentication -------------------------------------------------------- */

static void
_authenticate_and_record(socks_session *session, const sd_auth *sd) {
  const char *username = (const char *) sd->uname;
  snprintf(
    session->access.username,
    sizeof session->access.username,
    "%s",
    username
  );
  session->access.auth_result =
    auth_authenticate(username, (const char *) sd->passwd);
  session->authenticated = session->access.auth_result == AUTH_SUCCESS;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_auth_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.auth == NULL);
  session->state_data.auth = _sd_init();

  // Notify read interest
  selector_set_interest_key(key, OP_READ);
}

void sh_auth_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  _sd_destroy(session->state_data.auth);
  session->state_data.auth = NULL;
}

socks_state sh_auth_read(selector_key *key) {
  socks_session *session = get_session(key);

  // Receive bytes
  isize recvd = bp_recv(&session->hs_in, key->fd);
  if (recvd <= 0) return ST_ERROR;

  // Parse available data
  sd_auth *sd = session->state_data.auth;
  while (buffer_can_read(&session->hs_in)) {
    bp_result res = _parse(&session->hs_in, sd);
    if (res == BP_NEED_MORE) return ST_AUTH;
    if (sd->state == DONE || sd->state == ERROR) break;
  }

  if (sd->state == DONE) _authenticate_and_record(session, sd);
  return _next_state(sd);
}
