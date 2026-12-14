#include <assert.h>
#include <errno.h>
#include <string.h>

#include <server/admin.h>
#include <server/auth_store.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "admin_handshake.h"
#include "shared/auth.h"

/* -- Internal state -------------------------------------------------------- */

typedef enum {
  READ_MAGIC,
  READ_ULEN,
  READ_UNAME,
  READ_PLEN,
  READ_PASSWD,
  DONE,
  REJECT, // Malformed but parseable request; answer with AR_BAD_REQUEST
  ERROR,  // Not the admin protocol; close without a response
} handshake_state;

struct asd_handshake {
  handshake_state state;
  u8 magic[ADMIN_MAGIC_LEN], magic_read;
  u8 uname_len, uname_read;
  u8 passwd_len, passwd_read;
  u8 uname[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  u8 passwd[AUTH_MAX_CREDENTIAL_LENGTH + 1];
};

static asd_handshake *_sd_init() {
  asd_handshake *sd = new(asd_handshake);
  sd->state = READ_MAGIC;
  return sd;
}

static void _sd_destroy(asd_handshake *sd) {
  if (!sd) return;
  free(sd);
}

/* -- Input parsing --------------------------------------------------------- */

static bp_result _parse(buffer *input_buf, asd_handshake *sd) {
  bp_result res = BP_OK;

  switch (sd->state) {
  case READ_MAGIC: {
    usize read;
    usize left = ADMIN_MAGIC_LEN - sd->magic_read;
    res = bp_read_u8_array(input_buf, left, &read, sd->magic + sd->magic_read);
    sd->magic_read += read;
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
      break;
    }
    if (memcmp(sd->magic, admin_magic, ADMIN_MAGIC_LEN) != 0) {
      sd->state = ERROR;
    } else {
      sd->state = READ_ULEN;
    }
    break;
  }
  case READ_ULEN: {
    res = bp_read_u8(input_buf, &sd->uname_len);
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
    } else if (sd->uname_len == 0) {
      sd->state = REJECT;
    } else {
      sd->state = READ_UNAME;
    }
    break;
  }
  case READ_UNAME: {
    usize read;
    usize left = sd->uname_len - sd->uname_read;
    res = bp_read_u8_array(input_buf, left, &read, sd->uname + sd->uname_read);
    sd->uname_read += read;
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
      break;
    }
    sd->uname[sd->uname_len] = '\0';
    sd->state = READ_PLEN;
    break;
  }
  case READ_PLEN: {
    res = bp_read_u8(input_buf, &sd->passwd_len);
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
    } else if (sd->passwd_len == 0) {
      sd->state = REJECT;
    } else {
      sd->state = READ_PASSWD;
    }
    break;
  }
  case READ_PASSWD: {
    usize read;
    usize left = sd->passwd_len - sd->passwd_read;
    res =
      bp_read_u8_array(input_buf, left, &read, sd->passwd + sd->passwd_read);
    sd->passwd_read += read;
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
      break;
    }
    sd->passwd[sd->passwd_len] = '\0';
    sd->state = DONE;
    break;
  }
  case DONE:
  case REJECT:
  case ERROR:
    assert(false); // Unreachable
  }

  return res;
}

/* -- Authentication -------------------------------------------------------- */

static void _authenticate(selector_key *key, const asd_handshake *sd) {
  admin_session *session = get_admin_session(key);
  auth_role role = ROLE_USER;
  auth_result result = auth_authenticate(
    (char *) sd->uname,
    (char *) sd->passwd,
    ROLE_MONITOR,
    &role
  );

  switch (result) {
  case AUTH_SUCCESS:
    strlcpy(session->user, (char *) sd->uname, AUTH_MAX_CREDENTIAL_LENGTH);
    session->authenticated_role = role;
    session->request_status = AR_SUCCESS;
    break;
  case AUTH_UNAUTHORIZED:
    session->request_status = AR_UNAUTHORIZED;
    break;
  case AUTH_USER_NOT_FOUND:
  case AUTH_PASSWD_INCORRECT:
    session->request_status = AR_INVALID_LOGIN;
    break;
  default:
    // The parser guarantees valid lengths and the required role is constant,
    // so remaining results indicate malformed input.
    session->request_status = AR_BAD_REQUEST;
    break;
  }
}

/* -- Handlers -------------------------------------------------------------- */

void ash_handshake_begin(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.handshake == NULL);
  session->state_data.handshake = _sd_init();

  // Notify read interest
  selector_set_interest_key(key, OP_READ);
}

void ash_handshake_end(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  _sd_destroy(session->state_data.handshake);
  session->state_data.handshake = NULL;
}

admin_state ash_handshake_read(selector_key *key) {
  admin_session *session = get_admin_session(key);
  asd_handshake *sd = session->state_data.handshake;

  // Receive bytes
  isize recvd = bp_recv(&session->in, key->fd);
  if (recvd < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
    return AS_HANDSHAKE;
  }
  if (recvd <= 0) {
    // A cut request after a valid magic is malformed input. Before that, the
    // client is not speaking the admin protocol, so just close.
    if (sd->state == READ_MAGIC) return AS_ERROR;
    session->request_status = AR_BAD_REQUEST;
    return AS_HANDSHAKE_REPLY;
  }

  // Parse available data
  while (buffer_can_read(&session->in)) {
    bp_result res = _parse(&session->in, sd);
    if (res == BP_NEED_MORE) return AS_HANDSHAKE;
    if (sd->state == DONE || sd->state == REJECT || sd->state == ERROR) break;
  }

  switch (sd->state) {
  case DONE:
    _authenticate(key, sd);
    return AS_HANDSHAKE_REPLY;
  case REJECT:
    session->request_status = AR_BAD_REQUEST;
    return AS_HANDSHAKE_REPLY;
  case ERROR:
    return AS_ERROR;
  default:
    return AS_HANDSHAKE;
  }
}
