#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <server/admin.h>
#include <server/auth_store.h>
#include <shared/admin_types.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "admin_request.h"

#define DLEN_MAX 1024 * 1024 // 1MB

/* -- Types ----------------------------------------------------------------- */

typedef enum {
  MH_BLOCKING, // Handler is called synchronously
  MH_THREADED, // Handler runs in a thread, useful for potentially slow ops
} ar_method_handler_type;

typedef admin_status (*ar_method_handler_fn)(admin_session *);

typedef struct {
  ar_method_handler_type type;
  ar_method_handler_fn fn;
} ar_method_handler;

/* -- Internal state -------------------------------------------------------- */

typedef enum {
  READ_METHOD,
  READ_DLEN,
  READ_DATA,
  HANDLE_METHOD,
  DONE,
  REJECT, // Malformed but parseable request; answer with AR_BAD_REQUEST
  ERROR,  // Unrecoverable error; answer with AR_SERVFAIL and close
} request_state;

struct asd_request {
  request_state state;
  u32 data_len, data_read;
  u8 *data;
};

static asd_request *_sd_init() {
  asd_request *sd = new(asd_request);
  sd->state = READ_METHOD;
  return sd;
}

static void _sd_destroy(asd_request *sd) {
  if (!sd) return;
  if (sd->data) free(sd->data);
  free(sd);
}

/* -- Method handlers ------------------------------------------------------- */

static admin_status _mh_stats(admin_session *session) {
  // TODO
  return AR_SUCCESS;
}

static ar_method_handler _method_dispatch[256] = {
  [AM_STATS] = {.type = MH_BLOCKING, .fn = _mh_stats},
  // TODO other methods go here...
};

static bool _is_handled(admin_method method) {
  return _method_dispatch[method].fn != NULL;
}

static admin_state _handle_method(admin_session *session) {
  ar_method_handler handler = _method_dispatch[session->request_method];
  assert(handler.fn);

  switch (handler.type) {
  case MH_BLOCKING:
    session->request_status = handler.fn(session);
    return AS_RESPONSE;
  case MH_THREADED:
    // TODO
    session->request_status = AR_SERVFAIL; // Not implemented
    return AS_RESPONSE;
  }
  assert(false); // Unreachable
}

/* -- Input parsing --------------------------------------------------------- */

static bp_result _parse(buffer *input_buf, admin_session *session) {
  asd_request *sd = session->state_data.request;
  bp_result res = BP_OK;

  switch (sd->state) {
  case READ_METHOD: {
    u8 method;
    res = bp_read_u8(input_buf, &method);
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
    } else {
      session->request_method = method;
      if (!_is_handled(method)) session->request_status = AR_UNAVAILABLE;
      sd->state = READ_DLEN;
    }
    break;
  }
  case READ_DLEN: {
    res = bp_read_u32(input_buf, &sd->data_len);
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK || sd->data_len > DLEN_MAX) {
      sd->state = ERROR;
    } else {
      // If allocation fails, respond AR_SERVFAIL
      sd->data = calloc(1, sd->data_len);
      sd->state = sd->data != NULL ? READ_DATA : ERROR;
    }
    break;
  }
  case READ_DATA: {
    usize read;
    usize left = sd->data_len - sd->data_read;
    res = bp_read_u8_array(input_buf, left, &read, sd->data + sd->data_read);
    sd->data_read += read;
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
    } else {
      sd->state = HANDLE_METHOD;
    }
    break;
  }
  case HANDLE_METHOD:
  case DONE:
  case REJECT:
  case ERROR:
    assert(false); // Unreachable
  }

  return res;
}

/* -- Handlers -------------------------------------------------------------- */

void ash_request_begin(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.request == NULL);
  session->state_data.request = _sd_init();

  // Notify read interest
  selector_set_interest_key(key, OP_READ);
}

void ash_request_end(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  _sd_destroy(session->state_data.request);
  session->state_data.request = NULL;
}

admin_state ash_request_read(selector_key *key) {
  admin_session *session = get_admin_session(key);
  asd_request *sd = session->state_data.request;

  // Receive bytes
  isize recvd = bp_recv(&session->in, key->fd);
  if (recvd < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
    return AS_REQUEST;
  }
  if (recvd <= 0) {
    session->request_status = AR_BAD_REQUEST;
    return AS_RESPONSE;
  }

  // Parse available data. Stop after reading DLEN bytes and leave buffer intact
  // as it might have other pipelined requests
  while (buffer_can_read(&session->in) && sd->data_read < sd->data_len) {
    bp_result res = _parse(&session->in, session);
    if (res == BP_NEED_MORE) return AS_REQUEST;
    if (sd->state >= HANDLE_METHOD) break;
  }

  switch (sd->state) {
  case HANDLE_METHOD:
    if (session->request_status == AR_UNAVAILABLE) return AS_RESPONSE;
    return _handle_method(session);
  case DONE:
    return AS_RESPONSE;
  case REJECT:
    session->request_status = AR_BAD_REQUEST;
    return AS_RESPONSE;
  case ERROR:
    session->request_status = AR_SERVFAIL;
    return AS_RESPONSE;
  default:
    return AS_REQUEST;
  }
}
