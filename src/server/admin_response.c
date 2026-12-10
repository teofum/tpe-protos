#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include <server/admin.h>
#include <server/auth_store.h>
#include <server/metrics_store.h>
#include <shared/admin_types.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "admin_response.h"

/* -- Internal state -------------------------------------------------------- */

struct asd_response {
  usize response_bytes_buffered;
};

static asd_response *_sd_init() {
  asd_response *sd = new(asd_response);
  return sd;
}

static void _sd_destroy(asd_response *sd) {
  if (!sd) return;
  free(sd);
}

/* -- State machine logic --------------------------------------------------- */

static admin_state _next_state(admin_session *session) {
  // Close the connection if authentication failed.
  return session->request_status == AR_SERVFAIL ? AS_ERROR : AS_REQUEST;
}

/* -- Handlers -------------------------------------------------------------- */

void ash_response_begin(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.response == NULL);
  session->state_data.response = _sd_init();

  // Write response header to out buffer
  buffer_reset(&session->out);

  u8 method = session->request_method;
  u8 status = session->request_status;
  u32 dlen_net = htonl(session->response_dlen);
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&session->out, &avail);
  assert(avail >= 2 + sizeof(u32));

  write_ptr[0] = method;
  write_ptr[1] = status;
  memcpy(write_ptr + 2, &dlen_net, sizeof(u32));
  buffer_write_adv(&session->out, 2 + sizeof(u32));

  // Notify write interest
  selector_set_interest_key(key, OP_WRITE);
}

void ash_response_end(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  if (session->response_data.data) {
    free(session->response_data.data);
    session->response_data.data = NULL;
    session->response_dlen = 0;
  }

  _sd_destroy(session->state_data.response);
  session->state_data.response = NULL;
}

admin_state ash_response_write(selector_key *key) {
  admin_session *session = get_admin_session(key);
  asd_response *sd = session->state_data.response;

  // Copy data from session response data to output buffer
  bool res_buffered = sd->response_bytes_buffered == session->response_dlen;
  if (!res_buffered && buffer_can_write(&session->out)) {
    usize left = session->response_dlen - sd->response_bytes_buffered;
    usize avail;
    u8 *write_ptr = buffer_write_ptr(&session->out, &avail);
    usize write_size = min(avail, left);

    u8 *read_ptr = session->response_data.data + sd->response_bytes_buffered;
    memcpy(write_ptr, read_ptr, write_size);
    buffer_write_adv(&session->out, write_size);

    sd->response_bytes_buffered += write_size;
    res_buffered = write_size == left;
  }

  isize sent = bp_send(&session->out, key->fd);
  if (sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      // Can't send because TCP buffer is full; retry when socket writable
      return AS_RESPONSE;
    } else {
      return AS_ERROR;
    }
  }

  // Finish when all response data was buffered and the buffer was drained
  if (res_buffered && !buffer_can_read(&session->out)) {
    selector_set_interest_key(key, OP_NOOP); // Clear write interest
    return _next_state(session);             // Done
  }

  return AS_RESPONSE; // More to send
}
