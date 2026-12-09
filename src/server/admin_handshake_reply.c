#include <assert.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <server/admin.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "admin_handshake_reply.h"

#define REPLY_SIZE (ADMIN_MAGIC_LEN + 2) // Magic + Status + Role

/* -- State machine logic --------------------------------------------------- */

static admin_state _next_state(const admin_session *session) {
  // The spec requires closing the connection after an error response.
  return session->request_status == AR_SUCCESS ? AS_REQUEST : AS_DONE;
}

/* -- Handlers -------------------------------------------------------------- */

void ash_handshake_reply_begin(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  // Reset the output buffer
  buffer_reset(&session->out);

  // Auth-Reply state doesn't need any internal state

  // Fill out buffer with reply
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&session->out, &avail);
  assert(avail >= REPLY_SIZE); // Sanity check, we just initialized the buffer
  memcpy(write_ptr, admin_magic, ADMIN_MAGIC_LEN);
  write_ptr[ADMIN_MAGIC_LEN] = (u8) session->request_status;
  write_ptr[ADMIN_MAGIC_LEN + 1] = (u8) session->authenticated_role;
  buffer_write_adv(&session->out, REPLY_SIZE);

  // Notify write interest
  selector_set_interest_key(key, OP_WRITE);
}

void ash_handshake_reply_end(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);
  buffer_reset(&session->out);
}

admin_state ash_handshake_reply_write(selector_key *key) {
  admin_session *session = get_admin_session(key);

  isize sent = bp_send(&session->out, key->fd);
  if (sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      // Can't send because TCP buffer is full; retry when socket writable
      return AS_HANDSHAKE_REPLY;
    } else {
      return AS_ERROR;
    }
  }

  if (!buffer_can_read(&session->out)) {
    selector_set_interest_key(key, OP_NOOP); // Clear write interest
    return _next_state(session);             // Done
  }

  return AS_HANDSHAKE_REPLY; // More to send
}
