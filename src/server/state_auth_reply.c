#include <assert.h>
#include <errno.h>
#include <sys/socket.h>

#include <server/access_log.h>
#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "state_auth_reply.h"

#define REPLY_SIZE 2 // Version + Method

#define AUTH_SUCCESS 0x00
#define AUTH_FAIL 0x42 // RFC 1929: any non-zero value indicates failure

/* -- State machine logic --------------------------------------------------- */

static socks_state _next_state(bool authenticated) {
  // Close the connection if authentication failed.
  return authenticated ? ST_REQUEST : ST_DONE;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_auth_reply_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  access_log_auth(&session->access);

  // Reset the output buffer
  buffer_reset(&session->hs_out);

  // Auth-Reply state doesn't need any internal state

  // Fill out buffer with reply
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&session->hs_out, &avail);
  assert(avail >= REPLY_SIZE); // Sanity check, we just initialized the buffer
  write_ptr[0] = AUTH_VER;
  write_ptr[1] =
    (u8) session_is_authenticated(session) ? AUTH_SUCCESS : AUTH_FAIL;
  buffer_write_adv(&session->hs_out, REPLY_SIZE);

  // Notify write interest
  selector_set_interest_key(key, OP_WRITE);
}

void sh_auth_reply_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  buffer_reset(&session->hs_out);
}

socks_state sh_auth_reply_write(selector_key *key) {
  socks_session *session = get_session(key);

  isize sent = bp_send(&session->hs_out, key->fd);
  if (sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      // Can't send because TCP buffer is full; retry when socket writable
      return ST_AUTH_REPLY;
    } else {
      return ST_ERROR;
    }
  }

  if (!buffer_can_read(&session->hs_out)) {
    if (!session_is_authenticated(session)) session->outcome = SES_AUTH_FAIL;
    selector_set_interest_key(key, OP_NOOP); // Clear write interest
    return _next_state(session_is_authenticated(session)); // Done
  }

  return ST_AUTH_REPLY; // More to send
}
