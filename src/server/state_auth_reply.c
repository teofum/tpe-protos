#include <assert.h>
#include <errno.h>
#include <sys/socket.h>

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
  // Close the connection if we're returning no acceptable methods.
  return authenticated ? ST_DONE : ST_REQUEST;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_auth_reply_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Initialize handshake output buffer
  // TODO free when leaving the last state that uses them
  buffer_inita(&session->hs_out, 512);

  // State data MUST be null on handoff
  assert(session->state_data.auth_reply == NULL);
  // Auth-Reply state doesn't need any internal state

  // Fill out buffer with reply
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&session->hs_out, &avail);
  assert(avail >= REPLY_SIZE); // Sanity check, we just initialized the buffer
  write_ptr[0] = AUTH_VER;
  write_ptr[1] = (u8) session->authenticated ? AUTH_SUCCESS : AUTH_FAIL;
  buffer_write_adv(&session->hs_out, REPLY_SIZE);

  // Notify write interest
  selector_set_interest_key(key, OP_WRITE);
}

void sh_auth_reply_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  buffer_compact(&session->hs_out);
}

socks_state sh_auth_reply_write(selector_key *key) {
  socks_session *session = get_session(key);

  usize bytes_left;
  u8 *read_ptr = buffer_read_ptr(&session->hs_out, &bytes_left);

  isize bytes_sent;
  do {
    bytes_sent = send(key->fd, read_ptr, bytes_left, 0);
  } while (bytes_sent == -1 && errno == EINTR);

  if (bytes_sent == -1) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      // Can't send because TCP buffer is full; retry when socket writable
      return ST_AUTH_REPLY;
    } else {
      return ST_ERROR;
    }
  }

  buffer_read_adv(&session->hs_out, bytes_sent);
  if (bytes_sent == bytes_left) {
    selector_set_interest_key(key, OP_NOOP);    // Clear write interest
    return _next_state(session->authenticated); // Done
  }

  return ST_AUTH_REPLY; // More to send
}
