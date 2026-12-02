#include <assert.h>
#include <errno.h>
#include <sys/socket.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>

#include "state_hello_reply.h"

#define REPLY_SIZE 2 // Version + Method

/* -- State machine logic --------------------------------------------------- */

static socks_state _next_state(socks_auth_method auth_method) {
  // Close the connection if we're returning no acceptable methods.
  return auth_method == S5A_NO_ACCEPTABLE_METHODS ? ST_DONE : ST_AUTH;
}

/* -- Handlers -------------------------------------------------------------- */

void sh_hello_reply_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Initialize handshake output buffer
  // TODO free when leaving the last state that uses them
  buffer_inita(&session->hs_out, 512);

  // State data MUST be null on handoff
  assert(session->state_data.hello_reply == NULL);
  // Hello-Reply state doesn't need any internal state

  // Fill out buffer with reply
  usize avail;
  u8 *write_ptr = buffer_write_ptr(&session->hs_out, &avail);
  assert(avail >= REPLY_SIZE); // Sanity check, we just initialized the buffer
  write_ptr[0] = SOCKS_VER;
  write_ptr[1] = (u8) session->auth_method;
  buffer_write_adv(&session->hs_out, REPLY_SIZE);

  // Notify write interest
  selector_set_interest_key(key, OP_WRITE);
}

void sh_hello_reply_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
  buffer_compact(&session->hs_out);
}

socks_state sh_hello_reply_write(selector_key *key) {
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
      return ST_HELLO_REPLY;
    } else {
      return ST_ERROR;
    }
  }

  buffer_read_adv(&session->hs_out, bytes_sent);
  if (bytes_sent == bytes_left) {
    selector_set_interest_key(key, OP_NOOP);  // Clear write interest
    return _next_state(session->auth_method); // Done
  }

  return ST_HELLO_REPLY; // More to send
}
