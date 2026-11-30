#include <server/socks.h>

#include "state_hello.h"

void sh_hello_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // Initialize handshake buffers
  // TODO free these when leaving the last state that uses them
  buffer_inita(&session->hs_in, 512);
  buffer_inita(&session->hs_out, 512);

  // TODO init hello parser
}

void sh_hello_end(u32 state, selector_key *key) {}

socks_state sh_hello_read(selector_key *key) {
  return ST_ERROR; // TODO
}
