#include <assert.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>
#include <string.h>

#include "state_relay.h"

#define BUF_SIZE 16 * 1024 // 16KB

/* -- Internal state -------------------------------------------------------- */

struct sd_relay {};

static sd_relay *_sd_init() {
  sd_relay *sd = new(sd_relay);
  return sd;
}

static void _sd_destroy(sd_relay *sd) {
  if (!sd) return;
  free(sd);
}

/* -- Helpers --------------------------------------------------------------- */

void sh_relay_begin(u32 state, selector_key *key) {
  socks_session *session = get_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.relay == NULL);
  session->state_data.relay = _sd_init();

  // Initialize relay buffers
  buffer_inita(&session->c2r, BUF_SIZE);
  buffer_inita(&session->r2c, BUF_SIZE);

  // Notify read interests
  selector_set_interest_key(key, OP_READ);
  selector_set_interest_key(key, OP_READ);
}

void sh_relay_end(u32 state, selector_key *key) {
  socks_session *session = get_session(key);
}

socks_state sh_relay_read(selector_key *key) {
}

socks_state sh_relay_write(selector_key *key) {
}
