#include <assert.h>

#include <server/socks.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/types.h>

#include "state_hello_reply.h"

/* -- Internal state -------------------------------------------------------- */

// typedef enum {
//   DONE,
//   ERROR,
// } hello_reply_state;
//
// struct sd_hello_reply {};
//
// static sd_hello_reply *_sd_init() {
//   sd_hello_reply *sd = new(sd_hello_reply);
//   return sd;
// }
//
// static void _sd_destroy(sd_hello_reply *sd) {
//   if (!sd) return;
//   free(sd);
// }

/* -- Handlers -------------------------------------------------------------- */

void sh_hello_reply_begin(u32 state, selector_key *key) {}

void sh_hello_reply_end(u32 state, selector_key *key) {}

socks_state sh_hello_reply_write(selector_key *key) {
  return ST_ERROR; // TODO
}
