#ifndef STATE_REPLY_HEADER
#define STATE_REPLY_HEADER

#include <server/socks.h>

void sh_reply_begin(u32 state, selector_key *key);
void sh_reply_end(u32 state, selector_key *key);
socks_state sh_reply_write(selector_key *key);

#endif
