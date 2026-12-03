#ifndef STATE_AUTH_REPLY_HEADER
#define STATE_AUTH_REPLY_HEADER

#include <server/socks.h>

void sh_auth_reply_begin(u32 state, selector_key *key);
void sh_auth_reply_end(u32 state, selector_key *key);
socks_state sh_auth_reply_write(selector_key *key);

#endif
