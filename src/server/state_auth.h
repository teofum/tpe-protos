#ifndef STATE_AUTH_HEADER
#define STATE_AUTH_HEADER

#include <server/socks.h>

void sh_auth_begin(u32 state, selector_key *key);
void sh_auth_end(u32 state, selector_key *key);
socks_state sh_auth_read(selector_key *key);

#endif
