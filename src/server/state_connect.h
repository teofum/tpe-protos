#ifndef STATE_CONNECT_HEADER
#define STATE_CONNECT_HEADER

#include <server/socks.h>

void sh_connect_begin(u32 state, selector_key *key);
void sh_connect_end(u32 state, selector_key *key);
socks_state sh_connect_write(selector_key *key);
socks_state sh_connect_timeout(selector_key *key);

#endif
