#ifndef STATE_RELAY_HEADER
#define STATE_RELAY_HEADER

#include <server/socks.h>

void sh_relay_begin(u32 state, selector_key *key);
void sh_relay_end(u32 state, selector_key *key);
socks_state sh_relay_read(selector_key *key);
socks_state sh_relay_write(selector_key *key);

#endif
