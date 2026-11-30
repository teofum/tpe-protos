#ifndef STATE_HELLO_HEADER
#define STATE_HELLO_HEADER

#include <server/socks.h>

void sh_hello_begin(u32 state, selector_key *key);
void sh_hello_end(u32 state, selector_key *key);
socks_state sh_hello_read(selector_key *key);

#endif
