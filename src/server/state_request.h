#ifndef STATE_REQUEST_HEADER
#define STATE_REQUEST_HEADER

#include <server/socks.h>

void sh_request_begin(u32 state, selector_key *key);
void sh_request_end(u32 state, selector_key *key);
socks_state sh_request_read(selector_key *key);

#endif
