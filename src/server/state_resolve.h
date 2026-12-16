#ifndef STATE_RESOLVE_HEADER
#define STATE_RESOLVE_HEADER

#include <server/socks.h>

void sh_resolve_begin(u32 state, selector_key *key);
void sh_resolve_end(u32 state, selector_key *key);
socks_state sh_resolve_write(selector_key *key);
socks_state sh_resolve_block(selector_key *key);
socks_state sh_resolve_timeout(selector_key *key);
/** Block until every DNS worker thread has finished. Call after closing all
 * sessions and before destroying the selector the workers notify. */
void resolve_wait_workers(void);

#endif
