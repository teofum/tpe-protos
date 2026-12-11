#ifndef ADMIN_HANDSHAKE_HEADER
#define ADMIN_HANDSHAKE_HEADER

#include <server/admin.h>

void ash_handshake_begin(u32 state, selector_key *key);
void ash_handshake_end(u32 state, selector_key *key);
admin_state ash_handshake_read(selector_key *key);

#endif
