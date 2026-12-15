#ifndef ADMIN_HANDSHAKE_REPLY_HEADER
#define ADMIN_HANDSHAKE_REPLY_HEADER

#include <server/admin.h>

void ash_handshake_reply_begin(u32 state, selector_key *key);
void ash_handshake_reply_end(u32 state, selector_key *key);
admin_state ash_handshake_reply_write(selector_key *key);

#endif
