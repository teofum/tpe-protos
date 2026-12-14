#ifndef ADMIN_RESPONSE_HEADER
#define ADMIN_RESPONSE_HEADER

#include <server/admin.h>

void ash_response_begin(u32 state, selector_key *key);
void ash_response_end(u32 state, selector_key *key);
admin_state ash_response_write(selector_key *key);

#endif
