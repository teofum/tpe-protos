#ifndef ADMIN_REQUEST_HEADER
#define ADMIN_REQUEST_HEADER

#include <server/admin.h>

void ash_request_begin(u32 state, selector_key *key);
void ash_request_end(u32 state, selector_key *key);
admin_state ash_request_read(selector_key *key);
admin_state ash_request_write(selector_key *key);
admin_state ash_request_block(selector_key *key);

#endif
