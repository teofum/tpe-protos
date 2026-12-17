#ifndef RESPONSE_HEADER
#define RESPONSE_HEADER

#include <client_shared/client.h>
#include <client/state.h>

/**
 * Pops any queued responses, handles them and updates client state accordingly.
 * Returns `true` if all responses were handled success responses. Upon finding
 * an error response, or a response that cannot be handled, returns `false`. In
 * this case there MAY be more responses still queued.
 */
bool res_handle_responses(client *cli, cs_client *cs);

#endif
