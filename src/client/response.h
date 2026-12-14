#ifndef RESPONSE_HEADER
#define RESPONSE_HEADER

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_config.h>

/** Parse a successful GET CONFIG response. Rejects malformed wire data. */
bool res_get_config(const client_response *res, admin_config_value *out);

/** Validate the empty success response for SET CONFIG. */
bool res_set_config(const client_response *res);
bool res_set_config_batch(const client_response *res);

/**
 * Pops any queued responses, handles them and updates client state accordingly.
 * Returns `true` if all responses were handled success responses. Upon finding
 * an error response, or a response that cannot be handled, returns `false`. In
 * this case there MAY be more responses still queued.
 */
bool res_handle_responses(client *cli, cs_client *cs);

#endif
