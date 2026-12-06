#ifndef SESSION_BUFFERS_HEADER
#define SESSION_BUFFERS_HEADER

#include <server/socks.h>

/** Capture the live config and allocate the handshake buffers for a new,
 * zero-initialized session. The live config store must be initialized. Call
 * once when accepting it, before any state handler. Allocation failures follow
 * the project's fatal allocation policy.
 */
void socks_session_init_buffers(socks_session *session);

/** Allocate both relay buffers on first entry into relay, using the config
 * captured at acceptance even if the live settings have since changed.
 * The relay state must call this before using c2r/r2c. Repeated calls preserve
 * queued data. The session must have been initialized with init_buffers.
 */
void socks_session_init_relay_buffers(socks_session *session);

/** Release all owned buffer storage and clear its descriptors. Repeating this
 * is harmless. Does not close sockets, free state data or free the session.
 * State handlers must finish before the session releases its buffers.
 */
void socks_session_free_buffers(socks_session *session);

#endif
