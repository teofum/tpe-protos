#ifndef ADMIN_SESSION_STATE_HEADER
#define ADMIN_SESSION_STATE_HEADER

#include <server/socks.h>

// Session state codes shared by LIST SESSION and LOGS
typedef enum {
  ASS_HANDSHAKE = 0x00,
  ASS_AUTH = 0x01,
  ASS_REQUEST = 0x02,
  ASS_RESOLVING = 0x03,
  ASS_CONNECTING = 0x04,
  ASS_REPLY = 0x05,
  ASS_RELAY = 0x06,
  ASS_CLOSING = 0xFF,
} admin_session_state;

admin_session_state admin_session_state_code(socks_state state);

#endif
