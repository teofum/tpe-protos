#include "admin_session_state.h"

admin_session_state admin_session_state_code(socks_state state) {
  switch (state) {
  case ST_HELLO:
  case ST_HELLO_REPLY:
    return ASS_HANDSHAKE;
  case ST_AUTH:
  case ST_AUTH_REPLY:
    return ASS_AUTH;
  case ST_REQUEST:
    return ASS_REQUEST;
  case ST_RESOLVE:
    return ASS_RESOLVING;
  case ST_CONNECT:
    return ASS_CONNECTING;
  case ST_SOCKS_REPLY:
    return ASS_REPLY;
  case ST_RELAY:
    return ASS_RELAY;
  default:
    return ASS_CLOSING;
  }
}
