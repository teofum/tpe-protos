#include "session_close.h"

static bool _is_forced_end(socks_end_cause cause) {
  return cause == SES_END_KILLED || cause == SES_END_HANDSHAKE_TIMEOUT ||
         cause == SES_END_CONNECT_TIMEOUT || cause == SES_END_RELAY_TIMEOUT;
}

static log_close_reason _reason_from_end_cause(socks_end_cause cause) {
  switch (cause) {
  case SES_END_CLIENT_CLOSED:
    return LOG_CLOSE_CLIENT_CLOSED;
  case SES_END_REMOTE_CLOSED:
    return LOG_CLOSE_REMOTE_CLOSED;
  case SES_END_PROTOCOL_ERROR:
    return LOG_CLOSE_PROTOCOL_ERROR;
  case SES_END_HANDSHAKE_TIMEOUT:
    return LOG_CLOSE_HANDSHAKE_TIMEOUT;
  case SES_END_CONNECT_TIMEOUT:
    return LOG_CLOSE_CONNECT_TIMEOUT;
  case SES_END_RELAY_TIMEOUT:
    return LOG_CLOSE_RELAY_IDLE_TIMEOUT;
  case SES_END_KILLED:
    return LOG_CLOSE_KILLED_BY_ADMIN;
  default:
    return LOG_CLOSE_IO_ERROR;
  }
}

log_close_reason session_close_reason(
  const socks_session *session,
  socks_state final_state,
  bool server_shutting_down
) {
  if (server_shutting_down) return LOG_CLOSE_SERVER_SHUTDOWN;
  socks_end_cause cause = session->access.end_cause;
  if (_is_forced_end(cause)) return _reason_from_end_cause(cause);

  switch (session->outcome) {
  case SES_NO_METHODS:
    return LOG_CLOSE_NO_ACCEPTABLE_AUTH_METHOD;
  case SES_AUTH_FAIL:
    return LOG_CLOSE_AUTH_FAILED;
  case SES_REPLIED:
    if (session->request_status != S5R_SUCCESS) return LOG_CLOSE_REQUEST_FAILED;
    if (final_state == ST_ERROR) return LOG_CLOSE_IO_ERROR;
    break;
  case SES_ABORTED:
    break;
  }
  return _reason_from_end_cause(cause);
}
