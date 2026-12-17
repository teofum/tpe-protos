#include <shared/log_types.h>

const char *log_type_name[] = {
  [LOG_TYPE_AUTH] = "[auth]",
  [LOG_TYPE_CONNECT] = "[connect]",
  [LOG_TYPE_CLOSE] = "[close]",
  [LOG_TYPE_ADMIN] = "[admin]",
  [LOG_TYPE_POP3_CRED] = "[pop3]",
};

const char *log_auth_result_name[] = {
  [LOG_AUTH_OK] = "success",
  [LOG_AUTH_UNKNOWN_USER] = "unknown user",
  [LOG_AUTH_BAD_PASSWORD] = "bad password",
  [LOG_AUTH_INVALID_CREDENTIAL] = "invalid credential",
};

const char *log_close_reason_name[] = {
  [LOG_CLOSE_CLIENT_CLOSED] = "client closed",
  [LOG_CLOSE_REMOTE_CLOSED] = "remote closed",
  [LOG_CLOSE_IO_ERROR] = "io error",
  [LOG_CLOSE_HANDSHAKE_TIMEOUT] = "handshake timeout",
  [LOG_CLOSE_CONNECT_TIMEOUT] = "connect timeout",
  [LOG_CLOSE_RELAY_IDLE_TIMEOUT] = "relay idle timeout",
  [LOG_CLOSE_PROTOCOL_ERROR] = "protocol error",
  [LOG_CLOSE_NO_ACCEPTABLE_AUTH_METHOD] = "no acceptable auth method",
  [LOG_CLOSE_AUTH_FAILED] = "auth failed",
  [LOG_CLOSE_REQUEST_FAILED] = "request failed",
  [LOG_CLOSE_KILLED_BY_ADMIN] = "killed by admin",
  [LOG_CLOSE_SERVER_SHUTDOWN] = "server shutdown",
};
