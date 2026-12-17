#ifndef LOG_TYPES_HEADER
#define LOG_TYPES_HEADER

// Enum values are stored on disk: never reorder them.
typedef enum {
  LOG_TYPE_AUTH = 1,
  LOG_TYPE_CONNECT = 2,
  LOG_TYPE_CLOSE = 3,
  LOG_TYPE_ADMIN = 4,
  LOG_TYPE_POP3_CRED = 5,
} log_type;

typedef enum {
  LOG_AUTH_OK = 0,
  LOG_AUTH_UNKNOWN_USER = 1,
  LOG_AUTH_BAD_PASSWORD = 2,
  LOG_AUTH_INVALID_CREDENTIAL = 3,
} log_auth_result;

typedef enum {
  LOG_CLOSE_CLIENT_CLOSED = 1,
  LOG_CLOSE_REMOTE_CLOSED = 2,
  LOG_CLOSE_IO_ERROR = 3,
  LOG_CLOSE_HANDSHAKE_TIMEOUT = 4,
  LOG_CLOSE_CONNECT_TIMEOUT = 5,
  LOG_CLOSE_RELAY_IDLE_TIMEOUT = 6,
  LOG_CLOSE_PROTOCOL_ERROR = 7,
  LOG_CLOSE_NO_ACCEPTABLE_AUTH_METHOD = 8,
  LOG_CLOSE_AUTH_FAILED = 9,
  LOG_CLOSE_REQUEST_FAILED = 10,
  LOG_CLOSE_KILLED_BY_ADMIN = 11,
  LOG_CLOSE_SERVER_SHUTDOWN = 12,
} log_close_reason;

extern const char *log_type_name[];
extern const char *log_auth_result_name[];
extern const char *log_close_reason_name[];

#endif
