#include "socks_types.h"

const char *socks_status_name[N_SOCKS_STATUSES] = {
  [S5R_SUCCESS] = "success",
  [S5R_SERVFAIL] = "server failure",
  [S5R_CONN_NOT_ALLOWED] = "conn not allowed",
  [S5R_UNREACHABLE_NETWORK] = "unreachable net",
  [S5R_UNREACHABLE_HOST] = "unreachable host",
  [S5R_CONN_REFUSED] = "conn refused",
  [S5R_TTL_EXPIRED] = "ttl expired",
  [S5R_BAD_COMMAND] = "bad command",
  [S5R_BAD_ATYPE] = "bad address type",
};
