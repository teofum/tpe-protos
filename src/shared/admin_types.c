#include <shared/admin_types.h>

const u8 admin_magic[ADMIN_MAGIC_LEN] = {'A', 'B', 'F', 'R'};

const char *admin_status_name[] = {
  [AR_SUCCESS] = "success",
  [AR_SERVFAIL] = "server failure",
  [AR_INVALID_LOGIN] = "bad credentials",
  [AR_UNAUTHORIZED] = "unauthorized",
  [AR_UNAVAILABLE] = "method not available",
  [AR_BAD_REQUEST] = "request is malformed or contains invalid data",
};
