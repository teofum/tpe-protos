#ifndef ADMIN_TYPES_HEADER
#define ADMIN_TYPES_HEADER

#include <shared/socks_types.h>
#include <shared/types.h>

#define ADMIN_MAGIC_LEN 4
#define ADMIN_MAX_DLEN 1024 * 1024 // 1MB

extern const u8 admin_magic[ADMIN_MAGIC_LEN];

typedef enum {
  /* General monitoring and config */
  AM_STATS = 0x00,
  AM_LOGS = 0x01,
  AM_GET_CONFIG = 0x03,
  AM_SET_CONFIG = 0x04,
  AM_SET_CONFIG_BATCH = 0x05,
  AM_GET_CONFIG_BATCH = 0x06,
  /* User management */
  AM_LIST_USERS = 0x10,
  AM_CREATE_USER = 0x11,
  AM_PASSWD_USER = 0x12,
  AM_GRANT_USER = 0x13,
  AM_DELETE_USER = 0x14,
  /* Session management */
  AM_LIST_SESSION = 0x20,
  AM_KILL_SESSION = 0x21,
} admin_method;

typedef enum {
  AR_SUCCESS = 0x00,       // Success response
  AR_SERVFAIL = 0x01,      // General server failure
  AR_INVALID_LOGIN = 0x02, // Bad credentials
  AR_UNAUTHORIZED = 0x03,  // User lacks required permission level
  AR_UNAVAILABLE = 0x04,   // Request method is not available
  AR_BAD_REQUEST = 0x05,   // Request is ill-formed or contains invalid data
} admin_status;
extern const char *admin_status_name[];

/** Network-order u64 fields in the STATS response DATA. */
typedef enum {
  ADMIN_STATS_TOTAL_SESSIONS = 0,
  ADMIN_STATS_CURRENT_SESSIONS,
  ADMIN_STATS_MAX_SESSIONS,
  ADMIN_STATS_RELAYED_BYTES_C2R,
  ADMIN_STATS_RELAYED_BYTES_R2C,
  ADMIN_STATS_REPLIES,
  ADMIN_STATS_ABORTED_SESSIONS = ADMIN_STATS_REPLIES + N_SOCKS_STATUSES,
  ADMIN_STATS_NO_METHOD_SESSIONS,
  ADMIN_STATS_AUTH_FAIL_SESSIONS,
  ADMIN_STATS_FIELD_COUNT,
} admin_stats_field;

#define ADMIN_STATS_WIRE_SIZE (ADMIN_STATS_FIELD_COUNT * sizeof(u64))

#endif
