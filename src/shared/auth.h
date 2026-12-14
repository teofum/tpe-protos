#ifndef AUTH_SHARED_HEADER
#define AUTH_SHARED_HEADER

#include <stdbool.h>

// RFC 1929 encodes each credential length in one octet, with a minimum of 1.
// Admin protocol auth is RFC 1929-compatible, so it shares the max length.
#define AUTH_MAX_CREDENTIAL_LENGTH 255u

/** User permissions, ordered by increasing access level. These values are also
 * the admin protocol's ROLE field values; do not renumber or reorder them.
 */
typedef enum {
  ROLE_USER = 0x00,    // SOCKS5 access only
  ROLE_MONITOR = 0x01, // SOCKS5 plus MONITOR-level admin requests
  ROLE_ADMIN = 0x02,   // SOCKS5 plus every admin request
} auth_role;

/** Validates a credential string (length) */
bool auth_credential_is_valid(const char *value);

/** Role helpers. Canonical names are exactly "USER", "MONITOR" and "ADMIN";
 * parsing is case-sensitive. Invalid or NULL roles have no name.
 */
bool auth_role_is_valid(auth_role role);
bool auth_role_parse(const char *name, auth_role *out_role);
const char *auth_role_name(auth_role role);

/** Whether granted role has at least the access level of required.
 * Invalid roles never allow access.
 */
bool auth_role_allows(auth_role granted, auth_role required);

#endif
