#ifndef AUTH_STORE_HEADER
#define AUTH_STORE_HEADER

#include <stdbool.h>

#include <shared/types.h>

// RFC 1929 encodes each credential length in one octet, with a minimum of 1.
#define AUTH_MAX_CREDENTIAL_LENGTH 255u

/** User permissions, ordered by increasing access level. These values are also
 * the admin protocol's ROLE field values; do not renumber or reorder them.
 */
typedef enum {
  ROLE_USER = 0x00,    // SOCKS5 access only
  ROLE_MONITOR = 0x01, // SOCKS5 plus MONITOR-level admin requests
  ROLE_ADMIN = 0x02,   // SOCKS5 plus every admin request
} auth_role;

/** Per-user store data. Kept separate from the snapshot record so future
 * fields (e.g. suspension) only need to be added in one place.
 */
typedef struct {
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_role role;
} user_data;

typedef struct {
  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  user_data data;
} auth_user;

typedef struct {
  usize count;
  auth_user *users;
} auth_users_snapshot;

typedef enum {
  AUTH_SUCCESS,
  AUTH_USER_NOT_FOUND,
  AUTH_PASSWD_INCORRECT,
  AUTH_UNAUTHORIZED,
  AUTH_USER_ALREADY_EXISTS,
  AUTH_INVALID_ARGUMENT,
  AUTH_INVALID_CREDENTIAL,
} auth_result;

/** Initialize/shut down on the server thread, as with all store access.
 * Owned snapshots may be passed to workers and outlive the store.
 */
void auth_init();
void auth_shutdown();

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

/** Credentials are NUL-terminated strings of 1..255 bytes. No delimiters or
 * whitespace are reserved here; file/protocol parsers handle their encoding.
 * NULL arguments return AUTH_INVALID_ARGUMENT; invalid lengths return
 * AUTH_INVALID_CREDENTIAL. Failed operations leave the store unchanged.
 *
 * Credentials are checked before the role, so wrong passwords return
 * AUTH_PASSWD_INCORRECT and AUTH_UNAUTHORIZED only follows valid credentials.
 * out_role, when non-NULL, is set to ROLE_USER (0x00) on entry and to the
 * authenticated user's role on AUTH_SUCCESS.
 */
auth_result auth_authenticate(
  const char *username,
  const char *password,
  auth_role required_role,
  auth_role *out_role
);

/** Add only: existing users return AUTH_USER_ALREADY_EXISTS. An invalid role
 * returns AUTH_INVALID_ARGUMENT.
 */
auth_result
auth_add_user(const char *username, const char *password, auth_role role);

/** Update/delete only: missing users return AUTH_USER_NOT_FOUND.
 * Changes affect subsequent authentication, without closing existing sessions.
 */
auth_result auth_update_password(const char *username, const char *password);
auth_result auth_update_role(const char *username, auth_role role);
auth_result auth_delete_user(const char *username);

/** Compare two auth_user records by username, for use with qsort. */
int auth_compare_users(const void *a, const void *b);

/** Return owned users/credentials sorted by username. Empty stores return
 * {0, NULL}. Release with auth_free_users_snapshot; do not free shallow copies.
 * Allocation failures follow the project's safe_calloc policy.
 */
auth_users_snapshot auth_get_users();

/** Free and reset the snapshot. NULL/already-cleared snapshots are harmless. */
void auth_free_users_snapshot(auth_users_snapshot *snapshot);

#endif
