#ifndef AUTH_STORE_HEADER
#define AUTH_STORE_HEADER

#include <stdbool.h>

#include <shared/types.h>

// RFC 1929 encodes each credential length in one octet, with a minimum of 1.
#define AUTH_MAX_CREDENTIAL_LENGTH 255u

typedef enum {
  AUTH_SUCCESS,
  AUTH_USER_NOT_FOUND,
  AUTH_PASSWD_INCORRECT,
  AUTH_USER_ALREADY_EXISTS,
  AUTH_INVALID_ARGUMENT,
  AUTH_INVALID_CREDENTIAL,
} auth_result;

typedef struct {
  char username[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
} auth_user;

typedef struct {
  usize count;
  auth_user *users;
} auth_users_snapshot;

/** Initialize/shut down on the server thread, as with all store access.
 * Owned snapshots may be passed to workers and outlive the store.
 */
void auth_init(void);
void auth_shutdown(void);

/** Credentials are NUL-terminated strings of 1..255 bytes. No delimiters or
 * whitespace are reserved here; file/protocol parsers handle their encoding.
 * NULL arguments return AUTH_INVALID_ARGUMENT; invalid lengths return
 * AUTH_INVALID_CREDENTIAL. Failed operations leave the store unchanged.
 */
auth_result auth_authenticate(const char *username, const char *password);

/** Add only: existing users return AUTH_USER_ALREADY_EXISTS. */
auth_result auth_add_user(const char *username, const char *password);

/** Update/delete only: missing users return AUTH_USER_NOT_FOUND.
 * Changes affect subsequent authentication, without closing existing sessions.
 */
auth_result auth_update_password(const char *username, const char *password);
auth_result auth_delete_user(const char *username);

/** Compatibility wrapper: true exactly when auth_add_user succeeds. */
bool auth_register_user(const char *username, const char *password);

/** Return owned users/credentials sorted by username. Empty stores return
 * {0, NULL}. Release with auth_free_users_snapshot; do not free shallow copies.
 * Allocation failures follow the project's safe_calloc policy.
 */
auth_users_snapshot auth_get_users(void);

/** Free and reset the snapshot. NULL/already-cleared snapshots are harmless. */
void auth_free_users_snapshot(auth_users_snapshot *snapshot);

#endif
