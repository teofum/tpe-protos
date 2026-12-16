#include <stdlib.h>
#include <string.h>

#include <shared/hash_map.h>

#include "auth_store.h"

static map(char, user_data) _store;

// TODO: Consider migrating to asserts once all callers validate credentials.
#define VALIDATE_CREDENTIALS(username, password)                               \
  do {                                                                         \
    if (!(username) || !(password)) return AUTH_INVALID_ARGUMENT;              \
    if (                                                                       \
      !auth_credential_is_valid(username) ||                                   \
      !auth_credential_is_valid(password)                                      \
    ) {                                                                        \
      return AUTH_INVALID_CREDENTIAL;                                          \
    }                                                                          \
  } while (0)

void auth_init() {
  map_init(&_store, hash_cstring, compare_cstring);
  map_manage_keys(&_store, safe_strdup, (void (*)(char *)) free);
  map_manage_values(&_store, (void (*)(user_data *)) free);
}

void auth_shutdown() {
  map_free(&_store);
}

auth_result auth_authenticate(
  const char *username,
  const char *password,
  auth_role required_role,
  auth_role *out_role
) {
  // The admin protocol's ROLE field is ROLE_USER (0x00) on failure.
  if (out_role) *out_role = ROLE_USER;

  VALIDATE_CREDENTIALS(username, password);
  if (!auth_role_is_valid(required_role)) return AUTH_INVALID_ARGUMENT;

  const user_data *stored = map_get(&_store, username);
  if (!stored) return AUTH_USER_NOT_FOUND;

  // TODO we probably want to hash passwords...
  if (strcmp(password, stored->password) != 0) return AUTH_PASSWD_INCORRECT;
  if (!auth_role_allows(stored->role, required_role)) return AUTH_UNAUTHORIZED;

  if (out_role) *out_role = stored->role;
  return AUTH_SUCCESS;
}

auth_result
auth_add_user(const char *username, const char *password, auth_role role) {
  VALIDATE_CREDENTIALS(username, password);
  if (!auth_role_is_valid(role)) return AUTH_INVALID_ARGUMENT;

  const user_data *existing = map_get(&_store, username);
  if (existing) return AUTH_USER_ALREADY_EXISTS;

  user_data *data = new(user_data);
  strlcpy(data->password, password, sizeof data->password);
  data->role = role;
  if (!map_insert(&_store, username, data)) {
    free(data);
    return AUTH_USER_ALREADY_EXISTS;
  }
  return AUTH_SUCCESS;
}

auth_result auth_update_password(const char *username, const char *password) {
  VALIDATE_CREDENTIALS(username, password);

  user_data *data = map_get(&_store, username);
  if (!data) return AUTH_USER_NOT_FOUND;

  strlcpy(data->password, password, sizeof data->password);
  return AUTH_SUCCESS;
}

auth_result auth_update_role(const char *username, auth_role role) {
  if (!username) return AUTH_INVALID_ARGUMENT;
  if (!auth_credential_is_valid(username)) return AUTH_INVALID_CREDENTIAL;
  if (!auth_role_is_valid(role)) return AUTH_INVALID_ARGUMENT;

  user_data *data = map_get(&_store, username);
  if (!data) return AUTH_USER_NOT_FOUND;

  data->role = role;
  return AUTH_SUCCESS;
}

auth_result auth_delete_user(const char *username) {
  // TODO: Consider asserts for NULL or usernames longer than 255 bytes;
  // these indicate bugs in the caller.
  if (!username) return AUTH_INVALID_ARGUMENT;
  if (!auth_credential_is_valid(username)) return AUTH_INVALID_CREDENTIAL;

  return map_delete(&_store, username) ? AUTH_SUCCESS : AUTH_USER_NOT_FOUND;
}

int auth_compare_users(const void *a, const void *b) {
  const auth_user *first = a;
  const auth_user *second = b;
  return strcmp(first->username, second->username);
}

auth_users_snapshot auth_get_users() {
  auth_users_snapshot snapshot = {.count = map_size(&_store)};
  if (snapshot.count == 0) return snapshot;

  snapshot.users = new_array(auth_user, snapshot.count);
  usize i = 0;
  const char *username;
  user_data *data;
  map_foreach(username, data, &_store) {
    strlcpy(
      snapshot.users[i].username,
      username,
      sizeof snapshot.users[i].username
    );
    snapshot.users[i].data = *data;
    i++;
  }
  qsort(
    snapshot.users,
    snapshot.count,
    sizeof(*snapshot.users),
    auth_compare_users
  );
  return snapshot;
}

auth_result auth_get_role(const char *username, auth_role *role) {
  if (!username) return AUTH_INVALID_ARGUMENT;
  if (!auth_credential_is_valid(username)) return AUTH_INVALID_CREDENTIAL;

  user_data *data = map_get(&_store, username);
  if (!data) return AUTH_USER_NOT_FOUND;

  *role = data->role;
  return AUTH_SUCCESS;
}

void auth_free_users_snapshot(auth_users_snapshot *snapshot) {
  if (!snapshot) return;
  free(snapshot->users);
  *snapshot = (auth_users_snapshot){0};
}
