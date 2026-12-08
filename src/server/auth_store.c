#include <stdlib.h>
#include <string.h>

#include <shared/hash_map.h>

#include "auth_store.h"

static const char *const _role_names[] = {
  [ROLE_USER] = "USER",
  [ROLE_MONITOR] = "MONITOR",
  [ROLE_ADMIN] = "ADMIN",
};

static map(char, user_data) _store;

static bool _valid_credential(const char *value) {
  usize length = strnlen(value, AUTH_MAX_CREDENTIAL_LENGTH + 1);
  return length > 0 && length <= AUTH_MAX_CREDENTIAL_LENGTH;
}

// TODO: Consider migrating to asserts once all callers validate credentials.
#define VALIDATE_CREDENTIALS(username, password)                               \
  do {                                                                         \
    if (!(username) || !(password)) return AUTH_INVALID_ARGUMENT;              \
    if (!_valid_credential(username) || !_valid_credential(password)) {        \
      return AUTH_INVALID_CREDENTIAL;                                          \
    }                                                                          \
  } while (0)

bool auth_role_is_valid(auth_role role) {
  return role >= ROLE_USER && role <= ROLE_ADMIN;
}

bool auth_role_parse(const char *name, auth_role *out_role) {
  if (!name || !out_role) return false;
  for (auth_role role = ROLE_USER; role <= ROLE_ADMIN; role++) {
    if (strcmp(name, _role_names[role]) == 0) {
      *out_role = role;
      return true;
    }
  }
  return false;
}

const char *auth_role_name(auth_role role) {
  return auth_role_is_valid(role) ? _role_names[role] : NULL;
}

bool auth_role_allows(auth_role granted, auth_role required) {
  if (!auth_role_is_valid(granted) || !auth_role_is_valid(required)) {
    return false;
  }
  return granted >= required;
}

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
  strcpy(data->password, password);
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

  strcpy(data->password, password);
  return AUTH_SUCCESS;
}

auth_result auth_update_role(const char *username, auth_role role) {
  if (!username) return AUTH_INVALID_ARGUMENT;
  if (!_valid_credential(username)) return AUTH_INVALID_CREDENTIAL;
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
  if (!_valid_credential(username)) return AUTH_INVALID_CREDENTIAL;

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
    strcpy(snapshot.users[i].username, username);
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

void auth_free_users_snapshot(auth_users_snapshot *snapshot) {
  if (!snapshot) return;
  free(snapshot->users);
  *snapshot = (auth_users_snapshot){0};
}
