#include <stdlib.h>
#include <string.h>

#include <shared/hash_map.h>

#include "auth_store.h"

static map(char, char) _store;

static bool valid_credential(const char *value) {
  usize length = strnlen(value, AUTH_MAX_CREDENTIAL_LENGTH + 1);
  return length > 0 && length <= AUTH_MAX_CREDENTIAL_LENGTH;
}

// TODO: Consider migrating to asserts once all callers validate credentials.
#define VALIDATE_CREDENTIALS(username, password)                               \
  do {                                                                        \
    if (!(username) || !(password)) return AUTH_INVALID_ARGUMENT;              \
    if (!valid_credential(username) || !valid_credential(password)) {           \
      return AUTH_INVALID_CREDENTIAL;                                         \
    }                                                                         \
  } while (0)

void auth_init() {
  map_init(&_store, hash_cstring, compare_cstring);
  map_manage_keys(&_store, safe_strdup, (void (*)(char *)) free);
  map_manage_values(&_store, (void (*)(char *)) free);
}

void auth_shutdown() {
  map_free(&_store);
}

auth_result auth_authenticate(const char *username, const char *password) {
  VALIDATE_CREDENTIALS(username, password);

  const char *stored_passwd = map_get(&_store, username);
  if (!stored_passwd) return AUTH_USER_NOT_FOUND;

  // TODO we probably want to hash passwords...
  if (strcmp(password, stored_passwd) != 0) return AUTH_PASSWD_INCORRECT;
  return AUTH_SUCCESS;
}

auth_result auth_add_user(const char *username, const char *password) {
  VALIDATE_CREDENTIALS(username, password);

  const char *existing = map_get(&_store, username);
  if (existing) return AUTH_USER_ALREADY_EXISTS;

  char *copy = safe_strdup(password);
  if (!map_insert(&_store, username, copy)) {
    free(copy);
    return AUTH_USER_ALREADY_EXISTS;
  }
  return AUTH_SUCCESS;
}

auth_result auth_update_password(const char *username, const char *password) {
  VALIDATE_CREDENTIALS(username, password);
  if (!map_get(&_store, username)) return AUTH_USER_NOT_FOUND;

  map_put(&_store, username, safe_strdup(password));
  return AUTH_SUCCESS;
}

auth_result auth_delete_user(const char *username) {
  // TODO: Consider asserts for NULL or usernames longer than 255 bytes;
  // these indicate bugs in the caller.
  if (!username) return AUTH_INVALID_ARGUMENT;
  if (!valid_credential(username)) return AUTH_INVALID_CREDENTIAL;

  return map_delete(&_store, username) ? AUTH_SUCCESS : AUTH_USER_NOT_FOUND;
}

bool auth_register_user(const char *username, const char *password) {
  return auth_add_user(username, password) == AUTH_SUCCESS;
}

static int compare_users(const void *a, const void *b) {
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
  char *password;
  map_foreach(username, password, &_store) {
    strcpy(snapshot.users[i].username, username);
    strcpy(snapshot.users[i].password, password);
    i++;
  }
  qsort(snapshot.users, snapshot.count, sizeof(*snapshot.users), compare_users);
  return snapshot;
}

void auth_free_users_snapshot(auth_users_snapshot *snapshot) {
  if (!snapshot) return;
  free(snapshot->users);
  *snapshot = (auth_users_snapshot){0};
}
