#include <stdlib.h>
#include <string.h>

#include <shared/hash_map.h>

#include "auth_store.h"

static map(char, char) _store;

static bool valid_credential(const char *value) {
  usize length = strnlen(value, AUTH_MAX_CREDENTIAL_LENGTH + 1);
  return length > 0 && length <= AUTH_MAX_CREDENTIAL_LENGTH;
}

static char *copy_credential(const char *value) {
  usize size = strlen(value) + 1;
  char *copy = new_array(char, size);
  memcpy(copy, value, size);
  return copy;
}

void auth_init(void) {
  map_init(&_store, hash_cstring, compare_cstring);
  map_manage_keys(&_store, copy_credential, (void (*)(char *)) free);
  map_manage_values(&_store, (void (*)(char *)) free);
}

void auth_shutdown(void) {
  map_free(&_store);
}

auth_result auth_authenticate(const char *username, const char *password) {
  if (!username || !password) return AUTH_INVALID_ARGUMENT;
  if (!valid_credential(username) || !valid_credential(password)) {
    return AUTH_INVALID_CREDENTIAL;
  }

  const char *stored_passwd = map_get(&_store, username);
  if (!stored_passwd) return AUTH_USER_NOT_FOUND;

  // TODO we probably want to hash passwords...
  if (strcmp(password, stored_passwd) != 0) return AUTH_PASSWD_INCORRECT;
  return AUTH_SUCCESS;
}

auth_result auth_add_user(const char *username, const char *password) {
  if (!username || !password) return AUTH_INVALID_ARGUMENT;
  if (!valid_credential(username) || !valid_credential(password)) {
    return AUTH_INVALID_CREDENTIAL;
  }

  const char *existing = map_get(&_store, username);
  if (existing) return AUTH_USER_ALREADY_EXISTS;

  char *copy = copy_credential(password);
  if (!map_insert(&_store, username, copy)) {
    free(copy);
    return AUTH_USER_ALREADY_EXISTS;
  }
  return AUTH_SUCCESS;
}

auth_result auth_update_password(const char *username, const char *password) {
  if (!username || !password) return AUTH_INVALID_ARGUMENT;
  if (!valid_credential(username) || !valid_credential(password)) {
    return AUTH_INVALID_CREDENTIAL;
  }
  if (!map_get(&_store, username)) return AUTH_USER_NOT_FOUND;

  free(map_upsert(&_store, username, copy_credential(password)));
  return AUTH_SUCCESS;
}

auth_result auth_delete_user(const char *username) {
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

auth_users_snapshot auth_get_users(void) {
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
