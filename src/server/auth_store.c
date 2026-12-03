#include <string.h>

#include <shared/hash_map.h>

#include "auth_store.h"

static map(char, char) _store;

void auth_init() {
  map_init(&_store, hash_cstring, compare_cstring);
  map_manage_keys(&_store, strdup, (void (*)(char *)) free);
  map_manage_values(&_store, (void (*)(char *)) free);
}

void auth_shutdown() {
  map_free(&_store);
}

auth_result auth_authenticate(const char *username, const char *password) {
  const char *stored_passwd = map_get(&_store, username);
  if (!stored_passwd) return AUTH_USER_NOT_FOUND;

  // TODO we probably want to hash passwords...
  if (strcmp(password, stored_passwd) != 0) return AUTH_PASSWD_INCORRECT;
  return AUTH_SUCCESS;
}

bool auth_register_user(const char *username, const char *password) {
  const char *existing = map_get(&_store, username);
  if (existing) return false;

  return map_insert(&_store, username, strdup(password));
}
