#include <stdlib.h>
#include <string.h>

#include <shared/types.h>

#include "auth.h"

static const char *const _role_names[] = {
  [ROLE_USER] = "USER",
  [ROLE_MONITOR] = "MONITOR",
  [ROLE_ADMIN] = "ADMIN",
};

bool auth_credential_is_valid(const char *value) {
  usize length = strnlen(value, AUTH_MAX_CREDENTIAL_LENGTH + 1);
  return length > 0 && length <= AUTH_MAX_CREDENTIAL_LENGTH;
}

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
