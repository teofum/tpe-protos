#ifndef AUTH_STORE_HEADER
#define AUTH_STORE_HEADER

#include <stdbool.h>

typedef enum {
  AUTH_SUCCESS,
  AUTH_USER_NOT_FOUND,
  AUTH_PASSWD_INCORRECT,
} auth_result;

void auth_init();
void auth_shutdown();

auth_result auth_authenticate(const char *username, const char *password);

bool auth_register_user(const char *username, const char *password);

#endif
