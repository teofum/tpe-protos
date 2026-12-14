#include <server/access_log.h>

typedef struct {
  u32 auth_calls;
  u32 connect_calls;
  socks_access_info access;
  bool has_connected;
  socks_address connected;
  socks_status status;
} access_log_mock_state;

static access_log_mock_state access_log_mock;

static void access_log_mock_reset(void) {
  memset(&access_log_mock, 0, sizeof access_log_mock);
}

log_store_status access_log_auth(const socks_access_info *access) {
  access_log_mock.auth_calls++;
  access_log_mock.access = *access;
  return LOG_STORE_OK;
}

log_store_status access_log_connect(
  const socks_access_info *access,
  const socks_address *connected,
  socks_status status
) {
  access_log_mock.connect_calls++;
  access_log_mock.access = *access;
  access_log_mock.has_connected = connected != NULL;
  if (connected) access_log_mock.connected = *connected;
  access_log_mock.status = status;
  return LOG_STORE_OK;
}
