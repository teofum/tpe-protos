#ifndef ACCESS_LOG_HEADER
#define ACCESS_LOG_HEADER

#include <server/log_record.h>
#include <server/log_store.h>

log_store_status access_log_init();
log_store_status access_log_append(log_record *rec);
log_store_status access_log_flush();
void access_log_shutdown();

log_store_status access_log_auth(const socks_access_info *access);
log_store_status access_log_connect(
  const socks_access_info *access,
  const socks_address *connected,
  socks_status status
);
log_store_status access_log_close(
  const socks_access_info *access,
  log_close_reason reason,
  u64 duration_ms
);

log_store_status access_log_pop3_cred(
  const socks_access_info *access,
  const char *username,
  const char *password
);

#endif
