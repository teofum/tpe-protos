#ifndef SESSION_CLOSE_HEADER
#define SESSION_CLOSE_HEADER

#include <server/log_record.h>
#include <server/socks.h>

log_close_reason session_close_reason(
  const socks_session *session,
  socks_state final_state,
  bool server_shutting_down
);

#endif
