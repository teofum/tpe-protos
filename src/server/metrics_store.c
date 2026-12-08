#include <server/socks.h>
#include <shared/utils.h>

#include "metrics_store.h"

typedef struct {
  u64 total_sessions;
  u64 current_sessions, max_sessions;
  u64 relayed_bytes_c2r, relayed_bytes_r2c;

  // Outcomes = all possible reply statuses + aborted, handshake fail, auth fail
  u64 sessions_by_outcome[N_SOCKS_STATUSES + 3];
} metrics_store;

static metrics_store _store = {0};

void met_session_created() {
  _store.total_sessions++;

  _store.current_sessions++;
  _store.max_sessions = max(_store.max_sessions, _store.current_sessions);
}

void met_session_destroyed(socks_session *session) {
  _store.current_sessions--;

  u32 outcome = session->outcome == SES_REPLIED
                  ? session->request_status
                  : session->outcome + N_SOCKS_STATUSES;
  _store.sessions_by_outcome[outcome]++;
}

void met_data_relayed_c2r(usize bytes) {
  _store.relayed_bytes_c2r += bytes;
}

void met_data_relayed_r2c(usize bytes) {
  _store.relayed_bytes_r2c += bytes;
}
