#include <assert.h>

#include <server/socks.h>
#include <shared/utils.h>

#include "metrics_store.h"

static metrics_snapshot _store = {0};

void met_reset() {
  _store = (metrics_snapshot){0};
}

metrics_snapshot met_get() {
  return _store;
}

void met_session_created() {
  _store.total_sessions++;

  _store.current_sessions++;
  _store.max_sessions = max(_store.max_sessions, _store.current_sessions);
}

void met_session_destroyed(socks_session *session) {
  assert(session != NULL);
  assert(_store.current_sessions > 0);
  _store.current_sessions--;

  switch (session->outcome) {
  case SES_REPLIED: {
    u32 status = (u32) session->request_status;
    assert(status < (u32) N_SOCKS_STATUSES);
    _store.replies_by_status[status]++;
    break;
  }
  case SES_ABORTED:
    _store.aborted_sessions++;
    break;
  case SES_NO_METHODS:
    _store.no_method_sessions++;
    break;
  case SES_AUTH_FAIL:
    _store.auth_fail_sessions++;
    break;
  default:
    assert(false);
  }
}

void met_data_relayed_c2r(usize bytes) {
  _store.relayed_bytes_c2r += bytes;
}

void met_data_relayed_r2c(usize bytes) {
  _store.relayed_bytes_r2c += bytes;
}
