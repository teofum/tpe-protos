#include <arpa/inet.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_types.h>
#include <shared/utils.h>

#include "response.h"
#include "shared/circular_buffer.h"

typedef void (*response_handler)(client_response *, client *, cs_client *);

/* -- Response handlers ----------------------------------------------------- */

void _handle_stats(client_response *res, client *cli, cs_client *cs) {
  bool dlen_valid = res->dlen == (5 + N_SOCKS_STATUSES + 3) * sizeof(u64);
  if (!dlen_valid) return; // TODO maybe handle error

  cs_stats_data new_data = {0};
  u64 *res_u64 = (u64 *) res->data;

  // Deserialize
  new_data.total_sessions = ntohll(res_u64[0]);
  new_data.current_sessions = ntohll(res_u64[1]);
  new_data.max_sessions = ntohll(res_u64[2]);
  new_data.relayed_bytes_c2r = ntohll(res_u64[3]);
  new_data.relayed_bytes_r2c = ntohll(res_u64[4]);
  for_range(i, 0, N_SOCKS_STATUSES) {
    new_data.replies_by_status[i] = ntohll(res_u64[5 + i]);
  }
  new_data.aborted_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 0]);
  new_data.no_method_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 1]);
  new_data.auth_fail_sessions = ntohll(res_u64[5 + N_SOCKS_STATUSES + 2]);

  // Calculate deltas for history
  cs_stats_data *prev_data = &cs->stats.data;
  u64 delta_c2r = new_data.relayed_bytes_c2r - prev_data->relayed_bytes_c2r;
  u64 delta_r2c = new_data.relayed_bytes_r2c - prev_data->relayed_bytes_r2c;

  // Adjust for elapsed time to get actual bytes/second
  u64 interval = timer_get_interval(&cs->stats.timer);
  cs_stats_history history_item = {
    .c2r = delta_c2r * 1000 / interval,
    .r2c = delta_r2c * 1000 / interval,
  };

  // Zero out first item, delta is meaningless without previous value to compare
  if (cb_empty(&cs->stats.history)) history_item = (cs_stats_history){0};
  cb_append(&cs->stats.history, &history_item);

  // Set data
  *prev_data = new_data;
}

#define SESSION_LIST_HEADER_SIZE (1u + sizeof(u64))
#define SESSION_RECORD_SIZE 800u

static bool _parse_session_state(u8 raw, cs_session_state *state) {
  switch (raw) {
  case SS_HANDSHAKE:
  case SS_AUTH:
  case SS_REQUEST:
  case SS_RESOLVING:
  case SS_CONNECTING:
  case SS_REPLY:
  case SS_RELAY:
  case SS_CLOSING:
    *state = (cs_session_state) raw;
    return true;
  default:
    return false;
  }
}

static bool _parse_session_address(
  const u8 **cursor,
  const u8 *end,
  socks_address_type *out_atype,
  char *out_addr,
  char *out_fqdn,
  u16 *out_port
) {
  const u8 *p = *cursor;
  if (p >= end) return false;

  u8 raw_atype = *p++;
  switch (raw_atype) {
  case S5ADDR_IPV4:
    if ((usize) (end - p) < 4) return false;
    if (!inet_ntop(AF_INET, p, out_addr, SOCKS_FQDN_CAPACITY)) return false;
    p += 4;
    *out_atype = S5ADDR_IPV4;
    break;
  case S5ADDR_IPV6:
    if ((usize) (end - p) < 16) return false;
    if (!inet_ntop(AF_INET6, p, out_addr, SOCKS_FQDN_CAPACITY)) return false;
    p += 16;
    *out_atype = S5ADDR_IPV6;
    break;
  case S5ADDR_DNAME: {
    if (p >= end) return false;
    u8 len = *p++;
    if ((usize) (end - p) < len) return false;
    memcpy(out_fqdn, p, len);
    out_fqdn[len] = '\0';
    p += len;
    *out_atype = S5ADDR_DNAME;
    break;
  }
  default:
    return false;
  }

  if ((usize) (end - p) < sizeof(u16)) return false;
  u16 port_net;
  memcpy(&port_net, p, sizeof port_net);
  *out_port = ntohs(port_net);
  p += sizeof port_net;

  *cursor = p;
  return true;
}

static bool _parse_session_record(const u8 *data, cs_session_record *record) {
  memset(record, 0, sizeof *record);
  const u8 *p = data;
  const u8 *end = data + SESSION_RECORD_SIZE;

  u64 id_net;
  memcpy(&id_net, p, sizeof id_net);
  record->session_id = ntohll(id_net);
  p += sizeof id_net;

  if (p >= end || !_parse_session_state(*p++, &record->state)) return false;
  if (!_parse_session_address(
        &p,
        end,
        &record->client_atype,
        record->client_addr,
        record->client_fqdn,
        &record->client_port
      ))
    return false;
  if (!_parse_session_address(
        &p,
        end,
        &record->remote_atype,
        record->remote_addr,
        record->remote_fqdn,
        &record->remote_port
      ))
    return false;

  if (p >= end) return false;
  u8 ulen = *p++;
  if ((usize) (end - p) < ulen) return false;
  memcpy(record->uname, p, ulen);
  record->uname[ulen] = '\0';
  p += ulen;

  for (; p < end; p++) {
    if (*p != 0) return false;
  }
  return true;
}

static void _handle_sessions(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (!res->data || res->dlen < SESSION_LIST_HEADER_SIZE) return;

  const u8 *data = res->data;
  u8 psize = data[0];
  if (psize > SESSIONS_MAX) return;
  if (
    res->dlen != SESSION_LIST_HEADER_SIZE + (usize) psize * SESSION_RECORD_SIZE
  )
    return;

  cs_sessions parsed = {0};
  u64 cursor_net;
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  parsed.cursor = ntohll(cursor_net);
  parsed.n_records = psize;

  for (usize i = 0; i < psize; i++) {
    const u8 *record_data =
      data + SESSION_LIST_HEADER_SIZE + i * SESSION_RECORD_SIZE;
    if (!_parse_session_record(record_data, &parsed.records[i])) return;
  }

  cs->sessions = parsed;
}

static void
_handle_kill_session(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  if (res->dlen != 0) return;

  u64 session_id = cs->sessions.pending_kill_id;
  cs->sessions.pending_kill_id = 0;
  if (session_id == 0) return;

  for (usize i = 0; i < cs->sessions.n_records; i++) {
    if (cs->sessions.records[i].session_id == session_id) {
      cs->sessions.records[i].state = SS_KILLED;
      return;
    }
  }
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
  [AM_LIST_SESSION] = _handle_sessions,
  [AM_KILL_SESSION] = _handle_kill_session,
  // TODO other methods go here...
};

/* -- Error handler --------------------------------------------------------- */

void _handle_error_response(client_response *res, client *cli, cs_client *cs) {
  cs->error = strdup("Error response from server");
  if (res->method == AM_KILL_SESSION) cs->sessions.pending_kill_id = 0;
  if (res->data) free(res->data);
  memset(res, 0, sizeof(client_response));
}

/* -- Public API ------------------------------------------------------------ */

bool res_handle_responses(client *cli, cs_client *cs) {
  client_response res = {0};
  while (cl_pop_response(cli, &res)) {
    if (res.status != AR_SUCCESS) {
      _handle_error_response(&res, cli, cs);
      return false;
    }

    response_handler handler = _dispatch[res.method];
    if (!handler) {
      cs->error = strdup("Unhandled response from server");
      if (res.data) free(res.data);
      memset(&res, 0, sizeof(client_response));
      return false;
    }
    handler(&res, cli, cs);

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
  }

  return true;
}
