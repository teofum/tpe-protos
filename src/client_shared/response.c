#include <arpa/inet.h>
#include <stddef.h>
#include <string.h>

#include <client_shared/client.h>
#include <client_shared/types.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/dyn_array.h>
#include <shared/log_types.h>
#include <shared/socks_types.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "response.h"

/* -- Stats ----------------------------------------------------------------- */

bool res_decode_stats(const client_response *res, cs_stats_data *out) {
  if (
    !res || !out || res->method != AM_STATS || res->status != AR_SUCCESS ||
    !res->data || res->dlen != ADMIN_STATS_WIRE_SIZE
  )
    return false;

  u64 fields[ADMIN_STATS_FIELD_COUNT];
  for_range(i, 0, ADMIN_STATS_FIELD_COUNT) {
    u64 raw;
    memcpy(&raw, res->data + i * sizeof raw, sizeof raw);
    fields[i] = ntohll(raw);
  }

  cs_stats_data parsed = {0};
  parsed.total_sessions = fields[ADMIN_STATS_TOTAL_SESSIONS];
  parsed.current_sessions = fields[ADMIN_STATS_CURRENT_SESSIONS];
  parsed.max_sessions = fields[ADMIN_STATS_MAX_SESSIONS];
  parsed.relayed_bytes_c2r = fields[ADMIN_STATS_RELAYED_BYTES_C2R];
  parsed.relayed_bytes_r2c = fields[ADMIN_STATS_RELAYED_BYTES_R2C];
  for_range(i, 0, N_SOCKS_STATUSES) {
    parsed.replies_by_status[i] = fields[ADMIN_STATS_REPLIES + i];
  }
  parsed.aborted_sessions = fields[ADMIN_STATS_ABORTED_SESSIONS];
  parsed.no_method_sessions = fields[ADMIN_STATS_NO_METHOD_SESSIONS];
  parsed.auth_fail_sessions = fields[ADMIN_STATS_AUTH_FAIL_SESSIONS];
  *out = parsed;
  return true;
}

/* -- Config ---------------------------------------------------------------- */

bool res_decode_get_config(
  const client_response *res,
  admin_config_value *out
) {
  return res && res->method == AM_GET_CONFIG && res->status == AR_SUCCESS &&
         admin_config_decode(res->data, res->dlen, out);
}

bool res_decode_set_config(const client_response *res) {
  return res && res->method == AM_SET_CONFIG && res->status == AR_SUCCESS &&
         res->dlen == 0 && res->data == NULL;
}

bool res_decode_set_config_batch(const client_response *res) {
  return res && res->method == AM_SET_CONFIG_BATCH &&
         res->status == AR_SUCCESS && res->dlen == 0 && res->data == NULL;
}

bool res_decode_get_config_batch(
  const client_response *res,
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT]
) {
  if (
    !res || res->method != AM_GET_CONFIG_BATCH || res->status != AR_SUCCESS ||
    !res->data || res->dlen < 1 || res->data[0] != ADMIN_CONFIG_KEY_COUNT
  )
    return false;

  usize offset = 1;
  for (usize i = 0; i < ADMIN_CONFIG_KEY_COUNT; i++) {
    usize entry_len;
    if (
      !admin_config_decode_prefix(
        res->data + offset,
        res->dlen - offset,
        &values[i],
        &entry_len
      ) ||
      values[i].key != ADMIN_CONFIG_FIRST_KEY + i
    )
      return false;
    offset += entry_len;
  }
  return offset == res->dlen;
}

/* -- Users ----------------------------------------------------------------- */

// Parse ULEN | UNAME, plus ROLE when with_role, starting at *offset. Names
// use the AUTH REQUEST rules: 1-255 bytes without NUL.
static bool _parse_user(
  const client_response *res,
  usize *offset,
  cs_user *out,
  bool with_role
) {
  if (*offset >= res->dlen) return false;
  u8 length = res->data[(*offset)++];
  if (length == 0 || length > res->dlen - *offset) return false;
  if (memchr(res->data + *offset, '\0', length)) return false;
  memcpy(out->username, res->data + *offset, length);
  out->username[length] = '\0';
  *offset += length;
  if (!with_role) return true;
  if (*offset >= res->dlen) return false;
  out->role = res->data[(*offset)++];
  return auth_role_is_valid(out->role);
}

bool res_decode_list_users(const client_response *res, cs_users *out) {
  if (
    !res || !out || res->method != AM_LIST_USERS ||
    res->status != AR_SUCCESS || !res->data || res->dlen < sizeof(u32)
  )
    return false;

  u32 network_count;
  memcpy(&network_count, res->data, sizeof network_count);
  usize count = ntohl(network_count);
  // Each entry takes at least 3 bytes: ULEN, one name byte and ROLE.
  if (count > (res->dlen - sizeof(u32)) / 3) return false;

  typeof(out->records) parsed;
  da_init(&parsed);
  da_reserve(&parsed, count);
  usize offset = sizeof(u32);
  for (usize i = 0; i < count; i++) {
    cs_user user = {0};
    if (!_parse_user(res, &offset, &user, true)) {
      da_free(&parsed);
      return false;
    }
    da_push(&parsed, &user);
  }
  if (offset != res->dlen) {
    da_free(&parsed);
    return false;
  }

  out->records = parsed;
  return true;
}

// CREATE and GRANT echo ULEN | UNAME | ROLE; PASSWD and DELETE echo ULEN |
// UNAME.
bool res_decode_user_change(const client_response *res, cs_user *out) {
  if (!res || !out || res->status != AR_SUCCESS) return false;
  switch (res->method) {
  case AM_CREATE_USER:
  case AM_PASSWD_USER:
  case AM_GRANT_USER:
  case AM_DELETE_USER:
    break;
  default:
    return false;
  }

  bool with_role =
    res->method == AM_CREATE_USER || res->method == AM_GRANT_USER;
  cs_user changed = {0};
  usize offset = 0;
  if (
    !res->data || !_parse_user(res, &offset, &changed, with_role) ||
    offset != res->dlen
  )
    return false;
  *out = changed;
  return true;
}

/* -- Sessions -------------------------------------------------------------- */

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

bool res_decode_sessions(const client_response *res, cs_sessions *out) {
  if (
    !res || !out || res->method != AM_LIST_SESSION ||
    res->status != AR_SUCCESS || !res->data ||
    res->dlen < SESSION_LIST_HEADER_SIZE
  )
    return false;

  const u8 *data = res->data;
  u8 psize = data[0];
  if (psize > SESSIONS_MAX) return false;
  if (
    res->dlen != SESSION_LIST_HEADER_SIZE + (usize) psize * SESSION_RECORD_SIZE
  )
    return false;

  cs_sessions parsed = {0};
  u64 cursor_net;
  memcpy(&cursor_net, data + 1, sizeof cursor_net);
  parsed.cursor = ntohll(cursor_net);
  parsed.n_records = psize;

  for (usize i = 0; i < psize; i++) {
    const u8 *record_data =
      data + SESSION_LIST_HEADER_SIZE + i * SESSION_RECORD_SIZE;
    if (!_parse_session_record(record_data, &parsed.records[i])) return false;
  }

  *out = parsed;
  return true;
}

bool res_decode_kill_session(const client_response *res, u64 *out_session_id) {
  if (
    !res || !out_session_id || res->method != AM_KILL_SESSION ||
    res->status != AR_SUCCESS || res->data == NULL ||
    res->dlen != sizeof(u64)
  )
    return false;

  u64 id_net;
  memcpy(&id_net, res->data, sizeof id_net);
  u64 session_id = ntohll(id_net);
  if (session_id == 0) return false;
  *out_session_id = session_id;
  return true;
}

/* -- Logs ------------------------------------------------------------------ */

#define LOGS_RESPONSE_HEADER_SIZE 11u

typedef struct {
  const u8 *p;
  const u8 *end;
} log_wire_reader;

static bool _log_read_bytes(log_wire_reader *r, usize len, const u8 **out) {
  if ((usize) (r->end - r->p) < len) return false;
  *out = r->p;
  r->p += len;
  return true;
}

static bool _log_read_u8(log_wire_reader *r, u8 *out) {
  const u8 *bytes;
  if (!_log_read_bytes(r, sizeof *out, &bytes)) return false;
  *out = *bytes;
  return true;
}

static bool _log_read_u16(log_wire_reader *r, u16 *out) {
  const u8 *bytes;
  if (!_log_read_bytes(r, sizeof *out, &bytes)) return false;
  u16 value;
  memcpy(&value, bytes, sizeof value);
  *out = ntohs(value);
  return true;
}

static bool _log_read_u32(log_wire_reader *r, u32 *out) {
  const u8 *bytes;
  if (!_log_read_bytes(r, sizeof *out, &bytes)) return false;
  u32 value;
  memcpy(&value, bytes, sizeof value);
  *out = ntohl(value);
  return true;
}

static bool _log_read_u64(log_wire_reader *r, u64 *out) {
  const u8 *bytes;
  if (!_log_read_bytes(r, sizeof *out, &bytes)) return false;
  u64 value;
  memcpy(&value, bytes, sizeof value);
  *out = ntohll(value);
  return true;
}

static bool _parse_log_endpoint(log_wire_reader *r, cs_log_endpoint *out) {
  memset(out, 0, sizeof *out);
  u8 atype;
  if (!_log_read_u8(r, &atype)) return false;
  if (atype == 0) return true;

  usize addr_len;
  int family;
  switch (atype) {
  case S5ADDR_IPV4:
    addr_len = 4;
    family = AF_INET;
    break;
  case S5ADDR_IPV6:
    addr_len = 16;
    family = AF_INET6;
    break;
  default:
    return false;
  }

  const u8 *addr;
  if (!_log_read_bytes(r, addr_len, &addr)) return false;
  if (!_log_read_u16(r, &out->port)) return false;
  if (!inet_ntop(family, addr, out->addr, sizeof out->addr)) return false;

  out->present = true;
  out->atype = atype;
  return true;
}

static bool _parse_log_target(log_wire_reader *r, cs_log_target *out) {
  memset(out, 0, sizeof *out);
  u8 atype;
  if (!_log_read_u8(r, &atype)) return false;
  if (atype == 0) return true;

  if (atype == S5ADDR_DNAME) {
    u8 len;
    if (!_log_read_u8(r, &len) || len >= sizeof out->fqdn) return false;
    const u8 *name;
    if (!_log_read_bytes(r, len, &name)) return false;
    memcpy(out->fqdn, name, len);
    out->fqdn[len] = '\0';
  } else {
    usize addr_len;
    int family;
    switch (atype) {
    case S5ADDR_IPV4:
      addr_len = 4;
      family = AF_INET;
      break;
    case S5ADDR_IPV6:
      addr_len = 16;
      family = AF_INET6;
      break;
    default:
      return false;
    }
    const u8 *addr;
    if (!_log_read_bytes(r, addr_len, &addr)) return false;
    if (!inet_ntop(family, addr, out->addr, sizeof out->addr)) return false;
  }

  if (!_log_read_u16(r, &out->port)) return false;
  out->present = true;
  out->atype = atype;
  return true;
}

static bool _parse_log_username(
  log_wire_reader *r,
  char out[AUTH_MAX_CREDENTIAL_LENGTH + 1]
) {
  u8 len;
  if (!_log_read_u8(r, &len) || len > AUTH_MAX_CREDENTIAL_LENGTH) return false;
  const u8 *name;
  if (!_log_read_bytes(r, len, &name)) return false;
  memcpy(out, name, len);
  out[len] = '\0';
  return true;
}

static bool _parse_log_record(
  log_wire_reader *r,
  cs_log_record *rec,
  bool *include
) {
  memset(rec, 0, sizeof *rec);
  *include = false;

  u8 raw_type;
  u16 rlen;
  if (
    !_log_read_u8(r, &raw_type) || !_log_read_u16(r, &rlen) ||
    !_log_read_u32(r, &rec->run_id) || !_log_read_u64(r, &rec->session_id) ||
    !_log_read_u64(r, &rec->timestamp_ms)
  )
    return false;

  const u8 *body;
  if (!_log_read_bytes(r, rlen, &body)) return false;
  log_wire_reader br = {.p = body, .end = body + rlen};

  switch (raw_type) {
  case LOG_TYPE_AUTH: {
    u8 raw_result;
    if (!_log_read_u8(&br, &raw_result) ||
        raw_result > LOG_AUTH_INVALID_CREDENTIAL)
      return false;
    rec->type = LOG_TYPE_AUTH;
    rec->auth.result = (log_auth_result) raw_result;
    if (!_parse_log_endpoint(&br, &rec->auth.client)) return false;
    if (!_parse_log_username(&br, rec->auth.uname)) return false;
    *include = true;
    return true;
  }
  case LOG_TYPE_CONNECT: {
    u8 raw_status;
    if (!_log_read_u8(&br, &raw_status) ||
        raw_status >= N_SOCKS_STATUSES)
      return false;
    rec->type = LOG_TYPE_CONNECT;
    rec->connect.status = (socks_status) raw_status;
    if (!_parse_log_endpoint(&br, &rec->connect.client)) return false;
    if (!_parse_log_username(&br, rec->connect.uname)) return false;
    if (!_parse_log_target(&br, &rec->connect.target)) return false;
    if (!_parse_log_endpoint(&br, &rec->connect.connected)) return false;
    *include = true;
    return true;
  }
  case LOG_TYPE_CLOSE: {
    u8 raw_reason, raw_state;
    if (
      !_log_read_u8(&br, &raw_reason) ||
      raw_reason < LOG_CLOSE_CLIENT_CLOSED ||
      raw_reason > LOG_CLOSE_SERVER_SHUTDOWN ||
      !_log_read_u8(&br, &raw_state) ||
      !_parse_session_state(raw_state, &rec->close.last_state)
    )
      return false;
    rec->type = LOG_TYPE_CLOSE;
    rec->close.reason = (log_close_reason) raw_reason;
    if (!_parse_log_endpoint(&br, &rec->close.client)) return false;
    if (!_parse_log_username(&br, rec->close.uname)) return false;
    if (!_parse_log_target(&br, &rec->close.target)) return false;
    if (
      !_log_read_u64(&br, &rec->close.bytes_c2r) ||
      !_log_read_u64(&br, &rec->close.bytes_r2c) ||
      !_log_read_u64(&br, &rec->close.duration_ms)
    )
      return false;
    *include = true;
    return true;
  }
  case LOG_TYPE_POP3_CRED: {
    rec->type = LOG_TYPE_POP3_CRED;
    if (!_parse_log_endpoint(&br, &rec->pop3_cred.client)) return false;
    if (!_parse_log_target(&br, &rec->pop3_cred.target)) return false;
    if (!_parse_log_username(&br, rec->pop3_cred.uname)) return false;
    if (!_parse_log_username(&br, rec->pop3_cred.password)) return false;
    *include = true;
    return true;
  }
  default:
    // Skip unknown record types.
    return true;
  }
}

bool res_decode_logs(
  const client_response *res,
  cs_log_record records[LOGS_MAX],
  usize *out_count,
  u64 *out_next_cursor,
  bool *out_reached_end
) {
  if (
    !res || !records || !out_count || !out_next_cursor || !out_reached_end ||
    res->method != AM_LOGS || res->status != AR_SUCCESS || !res->data ||
    res->dlen < LOGS_RESPONSE_HEADER_SIZE
  )
    return false;

  log_wire_reader r = {.p = res->data, .end = res->data + res->dlen};

  u64 next_cursor;
  u8 end_flag;
  u16 count;
  if (
    !_log_read_u64(&r, &next_cursor) || !_log_read_u8(&r, &end_flag) ||
    !_log_read_u16(&r, &count)
  )
    return false;
  if (end_flag > 1 || count > LOGS_MAX) return false;

  cs_log_record parsed[LOGS_MAX];
  usize parsed_count = 0;
  for (u16 i = 0; i < count; i++) {
    cs_log_record rec;
    bool include;
    if (!_parse_log_record(&r, &rec, &include)) return false;
    if (include) parsed[parsed_count++] = rec;
  }
  if (r.p != r.end) return false;

  if (parsed_count > 0)
    memcpy(records, parsed, parsed_count * sizeof *records);
  *out_count = parsed_count;
  *out_next_cursor = next_cursor;
  *out_reached_end = end_flag == 1;
  return true;
}
