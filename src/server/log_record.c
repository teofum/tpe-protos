#include <string.h>

#include "log_record.h"

static void
_init_record(log_record *rec, log_type type, u64 session_id, u64 timestamp_ms) {
  memset(rec, 0, sizeof *rec);
  rec->header.type = type;
  rec->header.version = LOG_FORMAT_VERSION;
  rec->header.session_id = session_id;
  rec->header.timestamp_ms = timestamp_ms;
}

static void
_copy_address_to_endpoint(log_endpoint *ep, const socks_address *addr) {
  if (!addr) return;

  switch (addr->type) {
  case S5ADDR_IPV4:
    ep->atype = S5ADDR_IPV4;
    ep->port = ntohs(addr->ipv4.sin_port);
    memcpy(ep->addr, &addr->ipv4.sin_addr, IPV4_LEN);
    break;
  case S5ADDR_IPV6:
    ep->atype = S5ADDR_IPV6;
    ep->port = ntohs(addr->ipv6.sin6_port);
    memcpy(ep->addr, &addr->ipv6.sin6_addr, IPV6_LEN);
    break;
  default:
    break;
  }
}

static void _copy_optional_string(char *dst, usize capacity, const char *src) {
  if (src) strlcpy(dst, src, capacity);
}

void log_record_build_auth(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const char *username,
  log_auth_result result
) {
  _init_record(rec, LOG_TYPE_AUTH, session_id, timestamp_ms);
  rec->auth.result = result;
  _copy_address_to_endpoint(&rec->auth.client, client);
  _copy_optional_string(
    rec->auth.username,
    sizeof rec->auth.username,
    username
  );
}

log_target log_target_from_address(const socks_address *addr) {
  log_target target = {0};

  log_endpoint ep = {0};
  _copy_address_to_endpoint(&ep, addr);
  target.atype = ep.atype;
  target.port = ep.port;
  memcpy(target.ip, ep.addr, IPV6_LEN);
  return target;
}

log_target log_target_from_fqdn(const char *fqdn, u16 port) {
  log_target target = {0};

  target.atype = S5ADDR_DNAME;
  target.port = port;
  _copy_optional_string(target.fqdn, sizeof target.fqdn, fqdn);
  return target;
}

void log_record_build_connect(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const char *username,
  const log_target *target,
  const socks_address *connected,
  socks_status status
) {
  _init_record(rec, LOG_TYPE_CONNECT, session_id, timestamp_ms);
  rec->connect.status = status;
  _copy_address_to_endpoint(&rec->connect.client, client);
  _copy_optional_string(
    rec->connect.username,
    sizeof rec->connect.username,
    username
  );
  if (target) rec->connect.target = *target;
  _copy_address_to_endpoint(&rec->connect.connected, connected);
}

void log_record_build_close(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const char *username,
  const log_target *target,
  socks_state last_state,
  log_close_reason reason,
  const log_transfer *transfer
) {
  _init_record(rec, LOG_TYPE_CLOSE, session_id, timestamp_ms);
  rec->close.reason = reason;
  rec->close.last_state = last_state;
  _copy_address_to_endpoint(&rec->close.client, client);
  _copy_optional_string(
    rec->close.username,
    sizeof rec->close.username,
    username
  );
  if (target) rec->close.target = *target;
  if (transfer) rec->close.transfer = *transfer;
}

void log_record_build_pop3_cred(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const log_target *target,
  const char *username,
  const char *password
) {
  _init_record(rec, LOG_TYPE_POP3_CRED, session_id, timestamp_ms);
  _copy_address_to_endpoint(&rec->pop3_cred.client, client);
  if (target) rec->pop3_cred.target = *target;
  _copy_optional_string(
    rec->pop3_cred.username,
    sizeof rec->pop3_cred.username,
    username
  );
  _copy_optional_string(
    rec->pop3_cred.password,
    sizeof rec->pop3_cred.password,
    password
  );
}

const char *log_record_username(const log_record *rec) {
  switch (rec->header.type) {
  case LOG_TYPE_AUTH:
    return rec->auth.username;
  case LOG_TYPE_CONNECT:
    return rec->connect.username;
  case LOG_TYPE_CLOSE:
    return rec->close.username;
  case LOG_TYPE_POP3_CRED:
    return rec->pop3_cred.username;
  default:
    return NULL;
  }
}
