#include <string.h>

#include "log_record.h"

static void _zero_record_and_set_header(
  log_record *rec,
  log_type type,
  u64 session_id,
  u64 timestamp_ms
) {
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

static void
_copy_string_truncated(char *zeroed_dst, usize capacity, const char *src) {
  if (!src) return;
  memcpy(zeroed_dst, src, strnlen(src, capacity - 1));
}

void log_record_build_auth(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const char *username,
  log_auth_result result
) {
  _zero_record_and_set_header(rec, LOG_TYPE_AUTH, session_id, timestamp_ms);
  rec->auth.result = result;
  _copy_address_to_endpoint(&rec->auth.client, client);
  _copy_string_truncated(
    rec->auth.username,
    sizeof rec->auth.username,
    username
  );
}
