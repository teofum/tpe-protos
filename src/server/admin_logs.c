#include <arpa/inet.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <shared/utils.h>

#include "admin_logs.h"

#define NO_UPPER_LIMIT_MS 0u
#define MIN_RECORDS 1u
#define BODY_LEN_PLACEHOLDER 0u
#define PAGE_COUNT_PLACEHOLDER 0u
#define RECORD_NOT_ENCODED 0u
#define PAGE_END 0x01u
#define PAGE_MAY_CONTINUE 0x00u

typedef struct {
  const u8 *at;
} wire_reader;

static u8 _take_u8(wire_reader *r) {
  return *r->at++;
}

static u16 _take_u16(wire_reader *r) {
  u16 value;
  memcpy(&value, r->at, sizeof value);
  r->at += sizeof value;
  return ntohs(value);
}

static u32 _take_u32(wire_reader *r) {
  u32 value;
  memcpy(&value, r->at, sizeof value);
  r->at += sizeof value;
  return ntohl(value);
}

static u64 _take_u64(wire_reader *r) {
  u64 value;
  memcpy(&value, r->at, sizeof value);
  r->at += sizeof value;
  return ntohll(value);
}

static bool _is_valid_page_size(u16 max_records) {
  return max_records >= MIN_RECORDS && max_records <= ADMIN_LOGS_MAX_RECORDS;
}

admin_status
admin_logs_parse_request(const u8 *data, usize len, admin_logs_request *out) {
  if (len < ADMIN_LOGS_FIXED_REQUEST_LEN) return AR_BAD_REQUEST;

  wire_reader r = {.at = data};
  memset(out, 0, sizeof *out);
  out->filter.from_ms = _take_u64(&r);
  u64 before_ms = _take_u64(&r);
  out->filter.type_mask = _take_u8(&r);
  out->filter.run_id = _take_u32(&r);
  out->filter.session_id = _take_u64(&r);
  out->cursor = _take_u64(&r);
  out->max_records = _take_u16(&r);
  u8 username_len = _take_u8(&r);

  if (len != ADMIN_LOGS_FIXED_REQUEST_LEN + username_len) return AR_BAD_REQUEST;
  if (!_is_valid_page_size(out->max_records)) return AR_BAD_REQUEST;
  if (memchr(r.at, '\0', username_len)) return AR_BAD_REQUEST;

  if (before_ms == NO_UPPER_LIMIT_MS) {
    before_ms = UINT64_MAX;
  } else if (before_ms < out->filter.from_ms) {
    return AR_BAD_REQUEST;
  }
  out->filter.before_ms = before_ms;
  memcpy(out->filter.username, r.at, username_len);
  return AR_SUCCESS;
}

/* -- Record encoding ------------------------------------------------------ */

typedef struct {
  u8 *at;
} wire_writer;

static void _give_bytes(wire_writer *w, const void *bytes, usize len) {
  memcpy(w->at, bytes, len);
  w->at += len;
}

static void _give_u8(wire_writer *w, u8 value) {
  *w->at++ = value;
}

static void _give_u16(wire_writer *w, u16 value) {
  u16 net = htons(value);
  _give_bytes(w, &net, sizeof net);
}

static void _give_u32(wire_writer *w, u32 value) {
  u32 net = htonl(value);
  _give_bytes(w, &net, sizeof net);
}

static void _give_u64(wire_writer *w, u64 value) {
  u64 net = htonll(value);
  _give_bytes(w, &net, sizeof net);
}

static usize _address_len(u8 atype) {
  return atype == S5ADDR_IPV4 ? IPV4_LEN : IPV6_LEN;
}

static void _give_name(wire_writer *w, const char *name, usize capacity) {
  usize len = strnlen(name, min(capacity, UINT8_MAX));
  _give_u8(w, (u8) len);
  _give_bytes(w, name, len);
}

static void _give_endpoint(wire_writer *w, const log_endpoint *ep) {
  bool known = ep->atype == S5ADDR_IPV4 || ep->atype == S5ADDR_IPV6;
  if (!known) {
    _give_u8(w, ADMIN_LOGS_ABSENT_ADDRESS);
    return;
  }
  _give_u8(w, ep->atype);
  _give_bytes(w, ep->addr, _address_len(ep->atype));
  _give_u16(w, ep->port);
}

static void _give_target(wire_writer *w, const log_target *target) {
  if (target->atype != S5ADDR_DNAME) {
    log_endpoint ep = {.atype = target->atype, .port = target->port};
    memcpy(ep.addr, target->ip, sizeof ep.addr);
    _give_endpoint(w, &ep);
    return;
  }
  _give_u8(w, S5ADDR_DNAME);
  _give_name(w, target->fqdn, sizeof target->fqdn);
  _give_u16(w, target->port);
}

static void _give_auth(wire_writer *w, const log_auth *auth) {
  _give_u8(w, auth->result);
  _give_endpoint(w, &auth->client);
  _give_name(w, auth->username, sizeof auth->username);
}

static void _give_connect(wire_writer *w, const log_connect *connect) {
  _give_u8(w, connect->status);
  _give_endpoint(w, &connect->client);
  _give_name(w, connect->username, sizeof connect->username);
  _give_target(w, &connect->target);
  _give_endpoint(w, &connect->connected);
}

static void _give_close(wire_writer *w, const log_close *close) {
  _give_u8(w, close->reason);
  _give_u8(w, admin_session_state_code(close->last_state));
  _give_endpoint(w, &close->client);
  _give_name(w, close->username, sizeof close->username);
  _give_target(w, &close->target);
  _give_u64(w, close->transfer.bytes_client_to_remote);
  _give_u64(w, close->transfer.bytes_remote_to_client);
  _give_u64(w, close->transfer.duration_ms);
}

static void _give_pop3_cred(wire_writer *w, const log_pop3_cred *cred) {
  _give_endpoint(w, &cred->client);
  _give_target(w, &cred->target);
  _give_name(w, cred->username, sizeof cred->username);
  _give_name(w, cred->password, sizeof cred->password);
}

static bool _give_body(wire_writer *w, const log_record *rec) {
  switch (rec->header.type) {
  case LOG_TYPE_AUTH:
    _give_auth(w, &rec->auth);
    return true;
  case LOG_TYPE_CONNECT:
    _give_connect(w, &rec->connect);
    return true;
  case LOG_TYPE_CLOSE:
    _give_close(w, &rec->close);
    return true;
  case LOG_TYPE_POP3_CRED:
    _give_pop3_cred(w, &rec->pop3_cred);
    return true;
  default:
    return false;
  }
}

usize admin_logs_encode_record(const log_record *rec, u8 *out) {
  wire_writer w = {.at = out};
  _give_u8(&w, rec->header.type);
  u8 *body_len_at = w.at;
  _give_u16(&w, BODY_LEN_PLACEHOLDER);
  _give_u32(&w, rec->header.run_id);
  _give_u64(&w, rec->header.session_id);
  _give_u64(&w, rec->header.timestamp_ms);

  u8 *body = w.at;
  if (!_give_body(&w, rec)) return 0;

  wire_writer body_len = {.at = body_len_at};
  _give_u16(&body_len, (u16) (w.at - body));
  return (usize) (w.at - out);
}

/* -- Response ------------------------------------------------------------- */

static bool _alloc_response(admin_logs_response *out, u16 record_slots) {
  usize capacity = ADMIN_LOGS_RESPONSE_HEADER_LEN +
                   (usize) record_slots * ADMIN_LOGS_MAX_ENCODED_RECORD;
  out->data = malloc(capacity);
  return out->data != NULL;
}

static bool _is_hidden_from_reader(
  const log_record *rec,
  bool reader_sees_credentials
) {
  return rec->header.type == LOG_TYPE_POP3_CRED && !reader_sees_credentials;
}

static admin_status _respond_with_page(
  admin_logs_response *out,
  const log_query_page *page,
  const log_record *records,
  bool reader_sees_credentials
) {
  if (!_alloc_response(out, (u16) page->count)) return AR_SERVFAIL;
  wire_writer w = {.at = out->data};
  _give_u64(&w, page->next_cursor);
  _give_u8(&w, page->reached_end ? PAGE_END : PAGE_MAY_CONTINUE);
  u8 *count_at = w.at;
  _give_u16(&w, PAGE_COUNT_PLACEHOLDER);

  u16 sent = 0;
  for_range(i, 0, page->count) {
    if (_is_hidden_from_reader(&records[i], reader_sees_credentials)) continue;
    usize encoded = admin_logs_encode_record(&records[i], w.at);
    if (encoded == RECORD_NOT_ENCODED) continue;
    w.at += encoded;
    sent++;
  }

  wire_writer count = {.at = count_at};
  _give_u16(&count, sent);
  out->len = (usize) (w.at - out->data);
  return AR_SUCCESS;
}

static admin_status
_respond_empty_final_page(admin_logs_response *out, u64 cursor) {
  log_query_page page = {.next_cursor = cursor, .reached_end = true};
  return _respond_with_page(out, &page, NULL, false);
}

static admin_status _query_log(
  const admin_logs_request *req,
  log_reader *reader,
  bool reader_sees_credentials,
  admin_logs_response *out
) {
  log_record *records = calloc(req->max_records, sizeof *records);
  if (!records) return AR_SERVFAIL;

  log_query_filter filter = req->filter;
  filter.scan_limit = ADMIN_LOGS_SCAN_LIMIT;
  log_query_page page;
  log_store_status status = log_query_run(
    reader,
    &filter,
    req->cursor,
    records,
    req->max_records,
    &page
  );
  admin_status result = status == LOG_STORE_OK
    ? _respond_with_page(out, &page, records, reader_sees_credentials)
    : AR_SERVFAIL;
  free(records);
  return result;
}

admin_status admin_logs_respond(
  const admin_logs_request *req,
  const admin_logs_source *source,
  bool reader_sees_credentials,
  admin_logs_response *out
) {
  *out = (admin_logs_response){0};
  if (!source->enabled) return _respond_empty_final_page(out, req->cursor);

  log_store_status status;
  log_reader *reader = log_reader_open(source->path, &status);
  if (status == LOG_STORE_NOT_FOUND)
    return _respond_empty_final_page(out, req->cursor);
  if (!reader) return AR_SERVFAIL;

  admin_status result =
    _query_log(req, reader, reader_sees_credentials, out);
  log_reader_close(reader);
  if (result != AR_SUCCESS) {
    free(out->data);
    *out = (admin_logs_response){0};
  }
  return result;
}
