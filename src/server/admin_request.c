#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include <server/admin.h>
#include <server/admin_logs.h>
#include <server/admin_session_state.h>
#include <server/auth_store.h>
#include <server/config.h>
#include <server/metrics_store.h>
#include <server/socks.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>
#include <shared/auth.h>
#include <shared/bparse.h>
#include <shared/buffer.h>
#include <shared/mem.h>
#include <shared/selector.h>
#include <shared/types.h>
#include <shared/utils.h>

#include "admin_request.h"

/* -- Types ----------------------------------------------------------------- */

typedef enum {
  MH_BLOCKING, // Handler is called synchronously
  MH_THREADED, // Handler runs in a thread, useful for potentially slow ops
} ar_method_handler_type;

typedef admin_status (*ar_method_handler_fn)(admin_session *);

// Runs on the selector thread before the handler: validates request data and
// copies anything a threaded handler must not read itself
typedef admin_status (*ar_method_prepare_fn)(
  admin_session *,
  const u8 *data,
  u32 data_len
);

typedef struct {
  ar_method_handler_type type;
  ar_method_prepare_fn prepare;
  ar_method_handler_fn fn;
  auth_role min_role;
} ar_method_handler;

typedef struct {
  ar_method_handler_fn fn;
  admin_session *session;
  fd_selector s;
} ar_thread_data;

/* -- Internal state -------------------------------------------------------- */

typedef enum {
  READ_METHOD,
  READ_DLEN,
  READ_DATA,
  HANDLE_METHOD,
  DONE,
  REJECT, // Malformed but parseable request; answer with AR_BAD_REQUEST
  // Unrecoverable error on our side (e.g. allocation failure): answer with
  // AR_SERVFAIL and close.
  ERROR,
  // Request that can't be trusted (oversized DLEN): close without answering.
  // Aborting is preferred over an error response because the peer claims a
  // frame we are not willing to read; replying would mean draining that many
  // bytes first, which lets a client tie up a session (or many) with huge
  // bogus payloads. A response is also useless to a peer that is lying about
  // its framing, so the connection is simply dropped.
  ABORT,
} request_state;

struct asd_request {
  request_state state;
  u32 data_len, data_read;
  u8 *data;
};

static asd_request *_sd_init() {
  asd_request *sd = new(asd_request);
  sd->state = READ_METHOD;
  return sd;
}

static void _sd_destroy(asd_request *sd) {
  if (!sd) return;
  if (sd->data) free(sd->data);
  free(sd);
}

/* -- Session list serialization -------------------------------------------- */

#define LIST_SESSION_REQUEST_SIZE (1u + sizeof(u64))
#define LIST_SESSION_RESPONSE_HEADER_SIZE (1u + sizeof(u64))
#define LIST_SESSION_RECORD_SIZE 800u

static u8 _session_state_code(socks_session *session) {
  return admin_session_state_code(stm_state(&session->stm));
}

static u8 *_write_ipv4_address(u8 *out, const struct sockaddr_in *addr) {
  *out++ = S5ADDR_IPV4;
  memcpy(out, &addr->sin_addr, IPV4_LEN);
  memcpy(out + IPV4_LEN, &addr->sin_port, sizeof(u16));
  return out + IPV4_LEN + sizeof(u16);
}

static u8 *_write_ipv6_address(u8 *out, const struct sockaddr_in6 *addr) {
  *out++ = S5ADDR_IPV6;
  memcpy(out, &addr->sin6_addr, IPV6_LEN);
  memcpy(out + IPV6_LEN, &addr->sin6_port, sizeof(u16));
  return out + IPV6_LEN + sizeof(u16);
}

static u8 *_write_client_address(u8 *out, const socks_address *addr) {
  switch (addr->type) {
  case S5ADDR_IPV6:
    return _write_ipv6_address(out, &addr->ipv6);
  case S5ADDR_IPV4:
    return _write_ipv4_address(out, &addr->ipv4);
  default: {
    struct sockaddr_in unspecified = {0};
    return _write_ipv4_address(out, &unspecified);
  }
  }
}

static u8 *_write_requested_address(u8 *out, const socks_access_info *access) {
  const socks_address *addr = &access->requested_addr;

  if (addr->type == S5ADDR_DNAME) {
    usize len = strnlen(access->requested_fqdn, SOCKS_FQDN_CAPACITY - 1);
    *out++ = S5ADDR_DNAME;
    *out++ = (u8) len;
    memcpy(out, access->requested_fqdn, len);
    out += len;
    u16 port = htons(access->requested_port);
    memcpy(out, &port, sizeof port);
    return out + sizeof port;
  }

  switch (addr->type) {
  case S5ADDR_IPV6:
    return _write_ipv6_address(out, &addr->ipv6);
  case S5ADDR_IPV4:
    return _write_ipv4_address(out, &addr->ipv4);
  default: {
    struct sockaddr_in unspecified = {0};
    return _write_ipv4_address(out, &unspecified);
  }
  }
}

static void _serialize_session_record(u8 *out, socks_session *session) {
  memset(out, 0, LIST_SESSION_RECORD_SIZE);

  u8 *p = out;
  u64 id = htonll(session->access.session_id);
  memcpy(p, &id, sizeof id);
  p += sizeof id;

  *p++ = _session_state_code(session);
  p = _write_client_address(p, &session->access.client);
  p = _write_requested_address(p, &session->access);

  usize ulen = strnlen(session->access.username, AUTH_MAX_CREDENTIAL_LENGTH);
  *p++ = (u8) ulen;
  memcpy(p, session->access.username, ulen);
  p += ulen;

  assert((usize) (p - out) <= LIST_SESSION_RECORD_SIZE);
}

/* -- Method handlers ------------------------------------------------------- */

static admin_status _mh_stats(admin_session *session) {
  session->response_data = NULL;
  session->response_dlen = 0;

  u8 *response = calloc(1, ADMIN_STATS_WIRE_SIZE);
  if (response == NULL) return AR_SERVFAIL;

  metrics_snapshot met = met_get();

  // Stats response is just a sequence of u64 fields with no padding
  u64 *data_u64 = (u64 *) response;
  data_u64[ADMIN_STATS_TOTAL_SESSIONS] = htonll(met.total_sessions);
  data_u64[ADMIN_STATS_CURRENT_SESSIONS] = htonll(met.current_sessions);
  data_u64[ADMIN_STATS_MAX_SESSIONS] = htonll(met.max_sessions);
  data_u64[ADMIN_STATS_RELAYED_BYTES_C2R] = htonll(met.relayed_bytes_c2r);
  data_u64[ADMIN_STATS_RELAYED_BYTES_R2C] = htonll(met.relayed_bytes_r2c);
  for_range(i, 0, N_SOCKS_STATUSES) {
    data_u64[ADMIN_STATS_REPLIES + i] = htonll(met.replies_by_status[i]);
  }
  data_u64[ADMIN_STATS_ABORTED_SESSIONS] = htonll(met.aborted_sessions);
  data_u64[ADMIN_STATS_NO_METHOD_SESSIONS] = htonll(met.no_method_sessions);
  data_u64[ADMIN_STATS_AUTH_FAIL_SESSIONS] = htonll(met.auth_fail_sessions);

  session->response_data = response;
  session->response_dlen = ADMIN_STATS_WIRE_SIZE;
  return AR_SUCCESS;
}

static admin_status _mh_list_session(admin_session *session) {
  session->response_data = NULL;
  session->response_dlen = 0;

  asd_request *request = session->state_data.request;
  if (
    request == NULL || request->data == NULL ||
    request->data_len != LIST_SESSION_REQUEST_SIZE
  ) {
    return AR_BAD_REQUEST;
  }

  u8 pmax = request->data[0];
  if (pmax == 0) return AR_BAD_REQUEST;

  u64 cursor_net;
  memcpy(&cursor_net, request->data + 1, sizeof cursor_net);
  u64 cursor = ntohll(cursor_net);

  if (session->socks == NULL) return AR_SERVFAIL;

  usize total = socks_session_count(session->socks);
  usize start = socks_session_lower_bound(session->socks, cursor);
  if (start > total) start = total;
  usize count = min((usize) pmax, total - start);

  u64 next_cursor = 0;
  if (start + count < total) {
    socks_session *next = socks_session_at(session->socks, start + count);
    if (next == NULL) return AR_SERVFAIL;
    next_cursor = next->access.session_id;
  }

  usize response_len =
    LIST_SESSION_RESPONSE_HEADER_SIZE + count * LIST_SESSION_RECORD_SIZE;
  u8 *response = calloc(1, response_len);
  if (response == NULL) return AR_SERVFAIL;
  response[0] = (u8) count;
  u64 next_net = htonll(next_cursor);
  memcpy(response + 1, &next_net, sizeof next_net);

  for (usize i = 0; i < count; i++) {
    socks_session *ses = socks_session_at(session->socks, start + i);
    if (ses == NULL) {
      free(response);
      return AR_SERVFAIL;
    }
    _serialize_session_record(
      response + LIST_SESSION_RESPONSE_HEADER_SIZE +
        i * LIST_SESSION_RECORD_SIZE,
      ses
    );
  }

  session->response_data = response;
  session->response_dlen = response_len;
  return AR_SUCCESS;
}

#define KILL_SESSION_REQUEST_SIZE sizeof(u64)

static admin_status _mh_kill_session(admin_session *session) {
  session->response_data = NULL;
  session->response_dlen = 0;

  asd_request *request = session->state_data.request;
  if (
    request == NULL || request->data == NULL ||
    request->data_len != KILL_SESSION_REQUEST_SIZE
  ) {
    return AR_BAD_REQUEST;
  }

  u64 id_net;
  memcpy(&id_net, request->data, sizeof id_net);
  u64 session_id = ntohll(id_net);
  if (session_id == 0) return AR_BAD_REQUEST;

  if (session->socks == NULL) return AR_SERVFAIL;

  u8 *response = calloc(1, sizeof(u64));
  if (response == NULL) return AR_SERVFAIL;

  socks_session_kill(session->socks, session_id);
  u64 echoed = htonll(session_id);
  memcpy(response, &echoed, sizeof echoed);
  session->response_data = response;
  session->response_dlen = sizeof(u64);
  return AR_SUCCESS;
}

typedef struct {
  admin_logs_request request;
  admin_logs_source source;
  bool reader_sees_credentials;
} ar_logs_job;

static admin_status
_mp_logs(admin_session *session, const u8 *data, u32 data_len) {
  admin_logs_request request;
  admin_status status = admin_logs_parse_request(data, data_len, &request);
  if (status != AR_SUCCESS) return status;

  auth_role role;
  if (auth_get_role(session->user, &role) != AUTH_SUCCESS) return AR_SERVFAIL;

  ar_logs_job *job = calloc(1, sizeof *job);
  if (!job) return AR_SERVFAIL;
  server_config cfg = config_get();
  job->request = request;
  job->reader_sees_credentials = role >= ROLE_ADMIN;
  job->source.enabled = cfg.log_enabled;
  strlcpy(job->source.path, cfg.log_path, sizeof job->source.path);
  session->method_context = job;
  return AR_SUCCESS;
}

static admin_status _mh_logs(admin_session *session) {
  ar_logs_job *job = session->method_context;
  session->method_context = NULL;

  admin_logs_response response;
  admin_status status = admin_logs_respond(
    &job->request,
    &job->source,
    job->reader_sees_credentials,
    &response
  );
  free(job);
  session->response_data = response.data;
  session->response_dlen = response.len;
  return status;
}

static bool _get_config_value(
  const server_config *cfg,
  admin_config_key key,
  admin_config_value *out
) {
  admin_config_value value = {.key = key};
  if (!admin_config_key_type(key, &value.type)) return false;

  switch (key) {
  case AC_HANDSHAKE_BUFFER_SIZE:
    value.value.number = (u32) cfg->handshake_buffer_size;
    break;
  case AC_RELAY_BUFFER_SIZE:
    value.value.number = (u32) cfg->relay_buffer_size;
    break;
  case AC_HANDSHAKE_TIMEOUT_SECONDS:
    value.value.number = cfg->handshake_timeout_seconds;
    break;
  case AC_CONNECT_TIMEOUT_SECONDS:
    value.value.number = cfg->connect_timeout_seconds;
    break;
  case AC_RELAY_TIMEOUT_SECONDS:
    value.value.number = cfg->relay_timeout_seconds;
    break;
  case AC_LOG_ENABLED:
    value.value.boolean = cfg->log_enabled;
    break;
  case AC_LOG_PATH:
    strlcpy(value.value.string, cfg->log_path, sizeof value.value.string);
    break;
  default:
    return false;
  }
  *out = value;
  return true;
}

static admin_status _mh_get_config(admin_session *session) {
  asd_request *request = session->state_data.request;
  if (request->data_len != 1) return AR_BAD_REQUEST;

  server_config cfg = config_get();
  admin_config_value value;
  if (!_get_config_value(&cfg, request->data[0], &value)) return AR_BAD_REQUEST;

  u8 encoded[ADMIN_CONFIG_MAX_WIRE_SIZE];
  usize len;
  if (!admin_config_encode(&value, encoded, sizeof encoded, &len))
    return AR_SERVFAIL;

  u8 *response = calloc(1, len);
  if (response == NULL) return AR_SERVFAIL;
  memcpy(response, encoded, len);
  session->response_data = response;
  session->response_dlen = len;
  return AR_SUCCESS;
}

static admin_status _mh_get_config_batch(admin_session *session) {
  asd_request *request = session->state_data.request;
  if (request->data_len != 0) return AR_BAD_REQUEST;

  server_config cfg = config_get();
  u8 encoded[ADMIN_CONFIG_BATCH_MAX_WIRE_SIZE] = {ADMIN_CONFIG_KEY_COUNT};
  usize len = 1;
  for (admin_config_key key = ADMIN_CONFIG_FIRST_KEY; key <= AC_LOG_PATH;
       key++) {
    admin_config_value value;
    usize entry_len;
    if (
      !_get_config_value(&cfg, key, &value) || !admin_config_encode(
                                                 &value,
                                                 encoded + len,
                                                 sizeof encoded - len,
                                                 &entry_len
                                               )
    )
      return AR_SERVFAIL;
    len += entry_len;
  }

  u8 *response = calloc(1, len);
  if (response == NULL) return AR_SERVFAIL;
  memcpy(response, encoded, len);
  session->response_data = response;
  session->response_dlen = len;
  return AR_SUCCESS;
}

static admin_status
_apply_config_value(server_config *cfg, const admin_config_value *value) {
  switch (value->key) {
  case AC_HANDSHAKE_BUFFER_SIZE:
    cfg->handshake_buffer_size = value->value.number;
    break;
  case AC_RELAY_BUFFER_SIZE:
    cfg->relay_buffer_size = value->value.number;
    break;
  case AC_HANDSHAKE_TIMEOUT_SECONDS:
    cfg->handshake_timeout_seconds = value->value.number;
    break;
  case AC_CONNECT_TIMEOUT_SECONDS:
    cfg->connect_timeout_seconds = value->value.number;
    break;
  case AC_RELAY_TIMEOUT_SECONDS:
    cfg->relay_timeout_seconds = value->value.number;
    break;
  case AC_LOG_ENABLED:
    cfg->log_enabled = value->value.boolean;
    break;
  case AC_LOG_PATH:
    strlcpy(cfg->log_path, value->value.string, sizeof cfg->log_path);
    break;
  default:
    return AR_BAD_REQUEST;
  }

  return AR_SUCCESS;
}

static admin_status _mh_set_config(admin_session *session) {
  asd_request *request = session->state_data.request;
  admin_config_value value;
  if (!admin_config_decode(request->data, request->data_len, &value))
    return AR_BAD_REQUEST;

  server_config cfg = config_get();
  if (_apply_config_value(&cfg, &value) != AR_SUCCESS) return AR_BAD_REQUEST;

  return config_update(&cfg) == CONFIG_SUCCESS ? AR_SUCCESS : AR_BAD_REQUEST;
}

static admin_status _mh_set_config_batch(admin_session *session) {
  asd_request *request = session->state_data.request;
  if (request->data_len < 1) return AR_BAD_REQUEST;

  u8 count = request->data[0];
  if (count == 0 || count > ADMIN_CONFIG_KEY_COUNT) return AR_BAD_REQUEST;

  server_config cfg = config_get();
  u32 seen = 0;
  usize offset = 1;
  for (u8 i = 0; i < count; i++) {
    admin_config_value value;
    usize entry_len;
    if (!admin_config_decode_prefix(
          request->data + offset,
          request->data_len - offset,
          &value,
          &entry_len
        ))
      return AR_BAD_REQUEST;

    u32 key_bit = 1u << value.key;
    if (seen & key_bit) return AR_BAD_REQUEST;
    seen |= key_bit;

    if (_apply_config_value(&cfg, &value) != AR_SUCCESS) return AR_BAD_REQUEST;
    offset += entry_len;
  }

  if (offset != request->data_len) return AR_BAD_REQUEST;

  return config_update(&cfg) == CONFIG_SUCCESS ? AR_SUCCESS : AR_BAD_REQUEST;
}

// User fields are length-prefixed bytes. Credentials must not contain NUL,
// because the auth store uses C strings.
static bool _read_user_field(
  const asd_request *request,
  usize *offset,
  char out[AUTH_MAX_CREDENTIAL_LENGTH + 1]
) {
  if (*offset >= request->data_len) return false;
  u8 length = request->data[(*offset)++];
  if (length == 0 || length > request->data_len - *offset) return false;
  if (memchr(request->data + *offset, '\0', length)) return false;
  memcpy(out, request->data + *offset, length);
  out[length] = '\0';
  *offset += length;
  return true;
}

static bool
_read_user_role(const asd_request *request, usize *offset, auth_role *out) {
  if (*offset >= request->data_len) return false;
  *out = request->data[(*offset)++];
  return auth_role_is_valid(*out);
}

// Success DATA for user changes: ULEN | UNAME, followed by ROLE when role is
// not NULL. Built before the change is applied, so an allocation failure
// leaves the store untouched.
static u8 *_user_response(const char *name, const auth_role *role, usize *len) {
  usize name_len = strlen(name);
  *len = 1 + name_len + (role != NULL ? 1 : 0);
  u8 *response = calloc(1, *len);
  if (response == NULL) return NULL;
  response[0] = (u8) name_len;
  memcpy(response + 1, name, name_len);
  if (role != NULL) response[1 + name_len] = *role;
  return response;
}

// Attach the prepared response if the store change succeeded.
static admin_status _user_change_done(
  admin_session *session,
  auth_result result,
  u8 *response,
  usize len
) {
  if (result != AUTH_SUCCESS) {
    free(response);
    return AR_BAD_REQUEST;
  }
  session->response_data = response;
  session->response_dlen = len;
  return AR_SUCCESS;
}


static admin_status _mh_list_users(admin_session *session) {
  asd_request *request = session->state_data.request;
  if (request->data_len != 0) return AR_BAD_REQUEST;

  auth_users_snapshot users = auth_get_users();
  usize length = sizeof(u32);
  for (usize i = 0; i < users.count; i++) {
    length += 1 + strlen(users.users[i].username) + 1;
    if (length > ADMIN_MAX_DLEN) {
      auth_free_users_snapshot(&users);
      return AR_SERVFAIL;
    }
  }

  u8 *data = calloc(1, length);
  if (data == NULL) {
    auth_free_users_snapshot(&users);
    return AR_SERVFAIL;
  }
  u32 count = htonl((u32) users.count);
  memcpy(data, &count, sizeof count);
  usize offset = sizeof count;
  for (usize i = 0; i < users.count; i++) {
    const auth_user *user = &users.users[i];
    usize name_len = strlen(user->username);
    data[offset++] = (u8) name_len;
    memcpy(data + offset, user->username, name_len);
    offset += name_len;
    data[offset++] = user->data.role;
  }
  auth_free_users_snapshot(&users);
  session->response_data = data;
  session->response_dlen = (u32) length;
  return AR_SUCCESS;
}

static admin_status _mh_create_user(admin_session *session) {
  const asd_request *request = session->state_data.request;
  char name[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_role role;
  usize offset = 0;
  if (
    !_read_user_field(request, &offset, name) ||
    !_read_user_field(request, &offset, password) ||
    !_read_user_role(request, &offset, &role) || offset != request->data_len
  )
    return AR_BAD_REQUEST;

  usize len;
  u8 *response = _user_response(name, &role, &len);
  if (response == NULL) return AR_SERVFAIL;
  return _user_change_done(
    session,
    auth_add_user(name, password, role),
    response,
    len
  );
}

static admin_status _mh_passwd_user(admin_session *session) {
  const asd_request *request = session->state_data.request;
  char name[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  char password[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  usize offset = 0;
  if (
    !_read_user_field(request, &offset, name) ||
    !_read_user_field(request, &offset, password) || offset != request->data_len
  )
    return AR_BAD_REQUEST;

  usize len;
  u8 *response = _user_response(name, NULL, &len);
  if (response == NULL) return AR_SERVFAIL;
  return _user_change_done(
    session,
    auth_update_password(name, password),
    response,
    len
  );
}

static admin_status _mh_grant_user(admin_session *session) {
  const asd_request *request = session->state_data.request;
  char name[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  auth_role role;
  usize offset = 0;
  if (
    !_read_user_field(request, &offset, name) ||
    !_read_user_role(request, &offset, &role) || offset != request->data_len
  )
    return AR_BAD_REQUEST;
  // Nobody can change its own role, so GRANT can't demote last admin.
  if (strcmp(name, session->user) == 0) return AR_BAD_REQUEST;

  usize len;
  u8 *response = _user_response(name, &role, &len);
  if (response == NULL) return AR_SERVFAIL;
  return _user_change_done(
    session,
    auth_update_role(name, role),
    response,
    len
  );
}

static admin_status _mh_delete_user(admin_session *session) {
  const asd_request *request = session->state_data.request;
  char name[AUTH_MAX_CREDENTIAL_LENGTH + 1];
  usize offset = 0;
  if (!_read_user_field(request, &offset, name) || offset != request->data_len)
    return AR_BAD_REQUEST;
  if (strcmp(name, session->user) == 0) return AR_BAD_REQUEST;

  usize len;
  u8 *response = _user_response(name, NULL, &len);
  if (response == NULL) return AR_SERVFAIL;
  return _user_change_done(session, auth_delete_user(name), response, len);
}

static ar_method_handler _method_dispatch[256] = {
  [AM_STATS] = {.type = MH_BLOCKING, .fn = _mh_stats, .min_role = ROLE_MONITOR},
  [AM_LOGS] =
    {.type = MH_THREADED,
     .prepare = _mp_logs,
     .fn = _mh_logs,
     .min_role = ROLE_MONITOR},
  [AM_GET_CONFIG] =
    {.type = MH_BLOCKING, .fn = _mh_get_config, .min_role = ROLE_ADMIN},
  [AM_GET_CONFIG_BATCH] =
    {.type = MH_BLOCKING, .fn = _mh_get_config_batch, .min_role = ROLE_ADMIN},
  [AM_SET_CONFIG] =
    {.type = MH_BLOCKING, .fn = _mh_set_config, .min_role = ROLE_ADMIN},
  [AM_SET_CONFIG_BATCH] =
    {.type = MH_BLOCKING, .fn = _mh_set_config_batch, .min_role = ROLE_ADMIN},
  [AM_LIST_USERS] =
    {.type = MH_BLOCKING, .fn = _mh_list_users, .min_role = ROLE_MONITOR},
  [AM_CREATE_USER] =
    {.type = MH_BLOCKING, .fn = _mh_create_user, .min_role = ROLE_ADMIN},
  [AM_PASSWD_USER] =
    {.type = MH_BLOCKING, .fn = _mh_passwd_user, .min_role = ROLE_ADMIN},
  [AM_GRANT_USER] =
    {.type = MH_BLOCKING, .fn = _mh_grant_user, .min_role = ROLE_ADMIN},
  [AM_DELETE_USER] =
    {.type = MH_BLOCKING, .fn = _mh_delete_user, .min_role = ROLE_ADMIN},
  [AM_LIST_SESSION] =
    {.type = MH_BLOCKING, .fn = _mh_list_session, .min_role = ROLE_MONITOR},
  [AM_KILL_SESSION] =
    {.type = MH_BLOCKING, .fn = _mh_kill_session, .min_role = ROLE_ADMIN},
  // TODO AM_LOGS
};

static admin_status _check_method(admin_method method, admin_session *session) {
  ar_method_handler handler = _method_dispatch[method];
  if (handler.fn == NULL) return AR_UNAVAILABLE;

  auth_role role;
  auth_result res = auth_get_role(session->user, &role);
  if (res != AUTH_SUCCESS) return AR_UNAUTHORIZED;
  if (role < handler.min_role) return AR_UNAUTHORIZED;
  return AR_SUCCESS;
}

static void *_thread_handler(void *data) {
  ar_thread_data *td = (ar_thread_data *) data;
  ar_method_handler_fn handler_fn = td->fn;
  admin_session *session = td->session;
  fd_selector s = td->s;
  free(data);

  session->request_status = handler_fn(session);
  // TODO: Handle selector_notify_block failure; the session would otherwise be
  // left with no interest and never resume.
  selector_notify_block(s, session->client_fd);
  return NULL;
}

static admin_state _handle_method(admin_session *session, fd_selector s) {
  ar_method_handler handler = _method_dispatch[session->request_method];
  assert(handler.fn);

  if (handler.prepare) {
    asd_request *sd = session->state_data.request;
    session->request_status = handler.prepare(session, sd->data, sd->data_len);
    if (session->request_status != AR_SUCCESS) return AS_RESPONSE;
  }

  switch (handler.type) {
  case MH_BLOCKING:
    session->request_status = handler.fn(session);
    return AS_RESPONSE;
  case MH_THREADED: {
    ar_thread_data *thread_data = new(ar_thread_data);
    *thread_data = (ar_thread_data){
      .fn = handler.fn,
      .session = session,
      .s = s,
    };

    pthread_t thread;
    i32 res = pthread_create(&thread, NULL, _thread_handler, thread_data);
    if (res != 0) {
      free(thread_data);
      free(session->method_context);
      session->method_context = NULL;
      session->request_status = AR_SERVFAIL;
      return AS_RESPONSE;
    }

    pthread_detach(thread);
    return AS_REQUEST;
  }
  }
  assert(false); // Unreachable
}

/* -- Input parsing --------------------------------------------------------- */

static bp_result _parse(buffer *input_buf, admin_session *session) {
  asd_request *sd = session->state_data.request;
  bp_result res = BP_OK;

  switch (sd->state) {
  case READ_METHOD: {
    u8 method;
    res = bp_read_u8(input_buf, &method);
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
    } else {
      session->request_method = method;
      session->request_status = _check_method(method, session);
      sd->state = READ_DLEN;
    }
    break;
  }
  case READ_DLEN: {
    res = bp_read_u32(input_buf, &sd->data_len);
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
    } else if (sd->data_len > ADMIN_MAX_DLEN) {
      // A DLEN this large is either a corrupt frame or a deliberate attempt to
      // make us read (and buffer) gigabytes per connection. Drop the
      // connection without a reply instead of answering: an error response
      // would only be meaningful after consuming the advertised payload, and
      // a peer sending this can't expect us to honor the frame anyway.
      sd->state = ABORT;
    } else if (sd->data_len == 0) {
      sd->state = HANDLE_METHOD;
    } else {
      // If allocation fails, respond AR_SERVFAIL
      sd->data = calloc(1, sd->data_len);
      sd->state = sd->data != NULL ? READ_DATA : ERROR;
    }
    break;
  }
  case READ_DATA: {
    usize read;
    usize left = sd->data_len - sd->data_read;
    res = bp_read_u8_array(input_buf, left, &read, sd->data + sd->data_read);
    sd->data_read += read;
    if (res == BP_NEED_MORE) return res;
    if (res != BP_OK) {
      sd->state = ERROR;
    } else {
      sd->state = HANDLE_METHOD;
    }
    break;
  }
  case HANDLE_METHOD:
  case DONE:
  case REJECT:
  case ERROR:
  case ABORT:
    assert(false); // Unreachable
  }

  return res;
}

/* -- Handlers -------------------------------------------------------------- */

void ash_request_begin(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  // State data MUST be null on handoff
  assert(session->state_data.request == NULL);
  session->state_data.request = _sd_init();

  // Reset request status
  session->request_status = AR_SUCCESS;

  // Parse any data that might already be in the buffer from a pipelined request
  asd_request *sd = session->state_data.request;

  // Parse available data. Stop after reading DLEN bytes and leave buffer intact
  // as it might have other pipelined requests
  while (buffer_can_read(&session->in) && sd->state < HANDLE_METHOD) {
    bp_result res = _parse(&session->in, session);
    if (res == BP_NEED_MORE) break;
  }

  if (sd->state >= HANDLE_METHOD) {
    // Notify write interest; we use the write handler to dispatch request
    selector_set_interest_key(key, OP_WRITE);
  } else {
    // Notify read interest
    selector_set_interest_key(key, OP_READ);
  }
}

void ash_request_end(u32 state, selector_key *key) {
  admin_session *session = get_admin_session(key);

  _sd_destroy(session->state_data.request);
  session->state_data.request = NULL;
}

admin_state ash_request_read(selector_key *key) {
  admin_session *session = get_admin_session(key);
  asd_request *sd = session->state_data.request;

  // Receive bytes
  isize recvd = bp_recv(&session->in, key->fd);
  if (recvd < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
    return AS_REQUEST;
  }
  if (recvd <= 0) return AS_ERROR;

  // Parse available data. Stop after reading DLEN bytes and leave buffer intact
  // as it might have other pipelined requests
  while (buffer_can_read(&session->in) && sd->state < HANDLE_METHOD) {
    bp_result res = _parse(&session->in, session);
    if (res == BP_NEED_MORE) return AS_REQUEST;
  }

  if (sd->state >= HANDLE_METHOD) {
    // Notify write interest; we use the write handler to dispatch request
    selector_set_interest_key(key, OP_WRITE);
  }
  return AS_REQUEST;
}

admin_state ash_request_write(selector_key *key) {
  admin_session *session = get_admin_session(key);
  asd_request *sd = session->state_data.request;

  selector_set_interest_key(key, OP_NOOP);

  switch (sd->state) {
  case HANDLE_METHOD:
    if (session->request_status != AR_SUCCESS) return AS_RESPONSE;
    return _handle_method(session, key->s);
  case DONE:
    return AS_RESPONSE;
  case REJECT:
    session->request_status = AR_BAD_REQUEST;
    return AS_RESPONSE;
  case ERROR:
    session->request_status = AR_SERVFAIL;
    return AS_RESPONSE;
  case ABORT:
    // No reply: see the ABORT state's rationale. AS_ERROR makes the server
    // unregister and close the session.
    return AS_ERROR;
  default:
    assert(false); // We shouldn't be here
  }
}

admin_state ash_request_block(selector_key *key) {
  return AS_RESPONSE;
}
