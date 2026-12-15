#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

#include <client/client.h>
#include <client/state.h>
#include <shared/admin_config.h>
#include <shared/admin_types.h>

#include "response.h"

static bool _res_get_config(const client_response *res, admin_config_value *out) {
  return res && res->method == AM_GET_CONFIG && res->status == AR_SUCCESS &&
         admin_config_decode(res->data, res->dlen, out);
}

static bool _res_set_config(const client_response *res) {
  return res && res->method == AM_SET_CONFIG && res->status == AR_SUCCESS &&
         res->dlen == 0 && res->data == NULL;
}

static bool _res_set_config_batch(const client_response *res) {
  return res && res->method == AM_SET_CONFIG_BATCH &&
         res->status == AR_SUCCESS && res->dlen == 0 && res->data == NULL;
}

static bool _res_get_config_batch(
  const client_response *res,
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT]
) {
  if (!res || res->method != AM_GET_CONFIG_BATCH ||
      res->status != AR_SUCCESS || !res->data || res->dlen < 1 ||
      res->data[0] != ADMIN_CONFIG_KEY_COUNT) return false;

  usize offset = 1;
  for (usize i = 0; i < ADMIN_CONFIG_KEY_COUNT; i++) {
    usize entry_len;
    if (!admin_config_decode_prefix(
          res->data + offset, res->dlen - offset, &values[i], &entry_len
        ) || values[i].key != ADMIN_CONFIG_FIRST_KEY + i) return false;
    offset += entry_len;
  }
  return offset == res->dlen;
}

static bool _res_list_users(
  const client_response *res, cs_user **users, usize *count
) {
  if (!res || !users || !count || res->method != AM_LIST_USERS ||
      res->status != AR_SUCCESS || !res->data || res->dlen < sizeof(u32))
    return false;

  u32 network_count;
  memcpy(&network_count, res->data, sizeof network_count);
  usize n = ntohl(network_count);
  if (n > (res->dlen - sizeof(u32)) / 3) return false;
  cs_user *parsed = n ? calloc(n, sizeof(*parsed)) : NULL;
  if (n && !parsed) return false;

  usize offset = sizeof(u32);
  for (usize i = 0; i < n; i++) {
    if (offset >= res->dlen) goto invalid;
    u8 length = res->data[offset++];
    if (length == 0 || length >= res->dlen - offset) goto invalid;
    if (memchr(res->data + offset, '\0', length)) goto invalid;
    memcpy(parsed[i].username, res->data + offset, length);
    parsed[i].username[length] = '\0';
    offset += length;
    parsed[i].role = res->data[offset++];
    if (!auth_role_is_valid(parsed[i].role)) goto invalid;
  }
  if (offset != res->dlen) goto invalid;

  *users = parsed;
  *count = n;
  return true;

invalid:
  free(parsed);
  return false;
}

static bool _res_user_change(const client_response *res) {
  if (!res || res->status != AR_SUCCESS || res->dlen != 0 || res->data)
    return false;
  return res->method == AM_CREATE_USER || res->method == AM_PASSWD_USER ||
         res->method == AM_GRANT_USER || res->method == AM_DELETE_USER;
}

typedef bool (*response_handler)(
  client *, cs_client *, const client_response *
);

/* -- Response handlers ----------------------------------------------------- */

static bool _handle_stats(
  client *cli, cs_client *cs, const client_response *res
) {
  // TODO
  (void) cli;
  (void) cs;
  (void) res;
  return true;
}

static bool _handle_get_config(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  admin_config_value value;
  if (!_res_get_config(res, &value)) return false;
  cs->last_config_value = value;
  cs->has_config_value = true;
  return true;
}

static bool _handle_get_config_batch(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  admin_config_value values[ADMIN_CONFIG_KEY_COUNT];
  if (!_res_get_config_batch(res, values)) return false;
  memcpy(cs->config_snapshot, values, sizeof values);
  cs->has_config_snapshot = true;
  return true;
}

static bool _handle_set_config(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  if (!_res_set_config(res)) return false;
  cs->has_config_snapshot = false;
  cs->config_set_acknowledged = true;
  return true;
}

static bool _handle_set_config_batch(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  if (!_res_set_config_batch(res)) return false;
  cs->has_config_snapshot = false;
  cs->config_set_acknowledged = true;
  return true;
}

static bool _handle_list_users(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  cs_user *users;
  usize count;
  if (!_res_list_users(res, &users, &count)) return false;
  free(cs->users);
  cs->users = users;
  cs->user_count = count;
  cs->has_user_list = true;
  return true;
}

static bool _handle_user_change(
  client *cli, cs_client *cs, const client_response *res
) {
  (void) cli;
  if (!_res_user_change(res)) return false;
  free(cs->users);
  cs->users = NULL;
  cs->user_count = 0;
  cs->has_user_list = false;
  cs->user_change_acknowledged = true;
  return true;
}

static response_handler _dispatch[256] = {
  [AM_STATS] = _handle_stats,
  [AM_GET_CONFIG] = _handle_get_config,
  [AM_GET_CONFIG_BATCH] = _handle_get_config_batch,
  [AM_SET_CONFIG] = _handle_set_config,
  [AM_SET_CONFIG_BATCH] = _handle_set_config_batch,
  [AM_LIST_USERS] = _handle_list_users,
  [AM_CREATE_USER] = _handle_user_change,
  [AM_PASSWD_USER] = _handle_user_change,
  [AM_GRANT_USER] = _handle_user_change,
  [AM_DELETE_USER] = _handle_user_change,
  // TODO other methods go here...
};

/* -- Error handler --------------------------------------------------------- */

void _handle_error_response(client_response *res, client *cli, cs_client *cs) {
  (void) cli;
  (void) cs;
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
    if (!handler || !handler(cli, cs, &res)) {
      // Unhandled method, this could be a server bug or missing handler
      if (res.data) free(res.data);
      return false;
    }

    if (res.data) free(res.data);
    memset(&res, 0, sizeof(client_response));
  }

  return true;
}
