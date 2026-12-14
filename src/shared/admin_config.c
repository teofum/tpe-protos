#include <arpa/inet.h>
#include <string.h>

#include "admin_config.h"

bool admin_config_key_type(admin_config_key key, admin_config_type *out_type) {
  if (!out_type) return false;

  switch (key) {
  case AC_SOCKS_ADDRESS:
  case AC_ADMIN_ADDRESS:
  case AC_LOG_PATH:
    *out_type = AC_STRING;
    return true;
  case AC_SOCKS_PORT:
  case AC_ADMIN_PORT:
  case AC_HANDSHAKE_BUFFER_SIZE:
  case AC_RELAY_BUFFER_SIZE:
  case AC_HANDSHAKE_TIMEOUT_SECONDS:
  case AC_CONNECT_TIMEOUT_SECONDS:
  case AC_RELAY_TIMEOUT_SECONDS:
    *out_type = AC_U32;
    return true;
  case AC_LOG_ENABLED:
    *out_type = AC_BOOL;
    return true;
  default:
    return false;
  }
}

bool admin_config_encode(
  const admin_config_value *value,
  u8 *out,
  usize capacity,
  usize *out_len
) {
  admin_config_type expected;
  if (
    !value || !out || !out_len ||
    !admin_config_key_type(value->key, &expected) || value->type != expected
  ) return false;

  usize len;
  switch (value->type) {
  case AC_STRING: {
    usize string_len =
      strnlen(value->value.string, ADMIN_CONFIG_STRING_MAX + 1);
    if (string_len == 0 || string_len > ADMIN_CONFIG_STRING_MAX) return false;
    len = 3 + string_len;
    if (capacity < len) return false;
    out[2] = (u8) string_len;
    memcpy(out + 3, value->value.string, string_len);
    break;
  }
  case AC_U32: {
    len = 6;
    if (capacity < len) return false;
    u32 network = htonl(value->value.number);
    memcpy(out + 2, &network, sizeof network);
    break;
  }
  case AC_BOOL:
    len = 3;
    if (capacity < len) return false;
    out[2] = value->value.boolean ? 1 : 0;
    break;
  default:
    return false;
  }

  out[0] = (u8) value->key;
  out[1] = (u8) value->type;
  *out_len = len;
  return true;
}

bool admin_config_decode_prefix(
  const u8 *data,
  usize len,
  admin_config_value *out,
  usize *consumed
) {
  if (!data || !out || !consumed || len < 3) return false;

  admin_config_type expected;
  if (!admin_config_key_type(data[0], &expected) || data[1] != expected)
    return false;

  admin_config_value value = {.key = data[0], .type = expected};
  usize entry_len;
  switch (expected) {
  case AC_STRING: {
    u8 string_len = data[2];
    if (
      string_len == 0 || len < (usize) 3 + string_len ||
      memchr(data + 3, '\0', string_len) != NULL
    ) return false;
    memcpy(value.value.string, data + 3, string_len);
    value.value.string[string_len] = '\0';
    entry_len = 3 + string_len;
    break;
  }
  case AC_U32: {
    if (len < 6) return false;
    u32 network;
    memcpy(&network, data + 2, sizeof network);
    value.value.number = ntohl(network);
    entry_len = 6;
    break;
  }
  case AC_BOOL:
    if (data[2] > 1) return false;
    value.value.boolean = data[2] == 1;
    entry_len = 3;
    break;
  default:
    return false;
  }

  *out = value;
  *consumed = entry_len;
  return true;
}

bool admin_config_decode(
  const u8 *data,
  usize len,
  admin_config_value *out
) {
  if (!out) return false;
  admin_config_value value;
  usize consumed;
  if (
    !admin_config_decode_prefix(data, len, &value, &consumed) || consumed != len
  )
    return false;
  *out = value;
  return true;
}
