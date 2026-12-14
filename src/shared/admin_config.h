#ifndef ADMIN_CONFIG_HEADER
#define ADMIN_CONFIG_HEADER

#include <stdbool.h>

#include <shared/types.h>

#define ADMIN_CONFIG_STRING_MAX 255u
#define ADMIN_CONFIG_MAX_WIRE_SIZE (3u + ADMIN_CONFIG_STRING_MAX)

typedef enum {
  AC_SOCKS_ADDRESS = 0x00,
  AC_SOCKS_PORT = 0x01,
  AC_ADMIN_ADDRESS = 0x02,
  AC_ADMIN_PORT = 0x03,
  AC_HANDSHAKE_BUFFER_SIZE = 0x04,
  AC_RELAY_BUFFER_SIZE = 0x05,
  AC_HANDSHAKE_TIMEOUT_SECONDS = 0x06,
  AC_CONNECT_TIMEOUT_SECONDS = 0x07,
  AC_RELAY_TIMEOUT_SECONDS = 0x08,
  AC_LOG_ENABLED = 0x09,
  AC_LOG_PATH = 0x0A,
} admin_config_key;

#define ADMIN_CONFIG_KEY_COUNT (AC_LOG_PATH + 1u)
#define ADMIN_CONFIG_BATCH_MAX_WIRE_SIZE \
  (1u + ADMIN_CONFIG_KEY_COUNT * ADMIN_CONFIG_MAX_WIRE_SIZE)

typedef enum {
  AC_STRING = 0x01,
  AC_U32 = 0x02,
  AC_BOOL = 0x03,
} admin_config_type;

typedef struct {
  admin_config_key key;
  admin_config_type type;
  union {
    char string[ADMIN_CONFIG_STRING_MAX + 1];
    u32 number;
    bool boolean;
  } value;
} admin_config_value;

/** Each key has one fixed type. Returns false for unknown keys. */
bool admin_config_key_type(admin_config_key key, admin_config_type *out_type);

/** Encode/decode KEY | TYPE | VALUE. Strings use LEN:u8 | bytes. */
bool admin_config_encode(
  const admin_config_value *value,
  u8 *out,
  usize capacity,
  usize *out_len
);
bool admin_config_decode(
  const u8 *data,
  usize len,
  admin_config_value *out
);

/** Decode the first entry in a byte sequence and report its wire length. */
bool admin_config_decode_prefix(
  const u8 *data,
  usize len,
  admin_config_value *out,
  usize *consumed
);

#endif
