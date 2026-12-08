#pragma once

#include <server/socks.h>
#include <shared/types.h>

#define LOG_RECORD_SIZE 1024u
#define LOG_FORMAT_VERSION 1u
#define LOG_USERNAME_CAPACITY 256u

// Enum values are stored on disk: never reorder them.
typedef enum {
  LOG_TYPE_AUTH = 1,
  LOG_TYPE_CONNECT = 2,
  LOG_TYPE_CLOSE = 3,
  LOG_TYPE_ADMIN = 4,
  LOG_TYPE_POP3_CRED = 5,
} log_type;

typedef enum {
  LOG_AUTH_OK = 0,
  LOG_AUTH_UNKNOWN_USER = 1,
  LOG_AUTH_BAD_PASSWORD = 2,
} log_auth_result;

typedef struct {
  u8 type;
  u8 version;
  u16 flags;
  u32 reserved;
  u64 session_id;
  u64 timestamp_ms;
} log_header;

typedef struct {
  u8 atype;
  u8 reserved;
  u16 port;
  u8 addr[IPV6_LEN];
} log_endpoint;

typedef struct {
  u8 result;
  u8 reserved[3];
  log_endpoint client;
  char username[LOG_USERNAME_CAPACITY];
} log_auth;

typedef struct {
  log_header header;
  union {
    log_auth auth;
    u8 payload[LOG_RECORD_SIZE - sizeof(log_header)];
  };
} log_record;

_Static_assert(sizeof(log_record) == LOG_RECORD_SIZE, "log record size");

void log_record_build_auth(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const char *username,
  log_auth_result result
);
