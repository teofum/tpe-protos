#ifndef LOG_RECORD_HEADER
#define LOG_RECORD_HEADER

#include <server/socks.h>
#include <shared/log_types.h>
#include <shared/types.h>

#define LOG_RECORD_SIZE 1024u
#define LOG_FORMAT_VERSION 1u
#define LOG_USERNAME_CAPACITY 256u
#define LOG_FQDN_CAPACITY 256u

typedef struct {
  u8 type;
  u8 version;
  u16 flags;
  u32 run_id;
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
  u8 atype;
  u8 reserved;
  u16 port;
  union {
    u8 ip[IPV6_LEN];
    char fqdn[LOG_FQDN_CAPACITY];
  };
} log_target;

typedef struct {
  u8 status;
  u8 reserved[3];
  log_endpoint client;
  char username[LOG_USERNAME_CAPACITY];
  log_target target;
  log_endpoint connected;
} log_connect;

typedef struct {
  u64 bytes_client_to_remote;
  u64 bytes_remote_to_client;
  u64 duration_ms;
} log_transfer;

typedef struct {
  u8 reason;
  u8 last_state;
  log_endpoint client;
  char username[LOG_USERNAME_CAPACITY];
  log_target target;
  log_transfer transfer;
} log_close;

typedef struct {
  log_endpoint client;
  log_target target;
  char username[LOG_USERNAME_CAPACITY];
  char password[LOG_USERNAME_CAPACITY];
} log_pop3_cred;

typedef struct {
  log_header header;
  union {
    log_auth auth;
    log_connect connect;
    log_close close;
    log_pop3_cred pop3_cred;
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

const char *log_record_username(const log_record *rec);

log_target log_target_from_address(const socks_address *addr);
log_target log_target_from_fqdn(const char *fqdn, u16 port);

void log_record_build_connect(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const char *username,
  const log_target *target,
  const socks_address *connected,
  socks_status status
);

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
);

void log_record_build_pop3_cred(
  log_record *rec,
  u64 session_id,
  u64 timestamp_ms,
  const socks_address *client,
  const log_target *target,
  const char *username,
  const char *password
);

#endif
