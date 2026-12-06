#ifndef CONFIG_HEADER
#define CONFIG_HEADER

#include <arpa/inet.h>
#include <stdbool.h>

#include <server/auth_store.h>
#include <shared/types.h>

#define CONFIG_DEFAULT_SOCKS_ADDRESS "127.0.0.1"
#define CONFIG_DEFAULT_SOCKS_PORT 1080u
#define CONFIG_DEFAULT_ADMIN_ADDRESS "127.0.0.1"
#define CONFIG_DEFAULT_ADMIN_PORT 8080u
#define CONFIG_DEFAULT_HANDSHAKE_BUFFER_SIZE 512u
#define CONFIG_DEFAULT_RELAY_BUFFER_SIZE 8192u
#define CONFIG_DEFAULT_HANDSHAKE_TIMEOUT_SECONDS 30u
#define CONFIG_DEFAULT_CONNECT_TIMEOUT_SECONDS 30u
#define CONFIG_DEFAULT_RELAY_TIMEOUT_SECONDS 120u
#define CONFIG_DEFAULT_LOG_ENABLED true
#define CONFIG_DEFAULT_LOG_PATH "access.log"

#define CONFIG_ADDRESS_CAPACITY INET6_ADDRSTRLEN
#define CONFIG_LOG_PATH_CAPACITY 256u
#define CONFIG_MIN_PORT 1u
#define CONFIG_MAX_PORT UINT16_MAX
#define CONFIG_MIN_BUFFER_SIZE 512u
#define CONFIG_MAX_BUFFER_SIZE (64u * 1024u)
#define CONFIG_MIN_TIMEOUT_SECONDS 1u
#define CONFIG_MAX_TIMEOUT_SECONDS 3600u

/** Owned values: copying a snapshot also copies its address and path strings.
 */
typedef struct {
  // Startup only. Addresses are numeric IPv4/IPv6 literals, without brackets.
  char socks_address[CONFIG_ADDRESS_CAPACITY];
  char admin_address[CONFIG_ADDRESS_CAPACITY];
  // Keep ports wide enough to reject out-of-range input before narrowing to
  // u16.
  u32 socks_port, admin_port;

  // Bytes per buffer. Changes apply to sessions accepted after the update.
  usize handshake_buffer_size, relay_buffer_size;

  // Seconds per greeting/auth/request phase and per outbound connect attempt.
  u32 handshake_timeout_seconds, connect_timeout_seconds;
  // Inactivity timeout, rather than a limit on the total relay duration.
  u32 relay_timeout_seconds;

  // The future logger reads these settings for subsequent log entries.
  bool log_enabled;
  char log_path[CONFIG_LOG_PATH_CAPACITY];
} server_config;

typedef enum {
  CONFIG_SUCCESS,
  CONFIG_INVALID_ARGUMENT,
  CONFIG_INVALID_ADDRESS,
  CONFIG_INVALID_PORT,
  CONFIG_INVALID_BUFFER_SIZE,
  CONFIG_INVALID_TIMEOUT,
  CONFIG_INVALID_LOG_PATH,
  CONFIG_STARTUP_ONLY,
} config_status;

/** Return owned defaults without initializing or changing the live store. */
server_config config_defaults(void);

/**
 * Initialize before using the store. Resets defaults and starts a new startup
 * phase; call only during server initialization, before accepting connections.
 * Store access belongs to the server thread. Workers may use owned snapshots.
 */
void config_init(void);

/** Return an independent snapshot; editing it does not change the store. */
server_config config_get(void);

/** Validate values without changing the store or checking the startup phase.
 * Strings must fit their arrays including the terminating NUL. Log paths must
 * remain nonempty even when logging is disabled. No filesystem I/O is
 * performed.
 */
config_status config_validate(const server_config *candidate);

/**
 * Validate and replace all settings together. On any error the store is
 * unchanged. After startup, changing either listening endpoint returns
 * CONFIG_STARTUP_ONLY. No-op updates remain valid. This performs no I/O.
 */
config_status config_update(const server_config *candidate);

/** Lock listening endpoints for this server run. Calling again is harmless.
 * Timeout enforcement, logging and session allocation consume these values in
 * their own modules; updating the store does not apply side effects itself.
 */
void config_finish_startup(void);

/** User configuration delegates to the auth store used by SOCKS authentication.
 * Call auth_init/auth_shutdown separately; config_init only resets settings.
 * These operations remain available after config_finish_startup and use the
 * auth store's validation/results. No operation automatically saves to disk.
 */
auth_result config_add_user(const char *username, const char *password);
auth_result
config_update_user_password(const char *username, const char *password);
auth_result config_delete_user(const char *username);
auth_users_snapshot config_get_users(void);
void config_free_users_snapshot(auth_users_snapshot *snapshot);

#endif
