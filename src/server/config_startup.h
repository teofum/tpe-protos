#ifndef CONFIG_STARTUP_HEADER
#define CONFIG_STARTUP_HEADER

#include <server/auth_store.h>
#include <server/config_file.h>

typedef enum {
  CONFIG_OVERRIDE_SOCKS_ADDRESS = 1u << 0,
  CONFIG_OVERRIDE_ADMIN_ADDRESS = 1u << 1,
  CONFIG_OVERRIDE_SOCKS_PORT = 1u << 2,
  CONFIG_OVERRIDE_ADMIN_PORT = 1u << 3,
  CONFIG_OVERRIDE_HANDSHAKE_BUFFER_SIZE = 1u << 4,
  CONFIG_OVERRIDE_RELAY_BUFFER_SIZE = 1u << 5,
  CONFIG_OVERRIDE_HANDSHAKE_TIMEOUT_SECONDS = 1u << 6,
  CONFIG_OVERRIDE_CONNECT_TIMEOUT_SECONDS = 1u << 7,
  CONFIG_OVERRIDE_RELAY_TIMEOUT_SECONDS = 1u << 8,
  CONFIG_OVERRIDE_LOG_ENABLED = 1u << 9,
  CONFIG_OVERRIDE_LOG_PATH = 1u << 10,
  CONFIG_OVERRIDE_DISSECTORS = 1u << 11,
  CONFIG_OVERRIDE_ALL = (1u << 12) - 1u,
} config_override_field;

/** Adapter input for the CLI parser: mark only explicitly supplied options.
 * Values in unmarked fields are ignored, including any defaults from a parser.
 * A marked false log_enabled value overrides true just like any other value.
 * Users are borrowed for the duration of config_startup_build.
 */
typedef struct {
  u32 fields;
  server_config values;
  const auth_user *users;
  usize user_count;
} config_startup_overrides;

typedef struct {
  // NULL means no file; a supplied empty/missing/invalid path is an error.
  const char *file_path;
  config_startup_overrides overrides;
} config_startup_options;

typedef enum {
  CONFIG_STARTUP_SUCCESS,
  CONFIG_STARTUP_INVALID_ARGUMENT,
  CONFIG_STARTUP_FILE_ERROR,
  CONFIG_STARTUP_INVALID_OVERRIDE,
  CONFIG_STARTUP_INVALID_USER,
  CONFIG_STARTUP_DUPLICATE_USER,
} config_startup_status;

/** Read only the member selected by the returned config_startup_status.
 * SUCCESS and INVALID_ARGUMENT have no error payload.
 */
typedef union {
  // Meaningful for CONFIG_STARTUP_FILE_ERROR.
  struct {
    config_file_status status;
    config_file_error details;
  } file;
  // Meaningful for CONFIG_STARTUP_INVALID_OVERRIDE.
  config_status override_status;
  // One-based CLI user index for INVALID_USER or DUPLICATE_USER.
  usize user_index;
} config_startup_error;

/**
 * Build defaults -> file -> explicitly supplied overrides, then validate.
 * Reads immutable defaults and may run before config/auth initialization.
 * Neither live store is changed, and no listener is created or file saved.
 * A requested invalid file is an error even if an override could fix its
 * values.
 *
 * Merge distinct CLI users with file users. Repeated names within the CLI input
 * or between the file and CLI are errors, even if the passwords match. Output
 * users are owned copies sorted by username. An empty CLI user list preserves
 * the file's users.
 *
 * Initialize out to {0} before first use. Success frees/replaces its old
 * content; any failure preserves it. Free the resulting candidate with
 * config_file_free. error is optional; its meaningful member is selected by
 * the returned startup status. Startup must finish this operation successfully
 * before publishing the candidate or creating listeners.
 *
 * This is the configuration side of the CLI handoff: the parser owns argument
 * syntax, flag names, and presence tracking. File I/O is blocking, so run this
 * before the selector loop or with owned input/output on a worker.
 */
config_startup_status config_startup_build(
  const config_startup_options *options,
  config_file_data *out,
  config_startup_error *error
);

/**
 * Build and validate all startup sources, then apply owned settings/users to
 * the live stores. Returned errors preserve both existing stores.
 * No test/default credentials are added. Allocation failures follow the
 * project's fatal allocation policy.
 *
 * The caller must first call config_init/auth_init and leave the auth store
 * empty. Call once at application startup, before config_finish_startup or
 * creating listeners. The caller owns auth_shutdown cleanup on all paths.
 * After all listeners are ready, call config_finish_startup to lock endpoints.
 * This is initialization, not a runtime reload operation.
 */
config_startup_status config_startup_initialize(
  const config_startup_options *options,
  config_startup_error *error
);

/** Fixed descriptions without source values or credentials. */
const char *config_startup_status_message(config_startup_status status);

#endif
