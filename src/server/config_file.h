#ifndef CONFIG_FILE_HEADER
#define CONFIG_FILE_HEADER

#include <server/config.h>

#define CONFIG_FILE_MAX_LINE_LENGTH 4096u
#define CONFIG_FILE_KEY_CAPACITY 64u

/** A validated candidate, independent of the live configuration/auth stores. */
typedef struct {
  server_config settings;
  auth_users_snapshot users;
} config_file_data;

typedef enum {
  CONFIG_FILE_SUCCESS,
  CONFIG_FILE_INVALID_ARGUMENT,
  CONFIG_FILE_IO_ERROR,
  CONFIG_FILE_LINE_TOO_LONG,
  CONFIG_FILE_SYNTAX_ERROR,
  CONFIG_FILE_UNKNOWN_KEY,
  CONFIG_FILE_DUPLICATE_KEY,
  CONFIG_FILE_INVALID_VALUE,
  CONFIG_FILE_DUPLICATE_USER,
} config_file_status;

typedef struct {
  // One-based file line; zero for argument, open, or close errors.
  usize line;
  // Setting name only, never the setting value or a user's credentials.
  char key[CONFIG_FILE_KEY_CAPACITY];
  int system_errno;
} config_file_error;

/**
 * Read key=value records, with spaces/tabs around keys and values, blank lines,
 * and full-line # comments. Keys match server_config field names; user records
 * repeat as user=username:password. Duplicate scalar keys/usernames are errors.
 * Values are unquoted; #, = and quotes are literal characters within values.
 * Supported escapes: \\, \:, \n, \r, \t, and \xHH (any nonzero byte). Escape a
 * username's colon and use \x20/\t for leading/trailing credential/path spaces.
 * Numbers are unsigned decimal digits; log_enabled is exactly true or false.
 * Both LF/CRLF and a final line without a newline are accepted. Embedded NULs
 * and physical lines longer than CONFIG_FILE_MAX_LINE_LENGTH are rejected.
 *
 * Omitted settings retain base values. Users contain only the file's records,
 * sorted by username; merging them with CLI users belongs to startup assembly.
 * base must be valid. Initialize out to {0} before its first use; a successful
 * read frees/replaces its old contents. On any error, out and both live stores
 * are unchanged. error is optional and cleared on success. File I/O is
 * blocking: use before the selector loop or on a worker with an independent
 * base copy.
 */
config_file_status config_load_file(
  const char *path,
  const server_config *base,
  config_file_data *out,
  config_file_error *error
);

/** Free owned users and clear the candidate. NULL/repeated calls are harmless.
 */
void config_file_free(config_file_data *data);

/** Fixed descriptions, containing no source-file values or credentials. */
const char *config_file_status_message(config_file_status status);

#endif
