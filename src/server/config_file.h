#ifndef CONFIG_FILE_HEADER
#define CONFIG_FILE_HEADER

#include <server/auth_store.h>
#include <server/config.h>

#define CONFIG_FILE_MAX_LINE_LENGTH 4096u
#define CONFIG_FILE_KEY_CAPACITY 64u
// Enough for every canonical role name; longer fields are invalid.
#define CONFIG_FILE_ROLE_CAPACITY 16u

/** A validated candidate, independent of the live configuration/auth stores. */
// TODO: Consider separating user persistence from server configuration.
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
  // One-based input line; zero for argument, open, close, and save errors.
  usize line;
  // Setting name only, never the setting value or a user's credentials.
  char key[CONFIG_FILE_KEY_CAPACITY];
  int system_errno;
} config_file_error;

/**
 * Parse a single user record using the file's user syntax:
 * username:password[:role]. Exactly one or two unescaped colons are required;
 * further ones are a syntax error. A colon inside a credential must be escaped
 * as \:. Roles are USER (the default), MONITOR or ADMIN. Spaces and tabs around
 * the username, password and role are trimmed. The escapes are those of file
 * values: \\, \:, \n, \r, \t and \xHH (any nonzero byte).
 *
 * On success, writes a complete auth_user (credentials and role) to out.
 * Returns CONFIG_FILE_SYNTAX_ERROR or CONFIG_FILE_INVALID_VALUE on failure, in
 * which case out is unchanged.
 *
 * text must be a writable, NUL-terminated record: the separators are replaced
 * by NUL bytes while parsing. The caller may release it afterwards.
 */
config_file_status config_user_parse(char *text, auth_user *out);

/**
 * Read key=value records, with spaces/tabs around keys and values, blank lines,
 * and full-line # comments. Keys match server_config field names; user records
 * repeat as user=username:password[:role]. Record separators are unescaped
 * colons: one or two are required, further ones are a syntax error. Escape a
 * colon inside a username or password. Roles are USER (the default), MONITOR or
 * ADMIN. Duplicate scalar keys/usernames are errors.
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

/** Capture effective settings and owned users on the server thread. Requires
 * config_init/auth_init; release with config_file_free. No file I/O is done.
 * Subsequent runtime changes do not change this snapshot.
 */
config_file_data config_file_capture();

/**
 * Explicitly save exactly the provided snapshot, without changing it or either
 * live store. Settings are validated before creating a file. The caller must
 * provide valid, unique users sorted by username, as returned by
 * config_file_capture or config_load_file. The saver relies on these guarantees
 * and writes users directly in snapshot order using the loader's escapes.
 *
 * A temporary file in the destination directory is created with mode 0600,
 * written, flushed, synced, and closed before rename replaces the destination.
 * Errors preserve the destination and remove the temporary file. Replacing a
 * symlink replaces the link itself; its referent is not written.
 *
 * This performs blocking I/O. A worker may save an independently captured
 * snapshot that remains alive and unchanged for the entire call. Later runtime
 * updates require another explicit capture/save. error is optional.
 */
config_file_status config_save_file(
  const char *path,
  const config_file_data *data,
  config_file_error *error
);

/** Free owned users and clear the candidate. NULL/repeated calls are harmless.
 */
void config_file_free(config_file_data *data);

/** Fixed descriptions, containing no source-file values or credentials. */
const char *config_file_status_message(config_file_status status);

#endif
