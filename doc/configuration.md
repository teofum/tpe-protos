# Server configuration

The configuration module provides validated server settings, file loading and
saving, and live settings used for session buffer allocation. The auth store
manages users and credentials.
[server.conf.example](../server.conf.example) lists every default setting. It
does not enable any users; its example user records are comments.

## Current integration status

The C APIs described below are implemented. `main.c` initializes configuration
and auth explicitly, then calls `config_startup_initialize(&options, &error)`,
but currently creates `options` with `{0}`. That means no file path, no explicit
overrides, and no users from the command line: the executable starts with
defaults and an empty user store.
It does not automatically look for `server.conf` or the sample file.

The CLI parser integration will provide the file path, explicitly supplied
flags, and users before that call. No configuration-file flag is connected in
this branch yet. The examples below demonstrate the C API and file format.

This branch has no admin listener/protocol or access
logger. The administration client is a stub. The relay buffer helper is
implemented, but no relay state calls it yet.

The SOCKS server also has an incomplete state table in
[socks.c](../src/server/socks.c). `stm_init()` checks every table entry and
currently aborts session creation when a client is accepted. Listener and
individual handler tests pass, but the complete proxy flow requires those
states to be integrated. The configuration API examples can run independently
of the listener and state machine.

## File format

Use one `key=value` record per physical line. Keys are case-sensitive. Scalar
keys match the field names in [config.h](../src/server/config.h); repeatable
`user` records add credentials.

- Blank lines and lines whose first non-space/tab character is `#` are ignored.
- Spaces and tabs around keys and values are trimmed. For user records, they
  are also trimmed around the username, password and role.
- Comments must occupy a whole line. A `#` after `=` is part of the value.
- Values are unquoted. Quote characters and additional `=` characters are
  literal parts of a value.
- Numbers use unsigned decimal digits, with no sign, unit suffix, or hexadecimal
  prefix. Booleans are exactly `true` or `false`.
- LF and CRLF line endings and a final line without a newline are accepted.
  The maximum physical line length is 4096 bytes, excluding its line ending.
- Unknown keys, duplicate scalar keys, duplicate decoded usernames, invalid
  escapes, embedded NUL bytes, and invalid values cause the entire load to fail.
  The output candidate and live stores remain unchanged on error.
- Omitted settings keep the supplied base values. At startup, the base is the
  built-in defaults. Omitting all `user` records creates no file users.

### Keys and defaults

| Key                         | Default      | Accepted values and meaning                                                                                                                       |
| --------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `socks_address`             | `127.0.0.1`  | Numeric IPv4 or IPv6 listening address.                                                                                                           |
| `socks_port`                | `1080`       | Listening port, 1–65535.                                                                                                                          |
| `admin_address`             | `127.0.0.1`  | Numeric IPv4 or IPv6 address for the admin listener.                                                                                              |
| `admin_port`                | `1081`       | Admin listening port, 1–65535.                                                                                                                    |
| `handshake_buffer_size`     | `512`        | Bytes per handshake input/output buffer, 512–65536.                                                                                               |
| `relay_buffer_size`         | `8192`       | Bytes per relay direction, 512–65536; allocated on demand by the relay helper.                                                                    |
| `handshake_timeout_seconds` | `30`         | Seconds per SOCKS greeting, authentication, request and reply phase, and for the admin handshake, 1–3600. See [Timeouts](#timeouts).              |
| `connect_timeout_seconds`   | `30`         | Seconds for DNS resolution and for each outbound connection attempt, 1–3600.                                                                      |
| `relay_timeout_seconds`     | `120`        | Seconds of SOCKS relay inactivity, restarted on I/O progress in either direction, 1–3600.                                                         |
| `log_enabled`               | `true`       | `true` or `false`. See [access_log.md](access_log.md).                                                                                            |
| `log_path`                  | `access.log` | Nonempty path of at most 255 decoded bytes, even when logging is disabled.                                                                        |
| `user`                      | None         | Repeatable `username:password[:role]` record. Each credential must contain 1–255 decoded bytes. `role` is `USER` (default), `MONITOR` or `ADMIN`. |

Use plain IPv4 or unbracketed IPv6 literals, for example `127.0.0.1` or `::1`.
Address validation uses the platform's `inet_pton()`; it performs no hostname
lookup. Relative file paths passed to the load/save API are resolved against
the process's current working directory. `log_path` is stored as supplied;
validation does not open the path or create directories.

### Escaping and users

A user record contains one or two unescaped colons:
`username:password[:role]`. The first separates the username from the password;
the second separates the password from the role. A record with no colon, or with
more than two unescaped colons, is a syntax error. Because a colon inside a
password would be parsed as a separator, **all passwords containing a colon must
escape it as `\:`**. Escape a colon inside a username the same way. Usernames are
case-sensitive. The `-u`/`--user` command-line option accepts exactly this record
syntax and escapes (quote or otherwise protect the backslashes from the shell).
These escapes are supported in values, both credentials, and the role:

| File text | Decoded byte                                          |
| --------- | ----------------------------------------------------- |
| `\\`      | Backslash                                             |
| `\:`      | Colon                                                 |
| `\n`      | Line feed                                             |
| `\r`      | Carriage return                                       |
| `\t`      | Tab                                                   |
| `\xHH`    | One nonzero byte, with exactly two hexadecimal digits |

To preserve leading or trailing spaces, write them as `\x20`; use `\t` for
tabs. `\x00` is rejected. Limits count decoded bytes, not characters, so a
multibyte character consumes more than one byte.

For example:

```conf
user=alice:replace-this-password
user=ops\:east:pass\:with\\backslashes:MONITOR
user=\x20service\x20:\x20secret\x20:ADMIN
user=bob:regular-password
log_path=logs/proxy\x20access.log
```

The second username is `ops:east`; its password contains a colon (escaped as
`\:`) and a literal backslash, and its role is `MONITOR`. The third username and
password each begin and end with a space, and its role is `ADMIN`. The fourth
record omits the role and therefore uses `USER`. The path contains an interior
space. These records are examples, not built-in accounts.

### Roles

Roles are ordered by increasing access level and stored as the admin protocol's
`ROLE` field values:

| Role name | Value  | Access                                                                                      |
| --------- | ------ | ------------------------------------------------------------------------------------------- |
| `USER`    | `0x00` | SOCKS5 user/password authentication only. This is the default when a record omits the role. |
| `MONITOR` | `0x01` | SOCKS5 plus read-only admin requests whose access level is `MONITOR`.                       |
| `ADMIN`   | `0x02` | SOCKS5 plus every admin request.                                                            |

Role names are case-sensitive. The SOCKS5 server ignores the role: every user,
including `USER`, can authenticate. The admin server, when implemented, will use
`auth_authenticate()` with the minimum role required by each request.

## Startup API and precedence

The startup API is a set of C functions declared in
[config_startup.h](../src/server/config_startup.h). Its main entry point is
`config_startup_initialize(&options, &error)`.

It builds the startup configuration in this order:

1. Start with built-in defaults.
2. Load the file if `options.file_path` is non-NULL.
3. Apply overrides whose bits are set in `options.overrides.fields`.
4. Validate the candidate and populate the initialized configuration/auth stores
   with owned copies of its settings and users.

A NULL file path means no file. An explicitly supplied empty, missing, unreadable,
or invalid file is an error. An invalid file is rejected even if a later override
could replace its invalid value. Returned startup errors leave both live stores
unchanged. Initialization adds no default/test credentials.

Only explicitly supplied CLI flags should set override bits. Parser defaults
must remain unmarked, including when they differ from the defaults in this
module. Conversely, an explicit flag equal to a built-in default still needs
its bit set: if a file says port `2080` and an explicit override says `1080`,
the result must be `1080`.

Users are merged by username. Distinct file/CLI usernames are retained.
Duplicate usernames within the file, within the CLI list, or between the file
and CLI are errors, even if the passwords match. Duplicates involving the CLI
return `CONFIG_STARTUP_DUPLICATE_USER` with the one-based CLI user index. An
empty CLI user list preserves the file's users.

For example, inside the startup function after including
`<server/config_startup.h>`:

```c
config_startup_options options = {
  .file_path = "server.conf.example",
  .overrides = {
    .fields = CONFIG_OVERRIDE_SOCKS_PORT,
    .values.socks_port = 2080,
  },
};
config_init();
auth_init();
config_startup_error error;
config_startup_status status = config_startup_initialize(&options, &error);
if (status != CONFIG_STARTUP_SUCCESS) {
  auth_shutdown();
  return 1;
}
```

This loads the sample through the API and overrides only its SOCKS port. All
unmarked fields in `overrides.values` are ignored. To supply users, populate
`overrides.users` with an `auth_user` array and set `overrides.user_count`;
keep that array alive until the call returns. Each element holds the username
plus a `user_data` value with the password and an `auth_role`. The initializer
copies it into the live auth store.

Initialize the stores explicitly with `config_init()` and `auth_init()` before
calling the initializer. Call it once, with an empty auth store, before creating
listeners or running the selector loop. Let it register the startup users.
After all listeners start, call `config_finish_startup()` to lock their
endpoints. The caller must call `auth_shutdown()` on startup failure or, after
closing listeners and sessions, during application cleanup.

`config_startup_build()` performs the same resolution without publishing the
result or initializing live stores. Its output is an owned `config_file_data`
candidate: initialize it to `{0}` before first use and release it with
`config_file_free()`. `config_load_file()` is the lower-level loader for a
file and a valid base settings snapshot; its output follows the same ownership
rules.

File I/O is blocking. Startup loading belongs before the selector loop; it
should not block a running selector. `config_startup_error` is a union selected
by the returned startup status: file errors use `error.file.status` and
`error.file.details`, invalid overrides use `error.override_status`, and invalid
or duplicate CLI users use `error.user_index`. File details include the line/key
and system error where available. Success and invalid arguments have no error
payload.

## Timeouts

Each session keeps one absolute deadline on the monotonic clock. The main loop
calls `socks_check_timeouts()` and `admin_check_timeouts()` after every
`selector_select()`. The select timeout is 1 second, so an expired deadline is
handled at most about one second late.

| SOCKS phase                           | Deadline                                                                                   | On expiry                                              |
| ------------------------------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------ |
| Greeting and method reply             | `handshake_timeout_seconds`, from accept                                                   | Close                                                  |
| Authentication and its reply          | `handshake_timeout_seconds`                                                                | Close                                                  |
| Request                               | `handshake_timeout_seconds`                                                                | Close                                                  |
| DNS resolution (domain name requests) | `connect_timeout_seconds`, separate from the connection attempts                           | Reply `0x06` (TTL expired), then close                 |
| Each connection attempt               | `connect_timeout_seconds` per address                                                      | Try the next address; after the last one, reply `0x06` |
| Reply                                 | `handshake_timeout_seconds`                                                                | Close                                                  |
| Relay                                 | `relay_timeout_seconds`, restarted whenever bytes are received or sent in either direction | Close both sockets                                     |

| Admin phase                | Deadline                                                                  | On expiry |
| -------------------------- | ------------------------------------------------------------------------- | --------- |
| Handshake and its response | `handshake_timeout_seconds`, from accept                                  | Close     |
| Requests and responses     | None: an authenticated client may stay connected without sending anything | —         |

A timed-out DNS lookup cannot be cancelled: its worker thread finishes in the
background, owns its result and frees it. Shutdown waits for these workers.

## Runtime changes

The live stores belong to the server thread. Use `config_get()` to obtain an
owned copy, change fields on that copy, and pass it to `config_update()`. The
whole candidate is validated before replacement. A rejected update leaves the
live settings unchanged. The admin protocol exposes one-key GET CONFIG and SET
CONFIG operations, plus GET CONFIG BATCH and atomic SET CONFIG BATCH
operations; see [proto_admin.txt](proto_admin.txt).

| Setting                          | Runtime behavior                                                                                                                                                                                  |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Listening addresses and ports    | After `config_finish_startup()`, changing either endpoint returns `CONFIG_STARTUP_ONLY`. Restart with the desired startup settings.                                                               |
| Handshake and relay buffer sizes | Allocations use the current global settings. Existing buffers keep their size and queued data. Relay buffers allocated after an update use the new size, including for sessions accepted earlier. |
| Timeout settings                 | Read when a deadline is armed. Deadlines already armed keep their expiry; the next phase or relay progress uses the new value.                                                                    |
| Log settings                     | Stored immediately. The access logger reads current settings on every append and reopens the file when the path changes.                                                                          |
| Users, passwords and roles       | Add, update, and delete through the shared auth store. Changes affect subsequent authentication checks; already authenticated sessions remain connected.                                          |

Manage users directly through [auth_store.h](../src/server/auth_store.h):
`auth_add_user()`, `auth_update_password()`, `auth_update_role()`, and
`auth_delete_user()` return an `auth_result` that callers must check.
`auth_get_users()` returns an owned, sorted snapshot; release it with
`auth_free_users_snapshot()`. These operations remain available after
`config_finish_startup()`. `config_init()` only resets server settings;
initialize and shut down the auth store separately. Neither store automatically
saves changes to disk.

Editing the file does not automatically reload it. Runtime changes do not save
automatically either. Use the runtime APIs for changes and an explicit save
for persistence. `config_startup_initialize()` is startup-only and is not a
runtime reload operation.

## Explicit saving

Capture and save are separate operations declared in
[config_file.h](../src/server/config_file.h):

1. Call `config_file_capture()` on the server thread to copy effective settings
   and the current users.
2. Pass the owned snapshot to `config_save_file(path, &snapshot, &error)`.
3. Release the snapshot with `config_file_free()` after saving completes,
   including when saving fails.

For a call made outside the running selector loop, after successful startup:

```c
config_file_data snapshot = config_file_capture();
config_file_error save_error;
config_file_status save_status =
  config_save_file("server.conf", &snapshot, &save_error);
config_file_free(&snapshot);
if (save_status != CONFIG_FILE_SUCCESS) {
  return 1;
}
```

A future admin SAVE operation should capture on the server thread, then perform
the blocking save on an I/O worker. Keep its destination path and snapshot
alive and unchanged until completion. Return the completion/error to the admin
client. A later live update is not part of an earlier captured snapshot.

Saving writes the captured settings and users, including any CLI overrides or
runtime changes present at capture time. It writes all scalar keys and the
existing user array directly, escaping values for the loader. User records are
written as `username:password:role`; colons in usernames and passwords are
always escaped and the role name is written explicitly. Users must already be
valid, unique, and sorted by username with a valid role, as they are in captured
and loaded snapshots. The saver relies on those guarantees and leaves the
snapshot unchanged. Original comments and layout are not preserved. Passwords
are stored as plaintext; escaping is reversible.

The saver checks arguments and server settings before creating a temporary file
in the target directory. It writes the file with owner read/write permissions
(`0600`), flushes and syncs it, closes it, then atomically renames it over the
destination. A returned failure leaves the destination unchanged; the saver
attempts to remove any temporary file it created. The parent directory must
already exist.
Replacing a symlink replaces the link itself, not its target.

SAVE is an integration contract for the future admin protocol; it is not a
network command implemented by this module yet.

## Next steps

<<<<<<< HEAD

1. **Remaining admin integration.** Connect user commands and an explicit SAVE
   command to the existing APIs. Report save completion after the worker
   finishes.
2. **Timeout integration.** Read current timeout settings when arming timers
   for new connection and relay phases.
   \=======
3. **CLI integration — deferred.** Connect the argument parser to the startup
   options. Track which flags were explicitly supplied, provide the configuration
   file path and users before `config_startup_initialize()`, and leave parser
   defaults unmarked. Add tests for the real parser-to-startup path, including
   explicit default-valued flags.
4. **Admin integration.** Connect configuration and user commands to the existing
   APIs and an explicit SAVE command. Start the admin listener using the
   configured endpoint before locking endpoints, keep live store access on the
   server thread, and report save completion after the worker finishes.
5. **Consumer integration.** Timeouts read current settings when arming a deadline
   (see [Timeouts](#timeouts)). Call `socks_session_init_relay_buffers()` before
   using either relay direction when the relay state is integrated.

> > > > > > > master
