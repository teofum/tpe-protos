# Server configuration

The server reads defaults, an optional configuration file, and command-line
overrides, and keeps validated settings and users in thread-owned live stores.

## Implementation status

Everything described in this document is implemented.

## Loading and precedence

At startup the server resolves configuration in this order:

1. Built-in defaults from `config.h`.
2. The `key=value` file passed with `-f`/`--config`, if any.
3. Explicit command-line flags (`-l`, `-L`, `-p`, `-P`, `-N`, `-u`).

Without `-f` there is no implicit configuration file lookup. An explicitly
supplied empty, missing, unreadable, or invalid file is an error. An invalid
file is rejected even if a later override would replace the invalid value.
Omitted settings keep the supplied base values.

Users from the file and from `-u` are merged by username. Distinct usernames
are retained; duplicate usernames within the file, within the CLI list, or
across the two sources are errors, even if the passwords match. Each `-u`
record uses the same syntax and escapes as a file `user` record.

## File format

Use one `key=value` record per physical line. Keys are case-sensitive and match
the field names in `config.h`; repeatable `user` records add credentials.

- Blank lines and lines whose first non-space/tab character is `#` are ignored.
- Spaces and tabs around keys and values are trimmed. For user records, they
  are also trimmed around the username, password, and role.
- Comments must occupy a whole line. A `#` after `=` is part of the value.
- Values are unquoted. Quote characters and additional `=` characters are
  literal parts of a value.
- Numbers use unsigned decimal digits, with no sign, unit suffix, or hexadecimal
  prefix. Booleans are exactly `true` or `false`.
- LF and CRLF line endings and a final line without a newline are accepted.
  The maximum physical line length is 4096 bytes, excluding its line ending.
- Unknown keys, duplicate scalar keys, duplicate decoded usernames, invalid
  escapes, embedded NUL bytes, and invalid values cause the entire load to fail.
  The candidate and live stores remain unchanged on error.
- Omitted settings keep the supplied base values. Omitting all `user` records
  creates no file users.

### Keys and defaults

| Key                         | Default      | Accepted values and meaning                                                                                                                       |
| --------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `socks_address`             | `127.0.0.1`  | Numeric IPv4 or IPv6 listening address.                                                                                                           |
| `socks_port`                | `1080`       | Listening port, 1–65535.                                                                                                                          |
| `admin_address`             | `127.0.0.1`  | Numeric IPv4 or IPv6 address for the admin listener.                                                                                              |
| `admin_port`                | `1081`       | Admin listening port, 1–65535.                                                                                                                    |
| `handshake_buffer_size`     | `512`        | Bytes per handshake input/output buffer, 512–65536.                                                                                               |
| `relay_buffer_size`         | `8192`       | Bytes per relay direction, 512–65536; allocated on demand when relay starts.                                                                       |
| `handshake_timeout_seconds` | `30`         | Seconds per SOCKS greeting, authentication, request and reply phase, and for the admin handshake, 1–3600. See [Timeouts](#timeouts).              |
| `connect_timeout_seconds`   | `30`         | Seconds for DNS resolution and for each outbound connection attempt, 1–3600.                                                                      |
| `relay_timeout_seconds`     | `120`        | Seconds of SOCKS relay inactivity, restarted on I/O progress in either direction, 1–3600.                                                         |
| `log_enabled`               | `true`       | `true` or `false`. See [access_log.md](access_log.md).                                                                                            |
| `log_path`                  | `access.log` | Nonempty path of at most 255 decoded bytes, even when logging is disabled.                                                                        |
| `user`                      | None         | Repeatable `username:password[:role]` record. Each credential must contain 1–255 decoded bytes. `role` is `USER` (default), `MONITOR` or `ADMIN`. |

Use plain IPv4 or unbracketed IPv6 literals, for example `127.0.0.1` or `::1`.
Address validation uses `inet_pton()` and performs no hostname lookup. Relative
file paths are resolved against the process's current working directory.
`log_path` is stored as supplied; validation does not open the path or create
directories.

Credential dissectors (currently POP3) are enabled by default and can only be
disabled with `-N`/`--no-dissectors`. That flag is startup-only and has no file
key or runtime admin setting.

### Escaping and users

A user record contains one or two unescaped colons:
`username:password[:role]`. The first separates the username from the password;
the second separates the password from the role. A record with no colon, or with
more than two unescaped colons, is a syntax error. Because a colon inside a
password would be parsed as a separator, **all passwords containing a colon must
escape it as `\:`**. Escape a colon inside a username the same way. Usernames are
case-sensitive. The `-u`/`--user` option accepts exactly this record syntax and
its escapes.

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

```conf
user=alice:replace-this-password
user=ops\:east:pass\:with\\backslashes:MONITOR
user=\x20service\x20:\x20secret\x20:ADMIN
user=bob:regular-password
log_path=logs/proxy\x20access.log
```

The second username is `ops:east`; its password contains a colon and a literal
backslash, and its role is `MONITOR`. The third username and password each begin
and end with a space, and its role is `ADMIN`. The fourth record omits the role
and uses `USER`. These are examples, not built-in accounts.

### Roles

Roles are ordered by increasing access level and stored as the admin protocol's
`ROLE` field values:

| Role name | Value  | Access                                                                                      |
| --------- | ------ | ------------------------------------------------------------------------------------------- |
| `USER`    | `0x00` | SOCKS5 user/password authentication only. Default when a record omits the role.             |
| `MONITOR` | `0x01` | SOCKS5 plus read-only admin requests whose access level is `MONITOR`.                       |
| `ADMIN`   | `0x02` | SOCKS5 plus every admin request.                                                            |

Role names are case-sensitive. The SOCKS5 server ignores the role: every user,
including `USER`, can authenticate. Admin requests check the user's current
role with `auth_authenticate()` and each method's minimum role.

## Startup API

The startup API is declared in
[config_startup.h](../src/server/config_startup.h). The server calls
`parse_args()` to populate `config_startup_options`, initializes the stores with
`config_init()` and `auth_init()`, then calls
`config_startup_initialize(&options, &error)`. That builds the candidate,
validates it, and populates both live stores with owned copies. Initialization
adds no default or test credentials.

`config_startup_build()` performs the same resolution without publishing the
result or touching live stores. Its output is an owned `config_file_data`
candidate released with `config_file_free()`. `config_load_file()` is the
lower-level loader for a file and a valid base snapshot; its output follows the
same ownership rules.

After all listeners start, `config_finish_startup()` locks their endpoints.
Callers must call `auth_shutdown()` on startup failure or during cleanup after
closing listeners and sessions.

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
whole candidate is validated before replacement; a rejected update leaves the
live settings unchanged. The admin protocol exposes one-key GET CONFIG and SET
CONFIG operations plus GET CONFIG BATCH and atomic SET CONFIG BATCH operations;
see [proto_admin.txt](proto_admin.txt).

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
initialize and shut down the auth store separately.

Editing the file does not reload it. Runtime changes are in memory and are not
saved automatically.

## Explicit saving

Capture and save are separate operations declared in
[config_file.h](../src/server/config_file.h):

1. Call `config_file_capture()` on the server thread to copy effective settings
   and the current users.
2. Pass the owned snapshot to `config_save_file(path, &snapshot, &error)`.
3. Release the snapshot with `config_file_free()` after saving completes,
   including when saving fails.

Saving writes the captured settings and users, including any CLI overrides or
runtime changes present at capture time. It writes all scalar keys and the
existing user array directly, escaping values for the loader. User records are
written as `username:password:role`; colons in usernames and passwords are
always escaped and the role name is written explicitly. Original comments and
layout are not preserved. Passwords are stored as plaintext; escaping is
reversible.

The saver checks arguments and server settings before creating a temporary file
in the target directory. It writes the file with owner read/write permissions
(`0600`), flushes and syncs it, closes it, then atomically renames it over the
destination. A returned failure leaves the destination unchanged; the saver
attempts to remove any temporary file it created. The parent directory must
already exist. Replacing a symlink replaces the link itself, not its target.

Explicit saving is available through this C API only; there is no admin
protocol SAVE command.
