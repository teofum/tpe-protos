# Access log

Binary, append-only log of session events. Written by the server through
`access_log`, read through `log_reader` and `log_query`.

## File layout

Every slot is `LOG_RECORD_SIZE` (1024) bytes, so record `i` starts at byte
`(i + 1) * 1024`.

| Slot | Content |
|------|---------|
| 0 | File header: magic `SOCKSLOG`, format version, record size; rest zeroed |
| 1.. | Records, oldest first |

A file whose header does not match is never modified. A trailing partial
record is truncated when the server opens the file and ignored by readers.
Integers and ports are stored in host byte order; IP addresses are stored as
the socket API returns them, in network byte order.

## Record

Common header, then a body selected by `type`:

| Field | Size | Meaning |
|-------|------|---------|
| `type` | 1 | `AUTH` 1, `CONNECT` 2, `CLOSE` 3, `ADMIN` 4, `POP3_CRED` 5 |
| `version` | 1 | Record format version |
| `flags` | 2 | Reserved |
| `run_id` | 4 | Server run; previous run + 1 on every start |
| `session_id` | 8 | Session number within the run |
| `timestamp_ms` | 8 | Wall clock in ms; never lower than the previous record |

A session is identified by `(run_id, session_id)`.

| Body | Fields |
|------|--------|
| `AUTH` | result, client endpoint, username |
| `CONNECT` | SOCKS status, client endpoint, username, target as requested (FQDN or IP, before resolution), connected address |
| `CLOSE` | reason, last state, client endpoint, username, target, bytes each way, duration |
| `POP3_CRED` | client endpoint, target POP3 server, sniffed username and password; one per login attempt |

## Close reason

One `CLOSE` per session, written when it is destroyed. First match wins:

| Case | Reason |
|------|--------|
| Server shutting down | `SERVER_SHUTDOWN` 12 |
| Killed from the admin protocol | `KILLED_BY_ADMIN` 11 |
| Deadline expired in handshake states | `HANDSHAKE_TIMEOUT` 4 |
| Deadline expired resolving or connecting | `CONNECT_TIMEOUT` 5 |
| Deadline expired in relay | `RELAY_IDLE_TIMEOUT` 6 |
| No acceptable auth method | `NO_ACCEPTABLE_AUTH_METHOD` 8 |
| Auth failed | `AUTH_FAILED` 9 |
| SOCKS reply with error status | `REQUEST_FAILED` 10 |
| Successful reply, then error | `IO_ERROR` 3 |
| Otherwise, first end cause seen | `CLIENT_CLOSED` 1, `REMOTE_CLOSED` 2, `PROTOCOL_ERROR` 7 |
| No end cause | `IO_ERROR` 3 |

`last state` is the state that was running when the session ended.

Enum values are stored on disk and never reordered. New types are added as new
union members without changing the record size.

## Writing

Records are buffered in memory (64) and written in one batch when the buffer
fills or once per selector loop. A failed batch is rolled back and retried.
SIGINT and SIGTERM flush pending records before exit.

## Reading

`log_reader_open` uses its own read-only descriptor and snapshots the number of
complete records, so it is safe from another thread and never sees records
written after it was opened.

`log_query_run` filters by time range `[from_ms, before_ms)`, type mask,
username, run and session. The start is found by binary search on timestamps;
the rest is a sequential scan. Results are paginated: pass `next_cursor` back
until `reached_end` is true.
