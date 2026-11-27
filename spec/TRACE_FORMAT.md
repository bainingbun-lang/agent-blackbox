# BlackBox trace format, version 1

A trace is a UTF-8 text file in [JSON Lines](https://jsonlines.org/): one JSON
object per line, one line per event, in the order the events happened. The
format is deliberately small so that other agents, runtimes and languages can
write and verify it without using this project's code.

## Event envelope

| Field  | Type    | Meaning |
|--------|---------|---------|
| `v`    | integer | Format version. Always `1` here. |
| `seq`  | integer | Position in the trace, starting at `0`, no gaps. |
| `ts`   | string  | UTC time, ISO 8601 with microseconds. |
| `type` | string  | Event type (see below). Unknown types must be preserved. |
| `data` | object  | Type-specific payload. |
| `prev` | string  | `hash` of the previous event; 64 zeros for `seq` 0. |
| `hash` | string  | Hex SHA-256 of the canonical JSON of the event without `hash` and `sig`. |
| `sig`  | string  | Optional. Hex HMAC-SHA256 of the `hash` string, keyed with a shared secret. |

**Canonical JSON** means: keys sorted, separators `,` and `:` with no spaces,
non-ASCII characters left as UTF-8 (not `\u` escaped), encoded as UTF-8.

## Event types

| Type            | `data` fields |
|-----------------|---------------|
| `session_start` | `argv` (list), `cwd`, `platform`, `signed` (bool) |
| `command`       | `argv`, `exit_code`, `duration_ms`, `stdout` and `stderr` as `{bytes, sha256, tail}` (or `{captured: false}` when the terminal was left untouched); or `error` if it could not start |
| `file_change`   | `path` (relative, `/` separated), `change` (`created`, `modified`, `deleted`), `sha256` or `null` |
| `exec`          | `path`, `argv`, `pid`, `at_ms` (ms since the command started). A program was started. Only with `--deep`. |
| `fs_write`      | `path`, `pid`, `at_ms`. A file was opened for writing or created, or received a rename. Paths inside the working directory are relative, others absolute. Only with `--deep`. |
| `fs_delete`     | `path`, `pid`, `at_ms`. A file or directory was unlinked or renamed away. Only with `--deep`. |
| `net`           | `host`, optional `port`, `family`, `method`, `result`. From `--deep` (a connection attempt: `result` is `ok` or an errno name) or written by the agent through `blackbox event`. |
| `tool_call`     | `phase` (`pre`/`post`), `tool`, `agent`, optional `session`, `command`, `command_sha256`, `path`, `writes`, `host`, `blocked`, `violations`, `response_bytes`, `response_sha256`. One agent tool call, from hooks. Long strings are clipped; hashes cover the full value. |
| `capture_warning`   | `message`. Capture was requested but produced nothing. |
| `capture_truncated` | `dropped`, `limit`. The per-run event cap was reached. |
| `session_end`   | `exit_code`, `file_changes` (count) |

Producers may add their own types and fields. Verifiers must not reject them.

## Verification

For every event, in order:

1. `seq` equals its index.
2. `prev` equals the previous event's `hash`.
3. Recomputing the hash from the event body gives `hash`.
4. If a key is available, `sig` is present and equals the HMAC of `hash`.

A trace is **complete** when its last event is `session_end`.

## What this does and does not prove

- Editing, reordering, inserting or deleting an event in the middle breaks the chain.
- Without a key, someone who rewrites the whole file can recompute a consistent
  chain. Signing with a key held outside the agent's reach closes that gap.
- Cutting events off the end leaves a valid chain. The missing `session_end`
  marks the trace as incomplete; it cannot prove what was removed.
- A shared-secret HMAC proves the trace was produced by someone holding the key,
  not by whom. Public-key signatures are planned for a later version.
