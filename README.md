# BlackBox

A flight recorder for AI agent sessions. It records what an agent ran and which
files it touched, links every event with a hash chain so edits are detectable,
and checks the result against a policy you write down.

```console
$ blackbox run -t session.jsonl -- python agent_step.py
$ blackbox verify session.jsonl
valid: 4 events, complete, signatures not verified
$ blackbox check session.jsonl examples/policy.json
event 2: [deny_paths] config/.env matches '.env'
1 violation(s)
```

Agents now run commands, edit files and call APIs on their own. When something
goes wrong, there is usually no record you can trust and replay. BlackBox gives
you one, in an open format (`spec/TRACE_FORMAT.md`) any tool can read or write.

## Status

Version 0.1, early prototype. Python 3.10+, no dependencies.

What works today:

- `run` records a command: exit code, duration, output digests and tails, and
  every file created, modified or deleted under the watched directory.
- `run --deep` (Linux, needs `strace`) also records every program the command
  starts, every file it opens for writing or deletes, anywhere on the system,
  and every IPv4/IPv6 connection attempt, including things that were created and
  removed again before the run ended.
- `hook` plugs into Claude Code's hooks: it records each tool call and, with a
  policy, blocks the ones that break it before they run. `hook-config` prints
  the settings to install it. See `docs/integrations.md` for Claude Code, Codex,
  Gemini CLI, Aider and any other command-line agent.
- Interactive agents keep their terminal: output capture turns itself off when stdout is a TTY.
- `start`, `event` and `end` build a session by hand, with custom events such as network calls.
- `verify` checks the hash chain and, with `BLACKBOX_KEY`, HMAC signatures.
- `check` evaluates a trace against a JSON policy.
- `replay` prints the timeline; `report` writes a Markdown report.

What it does not do yet (be aware before relying on it):

- Enforcement exists only for Claude Code hooks (blocking before a tool runs).
  The wrapper and `--deep` observe and report afterwards.
- The Claude Code hooks were verified in one live session (Claude Code 2.1.332):
  allowed calls went through, a blocked `rm -rf` and a write outside `write_roots`
  were stopped and recorded, and the disk matched the trace. The wrapper has not
  been run against live Codex, Gemini CLI or Aider sessions.
- Without `--deep`, file changes come from comparing directory snapshots, so
  anything created and removed in between is not seen.
- `--deep` relies on `strace`: it needs ptrace permission (blocked in some
  containers and sandboxes), slows the command down, captures at most 5000
  events per run, skips paths relative to a directory descriptor, and reports
  connections by IP address, not host name. A process that evades ptrace is not seen.
- `.git`, `node_modules`, `.venv` and `__pycache__` are not watched.
- Signing uses a shared secret (HMAC). Public-key signatures are not implemented.
- Records cannot prove what was cut off the end of a trace; they can only show
  that it is incomplete. See the limits in the spec.

## Usage

```console
$ python -m blackbox run -t session.jsonl -d ./project -- ./agent.sh
$ python -m blackbox run --deep -t session.jsonl -- ./agent.sh
$ BLACKBOX_KEY=secret python -m blackbox run -t signed.jsonl -- ./agent.sh
$ BLACKBOX_KEY=secret python -m blackbox verify signed.jsonl
$ python -m blackbox report session.jsonl -p examples/policy.json -o report.md
```

`run` records one command and closes the trace. To record a longer session that
includes events BlackBox cannot observe itself, such as network calls, open and
close it by hand:

```console
$ python -m blackbox start session.jsonl --note "nightly agent"
$ python -m blackbox event session.jsonl net '{"host": "api.example.com"}'
$ python -m blackbox end session.jsonl
```

Exit codes: `run` returns the command's own exit code; `verify` returns 1 for an
invalid trace; `check` returns 1 when a policy is violated; 2 means bad input.

### Policy

```json
{
  "deny_commands": ["^rm -rf", "curl .*\\| *sh"],
  "write_roots": ["src", "tests"],
  "deny_paths": [".env", "*.pem"],
  "allow_hosts": ["api.example.com"]
}
```

Every key is optional. `deny_commands` are regular expressions matched against
the command line; `write_roots` limits where files may change; `deny_paths` are
glob patterns; `allow_hosts` limits `net` events. Rules apply to `--deep` events
too: `deny_commands` to every program started, `write_roots` and `deny_paths` to
every file written or deleted (paths inside the watched directory are relative,
anything else is absolute, so `write_roots: ["src"]` flags a write to `~/.ssh`).
With `--deep`, `allow_hosts` must list IP addresses.

## Develop

```console
$ python -m unittest discover -s tests
```

## Roadmap

1. Capture without strace overhead (eBPF) and DNS-aware host names.
2. Enforcement mode that blocks actions instead of reporting them afterwards.
3. Public-key signatures and trace timestamping.
4. A browser viewer for traces and adapters for common agent frameworks.

Contributions to the trace format are welcome; it is the part that matters most.

## License

MIT
