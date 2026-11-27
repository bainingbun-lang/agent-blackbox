# BlackBox

[Español](README.es.md)

A small tool that records what an AI coding agent does on your machine and lets
you check afterwards that the record wasn't touched. It can also block Claude
Code from doing things your policy forbids.

```console
$ blackbox run --deep -t session.jsonl -- python agent.py
$ blackbox verify session.jsonl
valid: 13 events, complete, signatures not verified
$ blackbox check session.jsonl examples/policy.json
event 4: [write_roots] /root/.bb_demo_leak is outside ['src', 'tests']
event 7: [deny_commands] 'rm -rf build' matches '^rm -rf'
2 violation(s)
```

I wrote it because agents now run commands and edit files by themselves, and
when something goes wrong there is usually nothing you can trust to look at.
Each event in a BlackBox trace carries the hash of the one before it, so editing
or deleting something in the middle breaks the chain and `verify` says so.

## What has actually been tested

**Claude Code is the only agent this has been properly tested with.**

- Claude Code (2.1.332), through hooks, in a live session: allowed calls went
  through, a `rm -rf` and a write outside the allowed folder were blocked before
  they ran, the agent was told why, and the files on disk matched the trace.
  That was one short session, so treat it as "works", not "battle-tested".
- Codex (0.172.0, on Android/Termux): run once through `blackbox run --deep` in
  its read-only mode. BlackBox recorded the whole session and the trace verified.
  Nothing was blocked, and I haven't tried Codex with write access.
- Gemini CLI, Aider and anything else: untested. The wrapper should work with any
  command-line program, but I haven't run it with them.

Blocking only exists for Claude Code. Everywhere else BlackBox records and
reports afterwards.

## How it works

Python 3.10 or newer, no dependencies.

- `run` runs a command and records its exit code, duration, a hash and the tail
  of its output, and which files under the working directory were created,
  changed or deleted.
- `run --deep` also records, through `strace` (Linux), every program the command
  starts, every file it writes or deletes anywhere on the system, and every
  IPv4/IPv6 connection attempt. This catches things a before/after comparison
  misses, such as a file created and removed within the same run.
- `hook` is for Claude Code's hooks. It records every tool call and, if you pass
  a policy, blocks the ones that break it. `hook-config` prints the settings.
- `start`, `event`, `end` build a session by hand, for events BlackBox can't see
  on its own.
- `verify`, `check`, `replay` and `report` read a trace back.

The trace format is plain JSON Lines and is written down in
`spec/TRACE_FORMAT.md`, so other tools can read or write it.

## Usage

```console
$ python -m blackbox run -t session.jsonl -d ./project -- ./agent.sh
$ python -m blackbox run --deep -t session.jsonl -- ./agent.sh
$ BLACKBOX_KEY=secret python -m blackbox run -t signed.jsonl -- ./agent.sh
$ BLACKBOX_KEY=secret python -m blackbox verify signed.jsonl
$ python -m blackbox report session.jsonl -p examples/policy.json -o report.md
```

When stdout is a terminal, `run` doesn't capture output, so interactive agents
keep working. `--capture` and `--no-capture` override that.

`run` records one command and closes the trace. For a longer session, open and
close it yourself:

```console
$ python -m blackbox start session.jsonl --note "nightly agent"
$ python -m blackbox event session.jsonl net '{"host": "api.example.com"}'
$ python -m blackbox end session.jsonl
```

Exit codes: `run` returns the command's own code, `verify` returns 1 for an
invalid trace, `check` returns 1 if a policy is violated, 2 means bad input.

For Claude Code and the other agents, see `docs/integrations.md`.

### Policy

```json
{
  "deny_commands": ["^rm -rf", "curl .*\\| *sh"],
  "write_roots": ["src", "tests"],
  "deny_paths": [".env", "*.pem"],
  "allow_hosts": ["api.example.com"]
}
```

All keys are optional. `deny_commands` are regular expressions run against the
command line. `write_roots` limits where files may change (`"."` means the
working directory only, and `~` works). `deny_paths` are glob patterns.
`allow_hosts` limits network connections; with `--deep` it has to list IP
addresses, because that's all `strace` sees.

## Limits

- It watches, it doesn't enforce, except for the Claude Code hooks.
- `--deep` needs `strace` and permission to ptrace. Some containers and sandboxes
  block that. It also slows the command down, stops at 5000 events per run, skips
  paths relative to a directory descriptor, and a process that evades ptrace
  won't be seen.
- Without `--deep`, changes come from comparing directory snapshots before and
  after, so anything that happens in between is missed. `.git`, `node_modules`,
  `.venv` and `__pycache__` are skipped.
- A regex policy on commands is a seatbelt, not a sandbox. `^rm -rf` doesn't
  catch `cd x && rm -rf y`.
- Signatures use a shared secret (HMAC), not public keys. Cutting events off the
  end of a trace can't be proven, only shown as an incomplete trace.

## Roadmap

Things I'd like to do next, in no firm order: blocking for more agents than
Claude Code, capture without the strace overhead, host names instead of IPs,
public-key signatures, and a viewer for traces.

If you try it with another agent, I'd like to hear what happened. Changes to
the trace format are welcome too.

## Development

```console
$ python -m unittest discover -s tests
```

## License

MIT
