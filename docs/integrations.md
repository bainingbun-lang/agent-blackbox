# Using BlackBox with coding agents

BlackBox has two ways in. They can be combined.

| | Wrapper (`blackbox run`) | Hooks (`blackbox hook`) |
|---|---|---|
| Works with | Any command-line agent | Claude Code |
| Sees | Real behaviour: every program started, file written, connection made (`--deep`) | What the agent *asked* to do: each tool call, with names and arguments |
| Can block | No, it reports afterwards | Yes, before the tool runs |
| Host names | IP addresses only | Real host names (WebFetch) |

Use the hooks for meaning and enforcement, the wrapper for ground truth.
A policy can say `no rm -rf` and the hook stops the obvious attempt; `--deep`
shows what actually ran if the agent got there another way.

## Any agent: the wrapper

Run the agent's own command after `--`. Nothing about the agent needs to change.

```console
$ blackbox run --deep -t session.jsonl -d . -- claude
$ blackbox run --deep -t session.jsonl -d . -- codex "fix the failing test"
$ blackbox run --deep -t session.jsonl -d . -- gemini
$ blackbox run --deep -t session.jsonl -d . -- aider
```

When the agent runs in a terminal, BlackBox leaves the terminal alone (no output
capture) so interactive screens keep working. Pass `--no-capture` to force that.
Afterwards:

```console
$ blackbox verify session.jsonl
$ blackbox check session.jsonl policy.json
$ blackbox report session.jsonl -p policy.json -o report.md
```

Not verified yet against the real tools: the wrapper has been tested with
ordinary programs, but not with live sessions of Claude Code, Codex, Gemini CLI
or Aider. Agents that apply their own process sandbox may restrict `strace`; if
so you will see a `capture_warning` event instead of syscalls. Please report
what you find.

## Claude Code: hooks

Install BlackBox (`pip install -e .` in this repository) so `blackbox` is on the
PATH, then print the settings and add them to `.claude/settings.json`:

```console
$ blackbox hook-config --trace ~/traces/claude.jsonl --policy policy.json
```

This registers `blackbox hook` for `PreToolUse`, `PostToolUse` and `SessionEnd`.
Each tool call becomes a `tool_call` event. With `--policy`, a `PreToolUse` call
that breaks the policy is blocked (exit status 2) and the reason is shown to the
agent, so it can try something else. Every blocked call is still recorded, with
`"blocked": true`.

Policy rules on tool calls:

- `deny_commands`: matched against the full Bash command.
- `write_roots`, `deny_paths`: applied to `Write`, `Edit`, `MultiEdit`, `NotebookEdit`.
- `allow_hosts`: applied to the host of a `WebFetch` URL.

Things to know:

- The hook fails open. If BlackBox crashes or the policy file cannot be read,
  the tool call goes ahead and the problem is printed to stderr.
- A command is judged as text. `rm -rf` can be spelled in many ways; a regex
  policy is a seatbelt, not a sandbox. Combine with `--deep` and review the report.
- Signing (`BLACKBOX_KEY`) from inside a hook means the agent's environment holds
  the key. For real tamper-evidence, run hooks with a key the agent cannot read.
- Parallel tool calls are serialised with a file lock (POSIX).
- Verified in a live Claude Code 2.1.332 session: `ls` and a write inside `src`
  were allowed; `rm -rf build` and a write to `/tmp` were blocked, the agent was
  told why and did not retry, and the files on disk matched the trace. A policy
  anchored with `^rm -rf` caught `rm -rf build && ls`, but would not catch
  `cd x && rm -rf build`: write patterns without `^` when that matters.

## Other agents

Anything that can run a command before or after each action can call
`blackbox event` to add `net` or custom events by hand (see the README), or you
can write the trace format directly: it is plain JSON Lines, specified in
`spec/TRACE_FORMAT.md`. An adapter for another agent is a small script.
