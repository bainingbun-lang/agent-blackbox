# Using BlackBox with coding agents

There are two ways to plug it in, and you can use both at once.

| | Wrapper (`blackbox run`) | Hooks (`blackbox hook`) |
|---|---|---|
| Works with | Any command-line program | Claude Code only |
| Sees | What really happened: programs started, files written, connections (`--deep`) | What the agent asked to do: each tool call and its arguments |
| Can block | No, it reports afterwards | Yes, before the tool runs |
| Host names | IP addresses | Real host names (WebFetch) |

Hooks tell you what the agent meant and can stop it. The wrapper tells you what
actually ran, including things the agent did some other way.

**Tested so far: Claude Code only.** See "What has actually been tested" in the
README for the details.

## Any agent: the wrapper

Put the agent's own command after `--`:

```console
$ blackbox run --deep -t session.jsonl -d . -- claude
$ blackbox run --deep -t session.jsonl -d . -- codex "fix the failing test"
$ blackbox run --deep -t session.jsonl -d . -- gemini
$ blackbox run --deep -t session.jsonl -d . -- aider
```

In a terminal, BlackBox leaves output alone so interactive screens keep working.
Afterwards:

```console
$ blackbox verify session.jsonl
$ blackbox check session.jsonl policy.json
$ blackbox report session.jsonl -p policy.json -o report.md
```

Only the Codex line has been tried on a real agent, once, in read-only mode. The
others should work, since they are ordinary programs, but they haven't been run.
Agents that sandbox their own processes may stop `strace` from working; if that
happens you'll get a `capture_warning` event instead of system calls.

`scripts/try_codex.sh` runs a small test against Codex and prints what BlackBox
saw. Set `CODEX_CMD` to try another agent, for example
`CODEX_CMD="codex exec --sandbox workspace-write" sh scripts/try_codex.sh`.

## Claude Code: hooks

Install BlackBox with `pip install -e .` so `blackbox` is on your PATH, then
print the settings and put them in `.claude/settings.json`:

```console
$ blackbox hook-config --trace ~/traces/claude.jsonl --policy policy.json
```

That registers `blackbox hook` for `PreToolUse`, `PostToolUse` and `SessionEnd`.
Each tool call becomes a `tool_call` event. With `--policy`, a `PreToolUse` call
that breaks the policy is blocked (exit status 2) and Claude is shown the reason,
so it can try something else. Blocked calls are still recorded, with
`"blocked": true`.

What the policy checks on tool calls:

- `deny_commands` against the full Bash command.
- `write_roots` and `deny_paths` on `Write`, `Edit`, `MultiEdit`, `NotebookEdit`.
- `allow_hosts` against the host of a `WebFetch` URL.

Things to know:

- The hook fails open. If BlackBox crashes or can't read the policy, the tool
  call goes ahead and the error goes to stderr.
- Commands are judged as text, and `rm -rf` can be written many ways. Use
  `--deep` alongside and look at the report.
- If you sign with `BLACKBOX_KEY` from a hook, the agent's environment has the
  key. For real tamper-evidence, keep the key where the agent can't read it.
- Parallel tool calls are serialised with a file lock (POSIX only).
- In the live test (Claude Code 2.1.332), `ls` and a write inside `src` went
  through, while `rm -rf build` and a write to `/tmp` were blocked. Claude was
  told why and didn't retry. A pattern anchored with `^rm -rf` caught
  `rm -rf build && ls` but would miss `cd x && rm -rf build`; leave the `^` off
  if that matters.

## Other agents

Anything that can run a command around each action can call `blackbox event` to
add events by hand, or write the trace format directly. It's JSON Lines, described
in `spec/TRACE_FORMAT.md`, and an adapter is a short script.
