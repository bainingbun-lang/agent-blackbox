"""Command line entry point: run, event, verify, replay, check, report."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys

from . import __version__
from .hooks import claude_code_config, run_hook
from .policy import evaluate, load_policy
from .recorder import run_recorded
from .report import markdown_report, replay
from .trace import TraceWriter, read_trace, verify_trace

KEY_ENV = "BLACKBOX_KEY"


def _key() -> bytes | None:
    value = os.environ.get(KEY_ENV)
    return value.encode("utf-8") if value else None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blackbox", description="Flight recorder and verifier for AI agent sessions."
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="record a command: blackbox run -- <cmd> [args]")
    run.add_argument("-t", "--trace", default="trace.jsonl")
    run.add_argument("-d", "--dir", default=".", help="directory watched for file changes")
    run.add_argument(
        "--capture",
        action="store_true",
        help="always mirror and summarise output, even on a terminal",
    )
    run.add_argument(
        "--no-capture",
        action="store_true",
        help="keep the terminal untouched (automatic when stdout is a terminal)",
    )
    run.add_argument(
        "--deep",
        action="store_true",
        help="also capture subprocesses, writes and connections via strace (Linux)",
    )
    run.add_argument("argv", nargs=argparse.REMAINDER)

    start = sub.add_parser("start", help="open a manual session (then use event and end)")
    start.add_argument("trace")
    start.add_argument("--note", default="", help="free text stored in the session")

    end = sub.add_parser("end", help="close a manual session")
    end.add_argument("trace")
    end.add_argument("--exit-code", type=int, default=0)

    hook = sub.add_parser(
        "hook", help="record a Claude Code hook call from stdin; blocks with --policy"
    )
    hook.add_argument("-t", "--trace", default="trace.jsonl")
    hook.add_argument("-p", "--policy", help="block PreToolUse calls that violate this policy")

    config = sub.add_parser(
        "hook-config", help="print the Claude Code hooks settings that call blackbox hook"
    )
    config.add_argument("-t", "--trace", default="trace.jsonl")
    config.add_argument("-p", "--policy")

    event = sub.add_parser("event", help="append a custom event to an open trace")
    event.add_argument("trace")
    event.add_argument("type", help="event type, for example net")
    event.add_argument("data", help="JSON object with the event payload")

    for name, text in (
        ("verify", "check hash chain and signatures"),
        ("replay", "print the recorded timeline"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("trace")

    check = sub.add_parser("check", help="evaluate a trace against a policy file")
    check.add_argument("trace")
    check.add_argument("policy")

    report = sub.add_parser("report", help="write a Markdown report")
    report.add_argument("trace")
    report.add_argument("-p", "--policy")
    report.add_argument("-o", "--output", help="write to a file instead of stdout")
    return parser


def _load(path: str) -> list[dict] | None:
    try:
        return read_trace(path)
    except (OSError, ValueError) as exc:
        print(f"blackbox: cannot read {path}: {exc}", file=sys.stderr)
        return None


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    if args.command == "run":
        command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
        if not command:
            print("blackbox: nothing to run (use: blackbox run -- <cmd>)", file=sys.stderr)
            return 2
        try:
            return run_recorded(
                command, args.trace, args.dir, _key(), deep=args.deep,
                capture_output=True if args.capture else (False if args.no_capture else None),
            )
        except RuntimeError as exc:
            print(f"blackbox: {exc}", file=sys.stderr)
            return 2

    if args.command == "hook":
        try:
            policy = load_policy(args.policy) if args.policy else None
        except (OSError, ValueError) as exc:
            print(f"blackbox: policy not loaded, not enforcing: {exc}", file=sys.stderr)
            policy = None
        return run_hook(sys.stdin, args.trace, _key(), policy)

    if args.command == "hook-config":
        print(json.dumps(claude_code_config(args.trace, args.policy), indent=2))
        return 0

    if args.command == "start":
        try:
            with TraceWriter(args.trace, _key()) as writer:
                writer.append(
                    "session_start",
                    {
                        "argv": [],
                        "cwd": os.getcwd(),
                        "platform": platform.platform(),
                        "signed": _key() is not None,
                        "note": args.note,
                    },
                )
        except OSError as exc:
            print(f"blackbox: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "end":
        try:
            with TraceWriter(args.trace, _key(), append=True) as writer:
                writer.append(
                    "session_end", {"exit_code": args.exit_code, "file_changes": 0}
                )
        except (OSError, ValueError) as exc:
            print(f"blackbox: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "event":
        try:
            payload = json.loads(args.data)
            with TraceWriter(args.trace, _key(), append=True) as writer:
                writer.append(args.type, payload)
        except (OSError, ValueError) as exc:
            print(f"blackbox: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "verify":
        result = verify_trace(args.trace, _key())
        for error in result.errors:
            print(f"error: {error}")
        state = "valid" if result.ok else "INVALID"
        print(
            f"{state}: {result.events} events, "
            f"{'complete' if result.complete else 'incomplete'}, "
            f"signatures {'verified' if result.signed else 'not verified'}"
        )
        return 0 if result.ok else 1

    events = _load(args.trace)
    if events is None:
        return 2

    if args.command == "replay":
        print(replay(events))
        return 0

    if args.command == "check":
        violations = evaluate(events, load_policy(args.policy))
        for v in violations:
            print(f"event {v.seq}: [{v.rule}] {v.detail}")
        print(f"{len(violations)} violation(s)")
        return 1 if violations else 0

    if args.command == "report":
        violations = evaluate(events, load_policy(args.policy)) if args.policy else None
        text = markdown_report(events, verify_trace(args.trace, _key()), violations)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            sys.stdout.write(text)
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
