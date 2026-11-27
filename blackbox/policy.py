"""Declarative policies checked against a recorded trace."""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
from dataclasses import dataclass


@dataclass
class Violation:
    seq: int
    rule: str
    detail: str


def load_policy(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        policy = json.load(fh)
    known = {"deny_commands", "write_roots", "deny_paths", "allow_hosts"}
    unknown = set(policy) - known
    if unknown:
        raise ValueError(f"unknown policy keys: {sorted(unknown)}")
    return policy


def _under(path: str, root: str) -> bool:
    root = posixpath.normpath(root)
    path = posixpath.normpath(path)
    if root == ".":
        # Relative paths are inside the watched directory; absolute ones are not.
        return not path.startswith("/") and path != ".." and not path.startswith("../")
    return path == root or path.startswith(root + "/")


def evaluate(events: list[dict], policy: dict) -> list[Violation]:
    deny_commands = [re.compile(p) for p in policy.get("deny_commands", [])]
    write_roots = policy.get("write_roots")
    if write_roots is not None:
        write_roots = [os.path.expanduser(r) for r in write_roots]
    deny_paths = policy.get("deny_paths", [])
    allow_hosts = policy.get("allow_hosts")

    violations: list[Violation] = []
    reported: set[tuple[str, str]] = set()

    def flag(seq: int, rule: str, detail: str) -> None:
        # The same file can show up as a snapshot diff and as a syscall.
        if (rule, detail) not in reported:
            reported.add((rule, detail))
            violations.append(Violation(seq, rule, detail))

    def check_command(seq: int, line: str) -> None:
        for pattern in deny_commands:
            if pattern.search(line):
                flag(seq, "deny_commands", f"{line!r} matches {pattern.pattern!r}")

    def check_path(seq: int, path: str) -> None:
        if write_roots is not None and not any(_under(path, r) for r in write_roots):
            flag(seq, "write_roots", f"{path} is outside {write_roots}")
        for pattern in deny_paths:
            if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(
                posixpath.basename(path), pattern
            ):
                flag(seq, "deny_paths", f"{path} matches {pattern!r}")

    def check_host(seq: int, host: str) -> None:
        if allow_hosts is not None and host not in allow_hosts:
            flag(seq, "allow_hosts", f"{host or '<unknown>'} is not allowed")

    for event in events:
        seq, data = event["seq"], event["data"]
        kind = event["type"]

        if kind in ("command", "exec"):
            check_command(seq, " ".join(data.get("argv", [])))
        elif kind in ("file_change", "fs_write", "fs_delete"):
            check_path(seq, data["path"])
        elif kind == "net":
            check_host(seq, data.get("host", ""))
        elif kind == "tool_call":
            if data.get("command"):
                check_command(seq, data["command"])
            if data.get("path") and data.get("writes"):
                check_path(seq, data["path"])
            if data.get("host"):
                check_host(seq, data["host"])
    return violations
