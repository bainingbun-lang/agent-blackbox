"""System-call capture on Linux by running the command under strace.

The parser turns strace output into BlackBox events:

    exec       a program was started (successful execve)
    fs_write   a file was opened for writing, created, or received a rename
    fs_delete  a file or directory was unlinked or renamed away
    net        a connect() to an IPv4 or IPv6 address was attempted
"""

from __future__ import annotations

import ast
import posixpath
import re
import shutil
from typing import Iterable, Iterator

TRACED_CALLS = (
    "execve,open,openat,openat2,creat,unlink,unlinkat,rmdir,"
    "rename,renameat,renameat2,connect"
)
MAX_EVENTS = 5000
_IGNORED_PREFIXES = ("/dev/null", "/dev/tty", "/dev/pts/", "/proc/")
_WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}

_LINE = re.compile(r"^(?P<pid>\d+)\s+(?P<ts>\d+\.\d+)\s+(?P<body>.*)$")
_RESUMED = re.compile(r"^<\.\.\. \w+ resumed>(?P<rest>.*)$")
_CALL = re.compile(r"^(?P<name>\w+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+|\?)(?P<rest>.*)$")
_STR = r'"((?:[^"\\]|\\.)*)"(?:\.\.\.)?'
_STR_RE = re.compile(_STR)
_V4 = re.compile(r'sa_family=AF_INET,\s*sin_port=htons\((\d+)\),\s*sin_addr=inet_addr\("([^"]+)"\)')
_V6 = re.compile(r'sa_family=AF_INET6,.*?sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6,\s*"([^"]+)"')
_EXEC_HEAD = re.compile(r"\s*" + _STR + r",\s*\[")


def strace_available() -> bool:
    return shutil.which("strace") is not None


def wrap_command(argv: list[str], log_path: str) -> list[str]:
    return [
        "strace", "-f", "-qq", "-ttt", "-s", "4096",
        "-e", f"trace={TRACED_CALLS}", "-e", "signal=none",
        "-o", log_path, "--", *argv,
    ]


def _unescape(raw: str) -> str:
    try:
        return ast.literal_eval(f'"{raw}"')
    except (ValueError, SyntaxError):
        return raw


def _stitch(lines: Iterable[str]) -> Iterator[tuple[str, float, str]]:
    """Join `<unfinished ...>` / `<... resumed>` pairs into whole calls."""
    pending: dict[str, str] = {}
    for raw in lines:
        match = _LINE.match(raw.rstrip("\n"))
        if not match:
            continue
        pid, ts, body = match["pid"], float(match["ts"]), match["body"]
        if body.endswith("<unfinished ...>"):
            pending[pid] = body[: -len("<unfinished ...>")].rstrip()
            continue
        resumed = _RESUMED.match(body)
        if resumed:
            prefix = pending.pop(pid, None)
            if prefix is None:
                continue
            body = prefix + resumed["rest"]
        yield pid, ts, body


def _location(path: str, cwd: str, skip_dirs: set[str]) -> str | None:
    """Relative path inside `cwd`, absolute path outside, None if ignored."""
    if not path.startswith("/"):
        path = posixpath.join(cwd, path)
    path = posixpath.normpath(path)
    if path.startswith(_IGNORED_PREFIXES):
        return None
    root = cwd.rstrip("/")
    if path == root or path.startswith(root + "/"):
        path = path[len(root) :].lstrip("/") or "."
    if skip_dirs & set(path.split("/")):
        return None
    return path


def _resolvable(args: str) -> bool:
    """False when the path is relative to a directory fd we cannot resolve."""
    return not re.match(r"\s*\d+(?:<[^>]*>)?,\s*\"(?!/)", args)


def _exec_event(args: str) -> dict | None:
    head = _EXEC_HEAD.match(args)
    if not head:
        return None
    argv, pos = [], head.end()
    while True:
        item = re.compile(_STR).match(args, pos)
        if not item:
            break
        argv.append(_unescape(item[1]))
        pos = item.end()
        sep = re.compile(r",\s*").match(args, pos)
        if not sep:
            break
        pos = sep.end()
    return {"path": _unescape(head[1]), "argv": argv}


def parse_strace(
    lines: Iterable[str],
    cwd: str,
    skip_dirs: set[str],
    started_epoch: float,
    max_events: int = MAX_EVENTS,
) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    seen: set[tuple[str, str]] = set()
    dropped = 0

    def emit(kind: str, data: dict, dedupe: str | None = None) -> None:
        nonlocal dropped
        if dedupe is not None:
            if (kind, dedupe) in seen:
                return
            seen.add((kind, dedupe))
        if len(events) >= max_events:
            dropped += 1
            return
        events.append((kind, data))

    for pid, ts, body in _stitch(lines):
        call = _CALL.match(body)
        if not call:
            continue
        name, args, rest = call["name"], call["args"], call["rest"]
        ok = call["ret"] not in ("?",) and int(call["ret"]) >= 0
        common = {"pid": int(pid), "at_ms": max(0, round((ts - started_epoch) * 1000))}

        if name == "connect":
            family, found = None, _V4.search(args)
            if found:
                family = "ipv4"
            else:
                found = _V6.search(args)
                family = "ipv6" if found else None
            if found:
                errno = re.match(r"\s*([A-Z]+)", rest)
                emit("net", {
                    "host": found[2], "port": int(found[1]), "family": family,
                    "result": "ok" if ok else (errno[1] if errno else "error"), **common,
                })

        elif not ok:
            continue

        elif name == "execve":
            info = _exec_event(args)
            if info:
                emit("exec", {**info, **common})

        elif name in ("open", "openat", "openat2", "creat"):
            if not _resolvable(args):
                continue
            first = _STR_RE.search(args)
            flags = set(re.findall(r"O_[A-Z_]+", args))
            if first and (name == "creat" or flags & _WRITE_FLAGS):
                path = _location(_unescape(first[1]), cwd, skip_dirs)
                if path:
                    emit("fs_write", {"path": path, **common}, path)

        elif name in ("unlink", "unlinkat", "rmdir"):
            first = _STR_RE.search(args)
            if first and _resolvable(args):
                path = _location(_unescape(first[1]), cwd, skip_dirs)
                if path:
                    emit("fs_delete", {"path": path, **common}, path)

        elif name in ("rename", "renameat", "renameat2"):
            names = _STR_RE.findall(args)
            if len(names) >= 2:
                source = _location(_unescape(names[0]), cwd, skip_dirs)
                target = _location(_unescape(names[1]), cwd, skip_dirs)
                if source:
                    emit("fs_delete", {"path": source, **common}, source)
                if target:
                    emit("fs_write", {"path": target, **common}, target)

    if dropped:
        events.append(("capture_truncated", {"dropped": dropped, "limit": max_events}))
    return events
