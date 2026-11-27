"""Run a command and record what it did: output, exit status, file changes."""

from __future__ import annotations

import hashlib
import os
import platform
import subprocess
import sys
import tempfile
import threading
import time

from . import syscalls
from .trace import TraceWriter

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
TAIL_BYTES = 4000


def _file_digest(path: str) -> str:
    if os.path.islink(path):
        return "link:" + os.readlink(path)
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(root: str, skip: set[str] | None = None) -> dict[str, str]:
    """Map every file under `root` (relative, POSIX style) to its SHA-256."""
    skip = skip or set()
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = os.path.join(dirpath, name)
            if full in skip:
                continue
            try:
                files[os.path.relpath(full, root).replace(os.sep, "/")] = _file_digest(full)
            except OSError:
                continue
    return files


def diff_snapshots(before: dict[str, str], after: dict[str, str]) -> list[dict]:
    changes = []
    for path in sorted(before.keys() | after.keys()):
        if path not in before:
            changes.append({"path": path, "change": "created", "sha256": after[path]})
        elif path not in after:
            changes.append({"path": path, "change": "deleted", "sha256": None})
        elif before[path] != after[path]:
            changes.append({"path": path, "change": "modified", "sha256": after[path]})
    return changes


class _Capture:
    """Mirrors a pipe to a sink while keeping a digest and a short tail."""

    def __init__(self, pipe, sink):
        self.pipe = pipe
        self.sink = sink
        self.digest = hashlib.sha256()
        self.total = 0
        self.tail = b""
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()

    def _pump(self) -> None:
        for chunk in iter(lambda: self.pipe.read1(8192), b""):
            self.sink.write(chunk)
            self.sink.flush()
            self.digest.update(chunk)
            self.total += len(chunk)
            self.tail = (self.tail + chunk)[-TAIL_BYTES:]

    def summary(self) -> dict:
        self.thread.join()
        return {
            "bytes": self.total,
            "sha256": self.digest.hexdigest(),
            "tail": self.tail.decode("utf-8", errors="replace"),
        }


def run_recorded(
    argv: list[str],
    trace_path: str,
    workdir: str = ".",
    key: bytes | None = None,
    deep: bool = False,
) -> int:
    """Run `argv` and write a trace. With `deep`, also capture system calls."""
    if deep and not syscalls.strace_available():
        raise RuntimeError("--deep needs strace, which is not installed")
    workdir = os.path.abspath(workdir)
    strace_log = None
    if deep:
        handle, strace_log = tempfile.mkstemp(prefix="blackbox-strace-")
        os.close(handle)
    try:
        return _run(argv, trace_path, workdir, key, strace_log)
    finally:
        if strace_log:
            os.unlink(strace_log)


def _run(
    argv: list[str], trace_path: str, workdir: str, key: bytes | None, strace_log: str | None
) -> int:
    writer = TraceWriter(trace_path, key)
    with writer:
        writer.append(
            "session_start",
            {
                "argv": argv,
                "cwd": workdir,
                "platform": platform.platform(),
                "signed": key is not None,
                "deep": strace_log is not None,
            },
        )
        before = snapshot(workdir, {os.path.abspath(trace_path)})
        started = time.monotonic()
        started_epoch = time.time()
        launch = syscalls.wrap_command(argv, strace_log) if strace_log else argv
        try:
            proc = subprocess.Popen(
                launch, cwd=workdir, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
        except OSError as exc:
            writer.append("command", {"argv": argv, "error": str(exc), "exit_code": 127})
            writer.append("session_end", {"exit_code": 127, "file_changes": 0})
            print(f"blackbox: cannot run {argv[0]!r}: {exc}", file=sys.stderr)
            return 127

        out = _Capture(proc.stdout, sys.stdout.buffer)
        err = _Capture(proc.stderr, sys.stderr.buffer)
        exit_code = proc.wait()
        stdout, stderr = out.summary(), err.summary()
        proc.stdout.close()
        proc.stderr.close()
        writer.append(
            "command",
            {
                "argv": argv,
                "exit_code": exit_code,
                "duration_ms": round((time.monotonic() - started) * 1000),
                "stdout": stdout,
                "stderr": stderr,
            },
        )

        if strace_log:
            with open(strace_log, encoding="utf-8", errors="replace") as fh:
                captured = syscalls.parse_strace(fh, workdir, SKIP_DIRS, started_epoch)
            if not captured:
                writer.append(
                    "capture_warning",
                    {"message": "no system calls captured; ptrace may be blocked"},
                )
            for kind, data in captured:
                writer.append(kind, data)

        changes = diff_snapshots(before, snapshot(workdir, {os.path.abspath(trace_path)}))
        for change in changes:
            writer.append("file_change", change)
        writer.append("session_end", {"exit_code": exit_code, "file_changes": len(changes)})
    return exit_code
