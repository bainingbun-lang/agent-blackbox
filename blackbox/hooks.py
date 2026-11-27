"""Hook integration for agents that call a command around each tool use.

Claude Code runs the configured command with a JSON description of the event on
stdin. A PreToolUse hook that exits with status 2 blocks the tool call and shows
its stderr to the agent, which is what makes enforcement possible here.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import posixpath
import shlex
import sys
from contextlib import contextmanager
from urllib.parse import urlparse

from .policy import evaluate
from .trace import TraceWriter, canonical_json

try:
    import fcntl
except ImportError:  # Windows: parallel hooks are not serialised there
    fcntl = None

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
CLIP = 2000
BLOCK_EXIT = 2


@contextmanager
def _locked(trace_path: str):
    """Parallel tool calls fire parallel hooks; serialise appends to one chain."""
    if fcntl is None:
        yield
        return
    with open(trace_path + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def _clip(text: str) -> str:
    return text if len(text) <= CLIP else text[:CLIP] + f"...[{len(text) - CLIP} more chars]"


def _tool_data(payload: dict) -> tuple[dict, dict]:
    """Return (full, stored): policy sees the full values, the trace a clipped copy."""
    tool = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}
    cwd = payload.get("cwd") or os.getcwd()
    phase = "post" if payload.get("hook_event_name") == "PostToolUse" else "pre"
    full: dict = {"phase": phase, "tool": tool, "agent": "claude-code"}
    if payload.get("session_id"):
        full["session"] = payload["session_id"]

    command = tool_input.get("command")
    if isinstance(command, str):
        full["command"] = command

    raw_path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if isinstance(raw_path, str):
        path = raw_path if raw_path.startswith("/") else posixpath.join(cwd, raw_path)
        path = posixpath.normpath(path)
        root = cwd.rstrip("/")
        if path == root or path.startswith(root + "/"):
            path = path[len(root):].lstrip("/") or "."
        full["path"] = path
        full["writes"] = tool in WRITE_TOOLS

    url = tool_input.get("url")
    if isinstance(url, str) and urlparse(url).hostname:
        full["host"] = urlparse(url).hostname

    stored = {k: _clip(v) if isinstance(v, str) else v for k, v in full.items()}
    if "command" in full and len(full["command"]) > CLIP:
        stored["command_sha256"] = hashlib.sha256(full["command"].encode()).hexdigest()
    if phase == "post" and "tool_response" in payload:
        body = canonical_json(payload["tool_response"])
        stored["response_bytes"] = len(body)
        stored["response_sha256"] = hashlib.sha256(body).hexdigest()
    return full, stored


def handle_hook(
    payload: dict, trace_path: str, key: bytes | None = None, policy: dict | None = None
) -> tuple[int, str]:
    """Record one hook call. Returns (exit status, message for stderr)."""
    event = payload.get("hook_event_name", "")
    if event not in ("SessionStart", "PreToolUse", "PostToolUse", "SessionEnd"):
        return 0, ""

    with _locked(trace_path):
        exists = os.path.exists(trace_path) and os.path.getsize(trace_path) > 0
        if exists:
            try:
                writer = TraceWriter(trace_path, key, append=True)
            except ValueError:
                return 0, "blackbox: trace already closed, event not recorded"
        else:
            writer = TraceWriter(trace_path, key)
            writer.append(
                "session_start",
                {
                    "argv": [],
                    "cwd": payload.get("cwd") or os.getcwd(),
                    "platform": platform.platform(),
                    "signed": key is not None,
                    "agent": "claude-code",
                    "session": payload.get("session_id", ""),
                },
            )
        with writer:
            if event == "SessionStart":
                return 0, ""
            if event == "SessionEnd":
                writer.append("session_end", {"exit_code": 0, "file_changes": 0})
                return 0, ""

            full, stored = _tool_data(payload)
            message = ""
            if policy is not None and event == "PreToolUse":
                found = evaluate([{"seq": 0, "type": "tool_call", "data": full}], policy)
                if found:
                    stored["blocked"] = True
                    stored["violations"] = [f"{v.rule}: {v.detail}" for v in found]
                    message = "Blocked by BlackBox policy: " + "; ".join(
                        f"{v.rule} ({v.detail})" for v in found
                    )
            writer.append("tool_call", stored)
            return (BLOCK_EXIT, message) if message else (0, "")


def run_hook(stdin, trace_path: str, key: bytes | None, policy: dict | None) -> int:
    """CLI wrapper. Failing open on errors: a broken recorder must not stop the agent."""
    try:
        payload = json.load(stdin)
        status, message = handle_hook(payload, trace_path, key, policy)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"blackbox: hook error, event not recorded: {exc}", file=sys.stderr)
        return 0
    if message:
        print(message, file=sys.stderr)
    return status


def claude_code_config(trace_path: str, policy_path: str | None = None) -> dict:
    command = f"blackbox hook --trace {shlex.quote(os.path.abspath(trace_path))}"
    if policy_path:
        command += f" --policy {shlex.quote(os.path.abspath(policy_path))}"
    entry = {"type": "command", "command": command}
    return {
        "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [entry]}],
            "PostToolUse": [{"matcher": "*", "hooks": [entry]}],
            "SessionEnd": [{"hooks": [entry]}],
        }
    }
