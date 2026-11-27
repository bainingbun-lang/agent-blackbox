"""Human-readable views of a trace: a replay timeline and a Markdown report."""

from __future__ import annotations

from .policy import Violation
from .trace import VerifyResult


def _oneline(text: str, limit: int = 100) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _when(event: dict) -> str:
    """Syscall events are written after the run, so show when they really happened."""
    offset = event["data"].get("at_ms")
    if offset is not None:
        return f"+{offset / 1000:7.2f}s"
    return event["ts"][11:23]


def describe(event: dict) -> str:
    data, kind = event["data"], event["type"]
    if kind == "session_start":
        return f"start  {' '.join(data['argv'])}  (cwd {data['cwd']})"
    if kind == "command":
        if "error" in data:
            return f"run    {' '.join(data['argv'])}  failed: {data['error']}"
        output = (
            f", {data['stdout']['bytes']} B stdout, {data['stderr']['bytes']} B stderr"
            if data["stdout"].get("captured", True)
            else ", output not captured (terminal)"
        )
        return (
            f"run    {' '.join(data['argv'])}  -> exit {data['exit_code']} "
            f"in {data['duration_ms']} ms{output}"
        )
    if kind == "file_change":
        return f"file   {data['change']:<8} {data['path']}"
    if kind == "exec":
        return f"exec   {_oneline(' '.join(data['argv']))}"
    if kind in ("fs_write", "fs_delete"):
        return f"{kind[3:]:<6} {data['path']}"
    if kind == "net":
        port = f":{data['port']}" if "port" in data else ""
        result = f" ({data['result']})" if "result" in data else ""
        target = f"{data.get('host', '?')}{port}{result}"
        method = data.get("method")
        return f"net    {method + ' ' if method else ''}{target}"
    if kind == "tool_call":
        target = data.get("command") or data.get("path") or data.get("host") or ""
        target = target.replace("\n", " ")[:80]
        blocked = "  [BLOCKED]" if data.get("blocked") else ""
        return f"tool   {data['phase']:<4} {data['tool']} {target}{blocked}".rstrip()
    if kind == "session_end":
        return f"end    exit {data['exit_code']}, {data['file_changes']} file change(s)"
    return f"{kind:<6} {data}"


def replay(events: list[dict]) -> str:
    lines = [f"{e['seq']:>4}  {_when(e):<12}  {describe(e)}" for e in events]
    return "\n".join(lines)


def markdown_report(
    events: list[dict], result: VerifyResult, violations: list[Violation] | None
) -> str:
    out = ["# BlackBox report", ""]
    out.append(f"- Events: {result.events}")
    out.append(f"- Chain integrity: {'valid' if result.ok else 'BROKEN'}")
    out.append(f"- Signatures: {'valid' if result.signed else 'not verified'}")
    out.append(f"- Session closed cleanly: {'yes' if result.complete else 'NO (truncated?)'}")
    if violations is not None:
        out.append(f"- Policy violations: {len(violations)}")
    out += ["", "## Timeline", "", "```"]
    out += [f"{e['seq']:>4}  {_when(e):<12}  {describe(e)}" for e in events]
    out += ["```"]
    if result.errors:
        out += ["", "## Integrity errors", ""] + [f"- {e}" for e in result.errors]
    if violations:
        out += ["", "## Policy violations", ""]
        out += [f"- event {v.seq} `{v.rule}`: {v.detail}" for v in violations]
    return "\n".join(out) + "\n"
