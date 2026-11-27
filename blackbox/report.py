"""Human-readable views of a trace: a replay timeline and a Markdown report."""

from __future__ import annotations

from .policy import Violation
from .trace import VerifyResult


def describe(event: dict) -> str:
    data, kind = event["data"], event["type"]
    if kind == "session_start":
        return f"start  {' '.join(data['argv'])}  (cwd {data['cwd']})"
    if kind == "command":
        if "error" in data:
            return f"run    {' '.join(data['argv'])}  failed: {data['error']}"
        return (
            f"run    {' '.join(data['argv'])}  -> exit {data['exit_code']} "
            f"in {data['duration_ms']} ms, {data['stdout']['bytes']} B stdout, "
            f"{data['stderr']['bytes']} B stderr"
        )
    if kind == "file_change":
        return f"file   {data['change']:<8} {data['path']}"
    if kind == "exec":
        return f"exec   {' '.join(data['argv'])}"
    if kind in ("fs_write", "fs_delete"):
        return f"{kind[3:]:<6} {data['path']}"
    if kind == "net":
        port = f":{data['port']}" if "port" in data else ""
        result = f" ({data['result']})" if "result" in data else ""
        target = f"{data.get('host', '?')}{port}{result}"
        method = data.get("method")
        return f"net    {method + ' ' if method else ''}{target}"
    if kind == "session_end":
        return f"end    exit {data['exit_code']}, {data['file_changes']} file change(s)"
    return f"{kind:<6} {data}"


def replay(events: list[dict]) -> str:
    lines = [f"{e['seq']:>4}  {e['ts'][11:23]}  {describe(e)}" for e in events]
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
    out += [f"{e['seq']:>4}  {e['ts']}  {describe(e)}" for e in events]
    out += ["```"]
    if result.errors:
        out += ["", "## Integrity errors", ""] + [f"- {e}" for e in result.errors]
    if violations:
        out += ["", "## Policy violations", ""]
        out += [f"- event {v.seq} `{v.rule}`: {v.detail}" for v in violations]
    return "\n".join(out) + "\n"
