"""Hash-chained, optionally signed trace files stored as JSON Lines."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone

FORMAT_VERSION = 1
GENESIS_HASH = "0" * 64
_ENVELOPE_KEYS = {"v", "seq", "ts", "type", "data", "prev", "hash"}


def canonical_json(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def event_hash(body: dict) -> str:
    return hashlib.sha256(canonical_json(body)).hexdigest()


def sign(key: bytes, digest: str) -> str:
    return hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class TraceWriter:
    """Appends events to a trace, linking each one to the previous hash."""

    def __init__(self, path: str, key: bytes | None = None, append: bool = False):
        self.path = path
        self.key = key
        self.seq = 0
        self.prev = GENESIS_HASH
        if append and os.path.exists(path):
            events = read_trace(path)
            if events:
                last = events[-1]
                if last["type"] == "session_end":
                    raise ValueError("trace is already closed by a session_end event")
                self.seq = last["seq"] + 1
                self.prev = last["hash"]
        self._fh = open(path, "a" if append else "w", encoding="utf-8")

    def append(self, type_: str, data: dict | None = None) -> dict:
        body = {
            "v": FORMAT_VERSION,
            "seq": self.seq,
            "ts": utc_now(),
            "type": type_,
            "data": data or {},
            "prev": self.prev,
        }
        digest = event_hash(body)
        event = {**body, "hash": digest}
        if self.key is not None:
            event["sig"] = sign(self.key, digest)
        self._fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        self._fh.flush()
        self.seq += 1
        self.prev = digest
        return event

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "TraceWriter":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def read_trace(path: str) -> list[dict]:
    events = []
    with open(path, encoding="utf-8") as fh:
        for number, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {number}: invalid JSON ({exc.msg})") from exc
    return events


@dataclass
class VerifyResult:
    ok: bool
    events: int
    complete: bool
    signed: bool
    errors: list[str] = field(default_factory=list)


def verify_trace(path: str, key: bytes | None = None) -> VerifyResult:
    """Check the hash chain and, when a key is given, every signature.

    `complete` is False when the trace does not end with `session_end`.
    A chain alone cannot prove that trailing events were not cut off; the
    completeness flag is how a truncated recording shows up.
    """
    try:
        events = read_trace(path)
    except (OSError, ValueError) as exc:
        return VerifyResult(False, 0, False, False, [str(exc)])

    errors: list[str] = []
    prev = GENESIS_HASH
    signatures_ok = key is not None
    for index, event in enumerate(events):
        missing = _ENVELOPE_KEYS - event.keys()
        if missing:
            errors.append(f"event {index}: missing fields {sorted(missing)}")
            signatures_ok = False
            continue
        if event["seq"] != index:
            errors.append(f"event {index}: expected seq {index}, found {event['seq']}")
        if event["prev"] != prev:
            errors.append(f"event {index}: chain broken (prev hash does not match)")
        body = {k: v for k, v in event.items() if k not in ("hash", "sig")}
        expected = event_hash(body)
        if event["hash"] != expected:
            errors.append(f"event {index}: content does not match its hash")
        if key is not None:
            signature = event.get("sig")
            if signature is None or not hmac.compare_digest(
                signature, sign(key, expected)
            ):
                errors.append(f"event {index}: invalid or missing signature")
                signatures_ok = False
        prev = event["hash"]

    complete = bool(events) and events[-1].get("type") == "session_end"
    return VerifyResult(not errors, len(events), complete, signatures_ok and not errors, errors)
