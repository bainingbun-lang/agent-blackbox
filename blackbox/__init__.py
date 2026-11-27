"""BlackBox: tamper-evident recording and policy checks for AI agent sessions."""

from .policy import Violation, evaluate, load_policy
from .recorder import run_recorded
from .trace import TraceWriter, VerifyResult, read_trace, verify_trace

__version__ = "0.1.0"

__all__ = [
    "TraceWriter",
    "VerifyResult",
    "Violation",
    "evaluate",
    "load_policy",
    "read_trace",
    "run_recorded",
    "verify_trace",
]
