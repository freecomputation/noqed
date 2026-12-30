"""Data shared between collectors, the interactive console and JSON output."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    code: str
    group: str
    level: str  # high, review, unknown, ok, info
    title: str
    evidence: str
    advice: str
