from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    """How sure we are that a finding reflects the skill's *real* behavior.

    Severity answers "how bad is this if real?"; confidence answers "how
    likely is this real, versus an artifact of where it was found?". A
    `subprocess` call in `tests/` or an `eval()` shown inside a fenced code
    block in the docs is still HIGH severity *as a pattern* — but LOW
    confidence, because that location rarely runs as the skill's behavior.

    Confidence only ever moves findings *down* in weight; it never silences
    them (they stay in the JSON report) and never raises severity.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}


def severity_rank(s: Severity) -> int:
    return _SEVERITY_RANK[s]


def confidence_rank(c: Confidence) -> int:
    return _CONFIDENCE_RANK[c]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    category: str
    name: str
    path: Path
    line: int
    column: int
    snippet: str
    match: str
    description: str
    recommendation: str
    layer: int = 1
    # Defaults preserve back-compat: every analyzer emits HIGH confidence,
    # and a centralized post-pass (skillscan.confidence) downgrades the
    # subset that sits in test/example/comment/doc contexts.
    confidence: Confidence = Confidence.HIGH
    confidence_reason: str | None = None
