"""Layer 6 — integrity + reputation.

Computes a deterministic, reproducible SHA-256 of the skill's full file
tree, then checks it against local allow/deny lists. Findings:

  * ``L6-REP-known-bad`` (CRITICAL) — hash matches a known-malicious entry.
    Emitted *immediately* so the scan flags the skill before any execution.
  * ``L6-REP-known-good`` (INFO) — hash matches a verified-good entry. The
    skill is "verified". INFO severity keeps clean verified skills at the
    CLEAN verdict (no false REVIEW).

Unknown hashes produce no finding — silence means "we don't recognise it".

The reputation backend is an injectable :class:`ReputationSource`. The
shipped :class:`LocalReputation` reads two JSON files on disk; a future
:class:`RemoteReputation` could query a shared service over HTTPS without
touching anything else in this module or in callers.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from skillscan.core.finding import Finding, Severity
from skillscan.loader import Skill

CATEGORY = "reputation"

ENV_REPUTATION_DIR = "SKILLSCAN_REPUTATION_DIR"
DEFAULT_REPUTATION_DIRNAME = ".skillscan"
GOOD_FILENAME = "known-good.json"
BAD_FILENAME = "known-bad.json"


# ---------------------------------------------------------------------------
# Reputation records.
# ---------------------------------------------------------------------------


class ReputationVerdict(StrEnum):
    KNOWN_GOOD = "known_good"
    KNOWN_BAD = "known_bad"


@dataclass(frozen=True)
class ReputationRecord:
    """One entry in the reputation database."""

    verdict: ReputationVerdict
    sha256: str
    name: str | None = None
    source: str | None = None  # who attests this — "anthropic-registry", "user", ...
    reason: str | None = None  # why bad
    notes: str | None = None
    added_at: str | None = None  # ISO date


class ReputationSource:
    """Pluggable backend. Subclass and override :meth:`lookup`.

    The shape is deliberately tiny — ``lookup(sha256) -> record-or-None`` —
    so a future remote implementation can drop in without changing callers.
    Lookups must be cheap; this module calls it once per scan.
    """

    def lookup(self, sha256: str) -> ReputationRecord | None:
        return None


# ---------------------------------------------------------------------------
# Local JSON-backed source.
# ---------------------------------------------------------------------------


class LocalReputation(ReputationSource):
    """Reads ``known-good.json`` and ``known-bad.json`` from a local directory.

    Both files are optional. Missing or malformed files are tolerated — the
    corresponding side simply contributes no entries. The intent is that an
    administrator (or the user themselves) curates these files; SkillScan
    only reads them.

    Both files follow the same JSON shape — a list of records:

        [
          {
            "sha256": "abc...",
            "name": "official-helper",
            "source": "anthropic/official-skills",
            "notes": "Optional notes",
            "added_at": "2026-01-15"
          }
        ]

    For ``known-bad.json``, each record may additionally carry a ``reason``
    explaining why it's flagged.
    """

    def __init__(
        self,
        good_path: Path | None = None,
        bad_path: Path | None = None,
    ) -> None:
        base = _default_reputation_dir()
        self.good_path = good_path if good_path is not None else base / GOOD_FILENAME
        self.bad_path = bad_path if bad_path is not None else base / BAD_FILENAME
        self._good: dict[str, ReputationRecord] | None = None
        self._bad: dict[str, ReputationRecord] | None = None

    def lookup(self, sha256: str) -> ReputationRecord | None:
        sha = sha256.lower()
        # KNOWN_BAD takes precedence over KNOWN_GOOD if a hash somehow lives
        # on both lists (probably a curation error, but fail-safe to "bad").
        bad = self._bad_index().get(sha)
        if bad is not None:
            return bad
        return self._good_index().get(sha)

    # ---- internals ----

    def _good_index(self) -> dict[str, ReputationRecord]:
        if self._good is None:
            self._good = _read_index(self.good_path, ReputationVerdict.KNOWN_GOOD)
        return self._good

    def _bad_index(self) -> dict[str, ReputationRecord]:
        if self._bad is None:
            self._bad = _read_index(self.bad_path, ReputationVerdict.KNOWN_BAD)
        return self._bad


def _default_reputation_dir() -> Path:
    override = os.environ.get(ENV_REPUTATION_DIR)
    if override:
        return Path(override)
    return Path.home() / DEFAULT_REPUTATION_DIRNAME


def _read_index(path: Path, verdict: ReputationVerdict) -> dict[str, ReputationRecord]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, list):
        return {}
    out: dict[str, ReputationRecord] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        sha = item.get("sha256") or item.get("hash")
        if not isinstance(sha, str):
            continue
        sha = sha.strip().lower()
        if not sha:
            continue
        out[sha] = ReputationRecord(
            verdict=verdict,
            sha256=sha,
            name=_str_or_none(item.get("name")),
            source=_str_or_none(item.get("source")),
            reason=_str_or_none(item.get("reason")),
            notes=_str_or_none(item.get("notes")),
            added_at=_str_or_none(item.get("added_at")),
        )
    return out


def _str_or_none(v: object) -> str | None:
    if isinstance(v, str) and v.strip():
        return v
    return None


# ---------------------------------------------------------------------------
# Skill hashing.
# ---------------------------------------------------------------------------


def hash_skill(skill: Skill) -> str:
    """Deterministic SHA-256 of the skill's entire file tree.

    Reproducibility properties:

    * Files are processed in sorted POSIX order, so Windows and Unix produce
      the same hash for the same content.
    * Each entry is rendered as ``<rel_path>\\0<file_sha256>`` and the entries
      are joined with newlines, then hashed.
    * The :class:`Skill` loader has already filtered out ``.git/``, so VCS
      noise doesn't affect the result.
    * Symlinks are ignored by the loader; only regular files contribute.
    """
    entries: list[str] = []
    for sf in skill.files:
        rel = str(sf.relative_path).replace("\\", "/")
        try:
            data = sf.path.read_bytes()
        except OSError:
            data = b""
        file_hash = hashlib.sha256(data).hexdigest()
        entries.append(f"{rel}\0{file_hash}")
    entries.sort()
    blob = "\n".join(entries).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


# ---------------------------------------------------------------------------
# Top-level analyzer.
# ---------------------------------------------------------------------------


def analyze(skill: Skill, source: ReputationSource | None = None) -> list[Finding]:
    """Hash the skill, look up the hash, emit findings.

    Returns an empty list if the hash is unknown. Pass ``source`` to inject
    a custom backend (the default is :class:`LocalReputation`).
    """
    src = source if source is not None else LocalReputation()
    sha = hash_skill(skill)
    record = src.lookup(sha)
    if record is None:
        return []
    if record.verdict is ReputationVerdict.KNOWN_BAD:
        return [_known_bad_finding(record, sha)]
    return [_known_good_finding(record, sha)]


# ---------------------------------------------------------------------------
# Finding builders.
# ---------------------------------------------------------------------------


_SKILL_MD = Path("SKILL.md")


def _known_bad_finding(record: ReputationRecord, sha: str) -> Finding:
    name = record.name or "(unnamed)"
    source = record.source or "local reputation database"
    reason = record.reason or "Listed as malicious."
    return Finding(
        rule_id="L6-REP-known-bad",
        severity=Severity.CRITICAL,
        category=CATEGORY,
        name="Skill matches a known-bad hash",
        path=_SKILL_MD,
        line=1,
        column=1,
        snippet=sha,
        match=sha[:120],
        description=(
            f"This skill's SHA-256 ({sha}) matches a known-malicious entry "
            f"in the reputation database.\n\n"
            f"  • name: {name}\n"
            f"  • source: {source}\n"
            f"  • reason: {reason}"
        ),
        recommendation=(
            "Do not install or execute this skill. If you believe the listing "
            "is wrong, contact the curator of the reputation list. "
            "Reputation entries can be edited locally in "
            f"{LocalReputation().bad_path}."
        ),
        layer=6,
    )


def _known_good_finding(record: ReputationRecord, sha: str) -> Finding:
    name = record.name or "(unnamed)"
    source = record.source or "local reputation database"
    return Finding(
        rule_id="L6-REP-known-good",
        severity=Severity.INFO,
        category=CATEGORY,
        name="Skill matches a verified-good hash",
        path=_SKILL_MD,
        line=1,
        column=1,
        snippet=sha,
        match=sha[:120],
        description=(
            f"This skill's SHA-256 ({sha}) matches a verified-good entry.\n\n"
            f"  • name: {name}\n"
            f"  • source: {source}\n\n"
            f"Other layers still ran and may report findings; verification "
            f"only attests that this exact byte-for-byte version is recognised."
        ),
        recommendation=(
            "No action required. Verification is a positive signal, not a "
            "blanket clearance — review any other findings on their own merits."
        ),
        layer=6,
    )
