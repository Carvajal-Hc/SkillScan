"""Confidence post-pass — context-aware downgrading of findings.

The detection layers answer *"is this dangerous?"*. They deliberately do
not reason about *where* the match was found — a pattern is a pattern. But
where a match lives changes how likely it is to be the skill's real
behavior:

  * ``subprocess.run(...)`` inside ``tests/test_runner.py`` is almost
    certainly exercising the skill, not what the skill does to *you*.
  * ``eval(user_input)`` shown inside a fenced ```` ```python ```` block in
    the docs is an example being documented, not code that runs.
  * ``# os.system(cmd)`` on a commented-out line never executes.

This module runs once, after every analyzer, and assigns each finding a
:class:`Confidence`. It only ever moves confidence *down*; it never raises
severity, never deletes a finding (they all stay in the JSON report), and
never touches Layer 5 (LLM — already reasons about context) or Layer 6
(reputation / manifest — meta-findings with synthetic locations).

Scoring and presentation consume the confidence: a LOW-confidence critical
no longer forces a HIGH_RISK verdict, and the human report groups
low-confidence observations under a "probably from context" section instead
of shouting about them. That is the lever against the project's original
pain — *flagging dangerous what isn't*.
"""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from skillscan.core.finding import Confidence, Finding
from skillscan.loader import FileKind, Skill, SkillFile

# Only Layers 1 (patterns), 2 (Python AST + taint) and 3 (dependencies) are
# location-based and therefore context-adjustable. Layer 5 (LLM) already
# reasons about context; Layer 6 (reputation / manifest) findings carry
# synthetic SKILL.md:1 locations, so context heuristics don't apply.
_DOWNGRADABLE_LAYERS: frozenset[int] = frozenset({1, 2, 3})

# ---- Reason codes. Stable identifiers; front-ends map them to prose. ----
REASON_TEST_FILE = "test_or_example_file"
REASON_COMMENT = "commented_out"
REASON_DOC_BLOCK = "doc_example_block"

# English one-liners for the technical renderer. The human (Spanish) layer
# keeps its own mapping in presenter.py.
REASON_TEXT: dict[str, str] = {
    REASON_TEST_FILE: "in a test/example/fixture file — likely not the skill's runtime behavior",
    REASON_COMMENT: "on a commented-out line — does not execute",
    REASON_DOC_BLOCK: "inside a documentation code block — an example, not executed code",
}


# ---------------------------------------------------------------------------
# Path-based signal: test / example / fixture directories and filenames.
# ---------------------------------------------------------------------------

_TEST_DIR_NAMES: frozenset[str] = frozenset({
    "test", "tests", "__tests__", "testing",
    "spec", "specs",
    "example", "examples",
    "fixture", "fixtures",
    "sample", "samples",
    "demo", "demos",
    "e2e",
})

# `test_*.py`, `*_test.py`, `*_test.go`, `*.test.ts`, `*.spec.js`, `conftest.py`.
_TEST_FILE_RE = re.compile(
    r"""(?ix)
    ^ (?:
        test_.+                     # test_foo.py
        | .+_test                   # foo_test.py / foo_test.go
        | conftest
    ) \. [a-z0-9]+ $
    | .+ \. (?: test | spec ) \. [a-z0-9]+ $   # foo.test.ts / foo.spec.js
    """
)


def _path_reason(rel_path: Path) -> str | None:
    """Return :data:`REASON_TEST_FILE` if the path is a test/example file."""
    parts = {p.lower() for p in rel_path.parts[:-1]}  # directories only
    if parts & _TEST_DIR_NAMES:
        return REASON_TEST_FILE
    if _TEST_FILE_RE.match(rel_path.name):
        return REASON_TEST_FILE
    return None


# ---------------------------------------------------------------------------
# Line-based signal: fully commented-out lines.
# ---------------------------------------------------------------------------

# Comment markers by file extension. Default is `#` (covers Python, shell,
# YAML, TOML, Ruby, …). A line counts as "commented out" only when its first
# non-whitespace characters are a comment marker — i.e. the *whole* line is a
# comment, not code with a trailing comment.
_SLASH_EXTS = frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
    ".java", ".kt", ".kts", ".scala", ".go", ".rs", ".swift",
    ".php", ".m", ".mm",
})
_DASH_EXTS = frozenset({".sql", ".lua", ".hs"})


def _comment_prefixes(ext: str) -> tuple[str, ...]:
    ext = ext.lower()
    if ext in _SLASH_EXTS:
        return ("//", "#")  # many of these also accept `#` in shebangs/configs
    if ext in _DASH_EXTS:
        return ("--",)
    return ("#",)


def _is_commented_out(line: str, rel_path: Path) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return False
    return stripped.startswith(_comment_prefixes(rel_path.suffix))


# ---------------------------------------------------------------------------
# Block-based signal: fenced code blocks inside documentation.
# ---------------------------------------------------------------------------

_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")


def _fenced_line_numbers(text: str) -> frozenset[int]:
    """1-based line numbers that sit *inside* a Markdown fenced code block.

    The fence delimiter lines themselves are not included — only the content
    between an opening and closing fence.
    """
    inside = False
    fenced: set[int] = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if _FENCE_RE.match(line):
            inside = not inside
            continue
        if inside:
            fenced.add(line_no)
    return frozenset(fenced)


# ---------------------------------------------------------------------------
# Per-file lazy context.
# ---------------------------------------------------------------------------


class _FileContext:
    """Lazily-loaded text view of one scanned file, keyed for line lookups."""

    __slots__ = ("_file", "_lines", "_fenced", "_loaded")

    def __init__(self, file: SkillFile) -> None:
        self._file = file
        self._lines: list[str] = []
        self._fenced: frozenset[int] = frozenset()
        self._loaded = False

    def _ensure(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        try:
            text = self._file.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        self._lines = text.splitlines()
        # Fenced-block downgrading applies to *documentation* markdown only.
        # SKILL.md is the instruction surface itself — a `curl | sh` inside a
        # fence there is plausibly something the assistant is told to run, so
        # it must keep full confidence.
        if (
            self._file.kind is FileKind.MARKDOWN
            and self._file.relative_path.name.lower() != "skill.md"
        ):
            self._fenced = _fenced_line_numbers(text)

    def line_text(self, line_no: int) -> str | None:
        self._ensure()
        if 1 <= line_no <= len(self._lines):
            return self._lines[line_no - 1]
        return None

    def is_fenced(self, line_no: int) -> bool:
        self._ensure()
        return line_no in self._fenced


def _index_files(skill: Skill) -> dict[str, _FileContext]:
    index: dict[str, _FileContext] = {}
    for sf in skill.files:
        if sf.kind is FileKind.BINARY:
            continue
        index[sf.relative_path.as_posix()] = _FileContext(sf)
    return index


# ---------------------------------------------------------------------------
# Classification.
# ---------------------------------------------------------------------------


def _classify(
    finding: Finding, file_index: dict[str, _FileContext]
) -> tuple[Confidence, str | None]:
    """Return the (possibly downgraded) confidence + reason for a finding."""
    if finding.layer not in _DOWNGRADABLE_LAYERS:
        return Confidence.HIGH, None

    # Path-based signal needs no file content and is the strongest.
    path_reason = _path_reason(finding.path)
    if path_reason is not None:
        return Confidence.LOW, path_reason

    ctx = file_index.get(finding.path.as_posix())
    if ctx is None:
        return Confidence.HIGH, None

    line = ctx.line_text(finding.line)
    if line is not None and _is_commented_out(line, finding.path):
        return Confidence.LOW, REASON_COMMENT

    if ctx.is_fenced(finding.line):
        return Confidence.MEDIUM, REASON_DOC_BLOCK

    return Confidence.HIGH, None


def apply(skill: Skill, findings: list[Finding]) -> list[Finding]:
    """Return ``findings`` with context-aware confidence applied.

    Findings that stay HIGH are returned unchanged (same object); the rest
    get a copy with the downgraded :class:`Confidence` and a reason code.
    Order and count are preserved — nothing is dropped.
    """
    file_index = _index_files(skill)
    out: list[Finding] = []
    for f in findings:
        confidence, reason = _classify(f, file_index)
        if confidence is Confidence.HIGH and reason is None:
            out.append(f)
        else:
            out.append(replace(f, confidence=confidence, confidence_reason=reason))
    return out


__all__ = [
    "REASON_COMMENT",
    "REASON_DOC_BLOCK",
    "REASON_TEST_FILE",
    "REASON_TEXT",
    "apply",
]
