"""Unified scan entry point used by every front-end (CLI, web UI, future SDK).

Layers are wired in here. Adding a new layer = add one line; every front-end
picks it up without changes.

The optional layers (LLM semantic review, OSV CVE lookup, the not-yet-shipped
dynamic sandbox) are toggled via keyword arguments so callers can disable
network and AI features for offline or air-gapped use.

The main entry point is :func:`scan_skills`, which always returns a
:class:`MultiReport` — that lets a single call handle both the usual case
(one skill at the source root) and a container with several skills inside.
"""

from __future__ import annotations

from pathlib import Path

from skillscan import confidence, manifest, reputation
from skillscan.analyzers.ast_python import PythonAstAnalyzer
from skillscan.analyzers.dependencies import DependenciesAnalyzer
from skillscan.analyzers.patterns import RuleEngine
from skillscan.analyzers.semantic import SemanticAnalyzer
from skillscan.analyzers.taint import TaintAnalyzer
from skillscan.core.finding import Finding
from skillscan.loader import MultipleSkillsFoundError, Skill, SkillBundle
from skillscan.report import MultiReport, Report


class LayerNotImplementedError(RuntimeError):
    """Raised when a caller asks for a layer that isn't shipped yet."""


def scan_skill(
    path: str | Path,
    *,
    enable_llm: bool = True,
    enable_osv: bool = True,
    enable_sandbox: bool = False,
) -> Report:
    """Load a single skill from `path` and return a unified :class:`Report`.

    Backwards-compatible entry point — raises
    :class:`MultipleSkillsFoundError` if `path` resolves to a container with
    several skills. Use :func:`scan_skills` to handle both cases.
    """
    if enable_sandbox:
        raise LayerNotImplementedError(
            "Layer 4 dynamic sandbox is not implemented in this release."
        )

    skill = Skill.load(path)
    try:
        return _scan_one(
            skill,
            enable_llm=enable_llm,
            enable_osv=enable_osv,
        )
    finally:
        skill.close()


def scan_skills(
    path: str | Path,
    *,
    enable_llm: bool = True,
    enable_osv: bool = True,
    enable_sandbox: bool = False,
) -> MultiReport:
    """Load one or more skills from `path` and return a :class:`MultiReport`.

    `path` may be:

    * a directory containing a SKILL.md (single skill),
    * an archive (.zip / .skill) wrapping a single skill, or
    * a container (folder or archive) holding several sibling skill folders
      — for example the dump of an "awesome list" repository.

    The returned report always contains at least one entry; if no skill is
    found anywhere up to ``DEFAULT_DISCOVERY_DEPTH`` levels deep,
    :class:`NoSkillsFoundError` is raised with a description of the layout
    SkillScan expects.

    Reports are sorted by risk score descending so the most suspicious skill
    surfaces first.
    """
    if enable_sandbox:
        raise LayerNotImplementedError(
            "Layer 4 dynamic sandbox is not implemented in this release."
        )

    bundle = SkillBundle.load(path)
    try:
        reports: list[Report] = []
        for skill in bundle.skills:
            try:
                rel = skill.root.resolve().relative_to(bundle.source.resolve())
                relative_root = rel.as_posix() or "."
            except ValueError:
                # Skill root lives in an extracted tempdir, not under source.
                relative_root = skill.root.name
            reports.append(
                _scan_one(
                    skill,
                    enable_llm=enable_llm,
                    enable_osv=enable_osv,
                    relative_root=relative_root,
                )
            )
        return MultiReport.build(bundle.source, reports)
    finally:
        bundle.close()


def _scan_one(
    skill: Skill,
    *,
    enable_llm: bool,
    enable_osv: bool,
    relative_root: str | None = None,
) -> Report:
    findings: list[Finding] = []
    # Layer 1 — pattern scanner.
    findings.extend(RuleEngine().scan_skill(skill))
    # Layer 2A — Python AST + alias resolution.
    findings.extend(PythonAstAnalyzer().scan_skill(skill))
    # Layer 2B — source→sink taint tracking.
    findings.extend(TaintAnalyzer().scan_skill(skill))
    # Layer 3 — declared dependencies + typosquat + (optional) OSV CVE lookup.
    findings.extend(
        DependenciesAnalyzer(enable_osv=enable_osv).scan_skill(skill)
    )
    # Layer 5 — LLM semantic review (skipped silently without API key).
    sem_enabled = None if enable_llm else False
    findings.extend(SemanticAnalyzer(enabled=sem_enabled).scan_skill(skill))
    # Layer 6a — integrity / reputation by content hash.
    findings.extend(reputation.analyze(skill))
    # Context-aware confidence: a single post-pass downgrades findings that
    # sit in test/example files, commented-out lines, or documentation code
    # blocks. Nothing is dropped. This runs *before* the manifest so Layer 6b
    # only reacts to behavior we're confident is real — a `curl | sh` shown in
    # a README must not produce a spurious "undeclared network" violation.
    findings = confidence.apply(skill, findings)
    # Layer 6b — manifest verification observes everything above. Snapshot
    # first so it doesn't observe its own output.
    prior = list(findings)
    findings.extend(manifest.analyze(skill, prior))
    return Report.build(skill, findings, relative_root=relative_root)


__all__ = [
    "LayerNotImplementedError",
    "MultipleSkillsFoundError",
    "scan_skill",
    "scan_skills",
]
