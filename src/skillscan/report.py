"""Risk scoring and report rendering.

Aggregates findings from every analyzer layer into a single :class:`Report`
with a 0-100 risk score and a coarse verdict (clean / review / high_risk).

The score is a heuristic over finding severities — it is **not** a definitive
security verdict. Every rendered report includes a disclaimer making this
explicit so users review findings rather than trust the number.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule as RichRule
from rich.table import Table
from rich.text import Text

from skillscan.core.finding import (
    Confidence,
    Finding,
    Severity,
    severity_rank,
)

if TYPE_CHECKING:
    from skillscan.loader import Skill


class Verdict(StrEnum):
    CLEAN = "clean"
    REVIEW = "review"
    HIGH_RISK = "high_risk"


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 2,
    Severity.MEDIUM: 8,
    Severity.HIGH: 20,
    Severity.CRITICAL: 50,
}

# Confidence below HIGH is *advisory* for scoring — exactly like INFO. A
# finding we're not confident reflects the skill's real behavior (an example
# in the docs, a match in tests/, a commented-out line) still appears in the
# report and still earns a REVIEW, but it does not add to the numeric score
# and can never, on its own, force a HIGH_RISK verdict. This keeps the score
# and the verdict coherent and is the lever against the project's original
# pain: stop inflating the verdict on things that aren't the real behavior.
#
# A fully-confident report (every finding HIGH — the back-compat case, since
# analyzers emit HIGH and only the post-pass downgrades) scores exactly as it
# did before confidence existed.

# Any score >= HIGH_RISK_THRESHOLD, or any single critical finding, lands in
# high_risk. Any score in [REVIEW_THRESHOLD, HIGH_RISK_THRESHOLD) is "review".
# Score 0 with no findings is "clean".
REVIEW_THRESHOLD = 1
HIGH_RISK_THRESHOLD = 40
MAX_SCORE = 100

DISCLAIMER = (
    "Heuristic static analysis — not a definitive verdict. "
    "Review each finding in context; false positives are expected."
)


_VERDICT_LABEL: dict[Verdict, str] = {
    Verdict.CLEAN: "CLEAN",
    Verdict.REVIEW: "REVIEW",
    Verdict.HIGH_RISK: "HIGH RISK",
}

_VERDICT_STYLE: dict[Verdict, str] = {
    Verdict.CLEAN: "bold green",
    Verdict.REVIEW: "bold yellow",
    Verdict.HIGH_RISK: "bold red",
}

_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}


def compute_score(findings: Iterable[Finding]) -> int:
    """Sum severity weights of confident findings, capped at :data:`MAX_SCORE`.

    Only HIGH-confidence findings count toward the number. Contextual ones
    (confidence below HIGH) are advisory and excluded, so the score reflects
    what we believe is the skill's real behavior. All-HIGH reports score
    identically to the pre-confidence engine.
    """
    total = sum(
        SEVERITY_WEIGHTS[f.severity]
        for f in findings
        if f.confidence is Confidence.HIGH
    )
    return min(MAX_SCORE, total)


def compute_verdict(score: int, findings: Iterable[Finding]) -> Verdict:
    """Map (score, findings) to a Verdict.

    INFO findings are advisory (e.g. "OSV unreachable", "verified against
    known-good list") and do **not** bump a clean skill to REVIEW. Findings
    below HIGH confidence are advisory in the same spirit: they earn a REVIEW
    (so the user sees them) but never force HIGH_RISK.

    A single critical finding alone is enough to mark the skill high_risk —
    *but only if we're confident in it*. A downgraded critical (e.g. a
    `curl | sh` in a README code block, or in tests/) does not force
    HIGH_RISK; it surfaces as a REVIEW with its context explained.
    """
    finding_list = list(findings)
    if any(
        f.severity is Severity.CRITICAL and f.confidence is Confidence.HIGH
        for f in finding_list
    ):
        return Verdict.HIGH_RISK
    if score >= HIGH_RISK_THRESHOLD:
        return Verdict.HIGH_RISK
    has_actionable = any(f.severity is not Severity.INFO for f in finding_list)
    if score >= REVIEW_THRESHOLD or has_actionable:
        return Verdict.REVIEW
    return Verdict.CLEAN


def _count_by_severity(findings: Iterable[Finding]) -> dict[Severity, int]:
    counts: dict[Severity, int] = dict.fromkeys(Severity, 0)
    for f in findings:
        counts[f.severity] += 1
    return counts


def _sort_key(f: Finding) -> tuple:
    return (
        -severity_rank(f.severity),
        f.layer,
        str(f.path),
        f.line,
        f.column,
        f.rule_id,
    )


@dataclass(frozen=True)
class Report:
    skill_root: Path
    skill_source: Path
    skill_name: str | None
    files_scanned: int
    findings: tuple[Finding, ...]
    score: int
    verdict: Verdict
    severity_counts: dict[Severity, int] = field(default_factory=dict)
    relative_root: str | None = None

    @classmethod
    def build(
        cls,
        skill: Skill,
        findings: Iterable[Finding],
        *,
        relative_root: str | None = None,
    ) -> Report:
        sorted_findings = tuple(sorted(findings, key=_sort_key))
        score = compute_score(sorted_findings)
        verdict = compute_verdict(score, sorted_findings)
        name = skill.metadata.get("name") if isinstance(skill.metadata, dict) else None
        return cls(
            skill_root=skill.root,
            skill_source=skill.source,
            skill_name=name if isinstance(name, str) else None,
            files_scanned=len(skill.files),
            findings=sorted_findings,
            score=score,
            verdict=verdict,
            severity_counts=_count_by_severity(sorted_findings),
            relative_root=relative_root,
        )

    @property
    def display_name(self) -> str:
        """Best human label for this skill in summaries / headers."""
        if self.skill_name:
            return self.skill_name
        if self.relative_root and self.relative_root != ".":
            return self.relative_root
        return self.skill_root.name or str(self.skill_root)

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "skill": {
                "name": self.skill_name,
                "root": str(self.skill_root),
                "source": str(self.skill_source),
                "files_scanned": self.files_scanned,
                "relative_root": self.relative_root,
            },
            "score": self.score,
            "verdict": self.verdict.value,
            "disclaimer": DISCLAIMER,
            "severity_counts": {s.value: self.severity_counts.get(s, 0) for s in Severity},
            "findings": [_finding_to_dict(f) for f in self.findings],
        }


@dataclass(frozen=True)
class MultiReport:
    """A scan over one or more skills found in a single source.

    The common single-skill case is just a :class:`MultiReport` of length one
    — front-ends keep the single-skill rendering for that case and switch to
    a summary + per-skill layout when ``len(reports) > 1``.
    """

    source: Path
    reports: tuple[Report, ...]

    @classmethod
    def build(cls, source: Path, reports: Iterable[Report]) -> MultiReport:
        sorted_reports = tuple(
            sorted(reports, key=lambda r: (-r.score, r.display_name.lower()))
        )
        return cls(source=source, reports=sorted_reports)

    @property
    def is_multi(self) -> bool:
        return len(self.reports) > 1

    def verdict_counts(self) -> dict[Verdict, int]:
        counts: dict[Verdict, int] = dict.fromkeys(Verdict, 0)
        for r in self.reports:
            counts[r.verdict] += 1
        return counts

    def overall_verdict(self) -> Verdict:
        """Highest verdict across all per-skill reports.

        Used so a container with one high-risk skill among many cleans still
        exits non-zero in the CLI.
        """
        if not self.reports:
            return Verdict.CLEAN
        order = (Verdict.HIGH_RISK, Verdict.REVIEW, Verdict.CLEAN)
        present = {r.verdict for r in self.reports}
        for v in order:
            if v in present:
                return v
        return Verdict.CLEAN

    def to_dict(self) -> dict:
        counts = self.verdict_counts()
        return {
            "schema_version": 1,
            "kind": "multi",
            "source": str(self.source),
            "skill_count": len(self.reports),
            "overall_verdict": self.overall_verdict().value,
            "verdict_counts": {v.value: counts[v] for v in Verdict},
            "disclaimer": DISCLAIMER,
            "reports": [r.to_dict() for r in self.reports],
        }


def _finding_to_dict(f: Finding) -> dict:
    return {
        "rule_id": f.rule_id,
        "layer": f.layer,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "confidence_reason": f.confidence_reason,
        "category": f.category,
        "name": f.name,
        "location": {
            "path": str(f.path),
            "line": f.line,
            "column": f.column,
        },
        "snippet": f.snippet,
        "match": f.match,
        "description": f.description,
        "recommendation": f.recommendation,
    }


def render_json(report: Report | MultiReport) -> str:
    """Serialize a single or multi report to a JSON string.

    Single-skill scans keep the legacy schema so existing tooling continues
    to work; multi-skill scans use the :class:`MultiReport` schema.
    """
    if isinstance(report, MultiReport):
        if not report.is_multi and report.reports:
            return json.dumps(
                report.reports[0].to_dict(), indent=2, ensure_ascii=False
            )
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_text(
    report: Report | MultiReport, console: Console | None = None
) -> None:
    """Render the report to a terminal using rich.

    Multi-skill reports get a summary header and one labelled section per
    skill, sorted by risk score descending. Single-skill reports keep the
    legacy layout.
    """
    console = console or Console()

    if isinstance(report, MultiReport):
        if not report.is_multi and report.reports:
            _render_single(report.reports[0], console)
            return
        _render_multi(report, console)
        return

    _render_single(report, console)


def _render_single(report: Report, console: Console) -> None:
    header = _build_header(report)
    console.print(header)

    if not report.findings:
        console.print(
            Padding(
                Text("No findings.", style="green"),
                (0, 0, 1, 0),
            )
        )
        console.print(Text(DISCLAIMER, style="dim italic"))
        return

    console.print(RichRule(style="dim"))
    console.print(_build_summary_table(report))
    console.print(RichRule(style="dim"))

    for f in report.findings:
        console.print(_build_finding_panel(f))

    console.print(Text(DISCLAIMER, style="dim italic"))


def _render_multi(report: MultiReport, console: Console) -> None:
    console.print(_build_multi_header(report))
    console.print(_build_multi_summary_table(report))
    console.print(RichRule(style="dim"))

    for idx, sub in enumerate(report.reports, start=1):
        rel = sub.relative_root or ""
        suffix = f"   ({rel})" if rel and rel != "." else ""
        console.print(
            Text.assemble(
                (f"[{idx}/{len(report.reports)}] ", "dim"),
                (sub.display_name, "bold"),
                (suffix, "dim"),
            )
        )
        _render_single(sub, console)
        console.print(RichRule(style="dim"))


def _build_multi_header(report: MultiReport) -> Panel:
    overall = report.overall_verdict()
    title = Text.assemble(
        (_VERDICT_LABEL[overall], _VERDICT_STYLE[overall]),
        (f"   {len(report.reports)} skills scanned", "bold"),
    )
    body = Text()
    body.append("source: ", style="dim")
    body.append(f"{report.source}\n")
    body.append("layout: ", style="dim")
    body.append("container with multiple skills — see per-skill sections below")
    return Panel(
        body,
        title=title,
        border_style=_VERDICT_STYLE[overall],
        padding=(1, 2),
    )


def _build_multi_summary_table(report: MultiReport) -> Table:
    counts = report.verdict_counts()
    table = Table(
        title="Per-skill verdicts",
        title_style="bold",
        show_header=True,
        header_style="bold",
        expand=False,
    )
    table.add_column("#", justify="right")
    table.add_column("Skill", justify="left")
    table.add_column("Verdict", justify="left")
    table.add_column("Score", justify="right")
    table.add_column("Findings", justify="right")
    for idx, r in enumerate(report.reports, start=1):
        verdict_style = _VERDICT_STYLE[r.verdict]
        table.add_row(
            str(idx),
            Text(r.display_name, style="bold"),
            Text(_VERDICT_LABEL[r.verdict], style=verdict_style),
            Text(f"{r.score}/100", style=verdict_style),
            str(len(r.findings)),
        )
    table.caption = (
        f"clean: {counts[Verdict.CLEAN]}   "
        f"review: {counts[Verdict.REVIEW]}   "
        f"high risk: {counts[Verdict.HIGH_RISK]}"
    )
    return table


def _build_header(report: Report) -> Panel:
    verdict_text = Text(
        _VERDICT_LABEL[report.verdict],
        style=_VERDICT_STYLE[report.verdict],
    )
    score_text = Text(f"  score {report.score}/100", style="bold")

    title = Text.assemble(verdict_text, score_text)

    body = Text()
    if report.skill_name:
        body.append("skill: ", style="dim")
        body.append(f"{report.skill_name}\n", style="bold")
    body.append("path:  ", style="dim")
    body.append(f"{report.skill_root}\n")
    body.append("files: ", style="dim")
    body.append(f"{report.files_scanned} scanned, {len(report.findings)} findings")

    return Panel(
        body,
        title=title,
        border_style=_VERDICT_STYLE[report.verdict],
        padding=(1, 2),
    )


def _build_summary_table(report: Report) -> Table:
    table = Table(
        title="Severity breakdown",
        title_style="bold",
        show_header=True,
        header_style="bold",
        expand=False,
    )
    table.add_column("Severity", justify="left")
    table.add_column("Count", justify="right")
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = report.severity_counts.get(sev, 0)
        style = _SEVERITY_STYLE[sev] if count else "dim"
        table.add_row(
            Text(sev.value.upper(), style=style),
            Text(str(count), style=style),
        )
    return table


def _build_finding_panel(f: Finding) -> Panel:
    sev_style = _SEVERITY_STYLE[f.severity]
    # Low-confidence findings are visually muted so they don't read as urgent
    # as a confident hit of the same severity.
    border_style = "dim" if f.confidence is Confidence.LOW else sev_style
    conf_suffix = (
        f"  ·{f.confidence.value} confidence"
        if f.confidence is not Confidence.HIGH
        else ""
    )
    title = Text.assemble(
        (f"{f.severity.value.upper():<8}", sev_style),
        (f" L{f.layer}  ", "dim"),
        (f.rule_id, "bold"),
        ("  ", ""),
        (f.name, ""),
        (conf_suffix, "dim italic"),
    )

    body = Text()
    body.append("location: ", style="dim")
    body.append(f"{f.path}:{f.line}:{f.column}\n")
    body.append("category: ", style="dim")
    body.append(f"{f.category}\n")
    if f.confidence is not Confidence.HIGH:
        body.append("context:  ", style="dim")
        reason = _confidence_reason_text(f.confidence_reason)
        body.append(f"{f.confidence.value} confidence — {reason}\n", style="dim italic")
    body.append("snippet:  ", style="dim")
    body.append(f"{f.snippet}\n", style="white")
    body.append("why:      ", style="dim")
    body.append(f"{f.description}\n")
    body.append("fix:      ", style="dim")
    body.append(f.recommendation, style="green")

    return Panel(body, title=title, border_style=border_style, padding=(0, 1))


def _confidence_reason_text(reason: str | None) -> str:
    from skillscan.confidence import REASON_TEXT

    if reason is None:
        return "context lowers how likely this reflects the skill's real behavior"
    return REASON_TEXT.get(reason, reason)
