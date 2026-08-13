from __future__ import annotations

import json
from pathlib import Path

import pytest

from skillscan.core.finding import Finding, Severity
from skillscan.loader import Skill
from skillscan.report import (
    HIGH_RISK_THRESHOLD,
    MAX_SCORE,
    SEVERITY_WEIGHTS,
    Report,
    Verdict,
    compute_score,
    compute_verdict,
    render_json,
)

FIXTURES = Path(__file__).parent / "fixtures"
CLEAN_SKILL = FIXTURES / "clean_skill"


def _f(severity: Severity, rule_id: str = "L1-test", layer: int = 1) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category="test",
        name="test rule",
        path=Path("a.py"),
        line=1,
        column=1,
        snippet="snippet",
        match="match",
        description="desc",
        recommendation="reco",
        layer=layer,
    )


# ----------------------- compute_score -----------------------


def test_compute_score_empty_is_zero():
    assert compute_score([]) == 0


def test_compute_score_sums_weights():
    findings = [_f(Severity.LOW), _f(Severity.MEDIUM), _f(Severity.HIGH)]
    expected = (
        SEVERITY_WEIGHTS[Severity.LOW]
        + SEVERITY_WEIGHTS[Severity.MEDIUM]
        + SEVERITY_WEIGHTS[Severity.HIGH]
    )
    assert compute_score(findings) == expected


def test_compute_score_info_does_not_contribute():
    assert compute_score([_f(Severity.INFO)] * 10) == 0


def test_compute_score_caps_at_max():
    # Ten criticals would otherwise blow past MAX_SCORE.
    findings = [_f(Severity.CRITICAL, rule_id=f"L1-c-{i}") for i in range(10)]
    assert compute_score(findings) == MAX_SCORE


def test_severity_weights_are_monotonic():
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    weights = [SEVERITY_WEIGHTS[s] for s in order]
    assert weights == sorted(weights)
    assert SEVERITY_WEIGHTS[Severity.CRITICAL] >= HIGH_RISK_THRESHOLD, (
        "one critical must be enough to reach high_risk on its own"
    )


# ----------------------- compute_verdict -----------------------


def test_verdict_clean_for_no_findings():
    assert compute_verdict(0, []) is Verdict.CLEAN


def test_verdict_review_for_low_severity():
    findings = [_f(Severity.LOW)]
    assert compute_verdict(compute_score(findings), findings) is Verdict.REVIEW


def test_verdict_review_for_single_medium():
    findings = [_f(Severity.MEDIUM)]
    assert compute_verdict(compute_score(findings), findings) is Verdict.REVIEW


def test_verdict_high_risk_for_critical():
    findings = [_f(Severity.CRITICAL)]
    assert compute_verdict(compute_score(findings), findings) is Verdict.HIGH_RISK


def test_verdict_high_risk_when_score_passes_threshold():
    # Two highs cross the threshold without any critical.
    findings = [_f(Severity.HIGH, rule_id="L1-h-1"), _f(Severity.HIGH, rule_id="L1-h-2")]
    score = compute_score(findings)
    assert score >= HIGH_RISK_THRESHOLD
    assert compute_verdict(score, findings) is Verdict.HIGH_RISK


def test_verdict_review_for_single_high():
    findings = [_f(Severity.HIGH)]
    score = compute_score(findings)
    assert score < HIGH_RISK_THRESHOLD
    assert compute_verdict(score, findings) is Verdict.REVIEW


def test_verdict_only_info_stays_clean():
    # INFO is purely advisory — a "verified against known-good list" or
    # "OSV unreachable" note should not turn a CLEAN scan into REVIEW.
    findings = [_f(Severity.INFO)]
    assert compute_verdict(compute_score(findings), findings) is Verdict.CLEAN


# ----------------------- Report.build -----------------------


def test_report_build_on_clean_skill():
    with Skill.load(CLEAN_SKILL) as skill:
        report = Report.build(skill, [])
    assert report.score == 0
    assert report.verdict is Verdict.CLEAN
    assert report.findings == ()
    assert report.skill_name == "clean-skill"
    assert report.files_scanned == len(list((CLEAN_SKILL).iterdir())) or report.files_scanned > 0


def test_report_build_aggregates_findings(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: x\ndescription: x\n---\nbody\n", encoding="utf-8"
    )
    with Skill.load(tmp_path) as skill:
        findings = [_f(Severity.CRITICAL), _f(Severity.LOW)]
        report = Report.build(skill, findings)

    assert len(report.findings) == 2
    # Findings sorted: critical before low.
    assert report.findings[0].severity is Severity.CRITICAL
    assert report.findings[1].severity is Severity.LOW
    assert report.severity_counts[Severity.CRITICAL] == 1
    assert report.severity_counts[Severity.LOW] == 1
    assert report.verdict is Verdict.HIGH_RISK


# ----------------------- render_json -----------------------


def test_render_json_round_trips(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: x\ndescription: x\n---\nbody\n", encoding="utf-8"
    )
    with Skill.load(tmp_path) as skill:
        findings = [_f(Severity.HIGH, rule_id="L1-h-1")]
        report = Report.build(skill, findings)

    payload = json.loads(render_json(report))

    assert payload["schema_version"] == 1
    assert payload["verdict"] == report.verdict.value
    assert payload["score"] == report.score
    assert payload["disclaimer"]  # not empty
    assert payload["skill"]["name"] == "x"
    assert payload["skill"]["files_scanned"] == report.files_scanned

    assert len(payload["findings"]) == 1
    finding = payload["findings"][0]
    for key in (
        "rule_id",
        "layer",
        "severity",
        "category",
        "name",
        "location",
        "snippet",
        "match",
        "description",
        "recommendation",
    ):
        assert key in finding, f"missing {key} in serialized finding"
    assert finding["location"]["line"] == 1
    assert finding["location"]["column"] == 1


def test_render_json_severity_counts_include_all_levels(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: x\ndescription: x\n---\nbody\n", encoding="utf-8"
    )
    with Skill.load(tmp_path) as skill:
        report = Report.build(skill, [])
    payload = json.loads(render_json(report))
    # Every severity level appears in the counts, even when zero.
    assert set(payload["severity_counts"].keys()) == {s.value for s in Severity}


# ----------------------- render_text smoke -----------------------


def test_render_text_smoke(tmp_path):
    """The text renderer must run without raising, on both empty and populated reports."""
    from io import StringIO

    from rich.console import Console

    from skillscan.report import render_text

    (tmp_path / "SKILL.md").write_text(
        "---\nname: x\ndescription: x\n---\nbody\n", encoding="utf-8"
    )
    with Skill.load(tmp_path) as skill:
        empty = Report.build(skill, [])
        populated = Report.build(skill, [_f(Severity.CRITICAL)])

    for report in (empty, populated):
        buf = StringIO()
        console = Console(file=buf, width=120, force_terminal=False)
        render_text(report, console=console)
        out = buf.getvalue()
        assert "Heuristic" in out  # disclaimer always shown


@pytest.mark.parametrize(
    ("severity", "expected_verdict"),
    [
        (Severity.INFO, Verdict.CLEAN),
        (Severity.LOW, Verdict.REVIEW),
        (Severity.MEDIUM, Verdict.REVIEW),
        (Severity.HIGH, Verdict.REVIEW),
        (Severity.CRITICAL, Verdict.HIGH_RISK),
    ],
)
def test_single_finding_verdict_table(severity, expected_verdict):
    findings = [_f(severity)]
    score = compute_score(findings)
    assert compute_verdict(score, findings) is expected_verdict
