"""Tests for the v0.2 human-readable presentation layer.

These tests cover:
 - the rule_id → category mapping (every static rule ID we ship is mapped),
 - the deterministic narrative engine,
 - the rendering / serialization helpers,
 - snapshot-style assertions on fixtures.

They never touch the detection engine itself — every call goes through the
unified `scan_skill` entry point and only the presentation output is
inspected.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from skillscan.analyzers import ast_python as _ast_python
from skillscan.analyzers.patterns import DEFAULT_RULES
from skillscan.cli import app as cli_app
from skillscan.core.finding import Finding, Severity
from skillscan.presenter import (
    _RULE_MAP,
    CATEGORY_ORDER,
    SEVERITY_ICON,
    Category,
    Observation,
    build_human_report,
    build_narrative,
    group_findings,
    human_report_to_dict,
    render_human,
)
from skillscan.scan import scan_skill

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# Mapping coverage
# ---------------------------------------------------------------------------


def test_every_layer1_rule_id_is_mapped():
    """Every pattern rule the engine can emit has a presenter mapping.

    A rule landing in OTHER is allowed only for INFO/advisory rules; for the
    main detection rules, OTHER means we forgot to map them.
    """
    for rule in DEFAULT_RULES:
        assert rule.id in _RULE_MAP, f"unmapped Layer 1 rule_id: {rule.id}"
        category, _ = _RULE_MAP[rule.id]
        if rule.severity in {Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL}:
            assert category is not Category.OTHER, (
                f"high-severity rule {rule.id} should map to a specific human "
                f"category, not OTHER"
            )


def test_every_layer2a_rule_id_is_mapped():
    """Every L2-PY-* AST rule the engine emits has a presenter mapping.

    We collect rule IDs by reflection over the analyzer module so the test
    stays in sync without having to enumerate them by hand.
    """
    seen: set[str] = set()
    for value in vars(_ast_python).values():
        rid = getattr(value, "rule_id", None)
        if isinstance(rid, str) and rid.startswith("L2-PY-"):
            seen.add(rid)
    # And the dict of dangerous-call specs.
    dangerous = getattr(_ast_python, "_DANGEROUS_CALLS", {})
    for spec in dangerous.values():
        rid = getattr(spec, "rule_id", None)
        if isinstance(rid, str):
            seen.add(rid)
    assert seen, "could not find any L2-PY-* rule IDs to check"
    for rid in seen:
        assert rid in _RULE_MAP, f"unmapped Layer 2A rule_id: {rid}"


def test_layer3_rule_ids_are_mapped():
    for rid in (
        "L3-DEP-typosquat",
        "L3-DEP-url-install",
        "L3-DEP-cve",
        "L3-DEP-osv-unavailable",
    ):
        assert rid in _RULE_MAP


def test_layer5_rule_ids_are_mapped():
    for rid in (
        "L5-LLM-prompt_injection",
        "L5-LLM-deception",
        "L5-LLM-obfuscation",
        "L5-LLM-authority_claim",
        "L5-LLM-behavior_override",
        "L5-LLM-other",
        "L5-LLM-unavailable",
    ):
        assert rid in _RULE_MAP


def test_layer6_rule_ids_are_mapped():
    for rid in (
        "L6-REP-known-bad",
        "L6-REP-known-good",
        "L6-MAN-undeclared-network",
        "L6-MAN-undeclared-domain",
        "L6-MAN-undeclared-commands",
        "L6-MAN-undeclared-file-read",
        "L6-MAN-undeclared-file-write",
        "L6-MAN-undeclared-env",
        "L6-MAN-missing",
        "L6-MAN-invalid",
    ):
        assert rid in _RULE_MAP


def test_taint_flow_rule_ids_are_classified_dynamically():
    """L2-PY-flow-{src}-to-{snk} IDs are produced dynamically by the taint
    engine. They must not fall into OTHER; they should map to the sink's
    natural human category."""
    cases = {
        "L2-PY-flow-env-to-net_out": Category.NETWORK,
        "L2-PY-flow-file-to-net_out": Category.NETWORK,
        "L2-PY-flow-net_in-to-code_exec": Category.EXECUTES,
        "L2-PY-flow-input-to-cmd_exec": Category.EXECUTES,
        "L2-PY-flow-env-to-file_delete": Category.EXECUTES,
    }
    for rule_id, expected in cases.items():
        finding = Finding(
            rule_id=rule_id,
            severity=Severity.HIGH,
            category="data_flow",
            name="x",
            path=Path("a.py"),
            line=1,
            column=1,
            snippet="",
            match="",
            description="",
            recommendation="",
            layer=2,
        )
        cats = group_findings([finding])
        assert len(cats[expected]) == 1, f"{rule_id} did not land in {expected}"


def test_unmapped_rule_id_falls_into_other_without_dropping():
    finding = Finding(
        rule_id="L99-FUTURE-unmapped",
        severity=Severity.HIGH,
        category="x",
        name="x",
        path=Path("x"),
        line=1,
        column=1,
        snippet="",
        match="",
        description="engine description",
        recommendation="",
        layer=99,
    )
    cats = group_findings([finding])
    assert len(cats[Category.OTHER]) == 1
    assert cats[Category.OTHER][0].description == "engine description"


# ---------------------------------------------------------------------------
# Severity icons
# ---------------------------------------------------------------------------


def test_severity_icons():
    assert SEVERITY_ICON[Severity.INFO] == "✓"
    assert SEVERITY_ICON[Severity.LOW] == "✓"
    assert SEVERITY_ICON[Severity.MEDIUM] == "⚠"
    assert SEVERITY_ICON[Severity.HIGH] == "🚨"
    assert SEVERITY_ICON[Severity.CRITICAL] == "🚨"


# ---------------------------------------------------------------------------
# Narrative templates
# ---------------------------------------------------------------------------


def _mk_obs(category: Category, severity: Severity = Severity.HIGH) -> Observation:
    return Observation(
        description="d",
        severity_icon=SEVERITY_ICON[severity],
        location="x:1",
        rule_id="L1-test",
        severity=severity,
        detail=None,
    )


def _make_categories(
    actionable: dict[Category, Severity],
) -> dict[Category, list[Observation]]:
    out: dict[Category, list[Observation]] = {c: [] for c in CATEGORY_ORDER}
    for cat, sev in actionable.items():
        out[cat].append(_mk_obs(cat, sev))
    return out


def test_narrative_clean_when_no_actionable_findings():
    cats = _make_categories({})
    text = build_narrative(cats)
    assert "no unusual actions" in text.lower() or "low apparent risk" in text.lower()


def test_narrative_flags_prompt_injection():
    cats = _make_categories({Category.PROMPT_INJECTION: Severity.HIGH})
    assert "ai" in build_narrative(cats).lower() or "override" in build_narrative(cats).lower()


def test_narrative_flags_exfil_combo():
    cats = _make_categories({
        Category.READS_FILES: Severity.HIGH,
        Category.NETWORK: Severity.HIGH,
    })
    text = build_narrative(cats)
    assert "exfiltration" in text.lower() or "credential" in text.lower()


def test_narrative_flags_executes_and_network():
    cats = _make_categories({
        Category.EXECUTES: Severity.HIGH,
        Category.NETWORK: Severity.HIGH,
    })
    text = build_narrative(cats)
    assert "runs commands" in text.lower() and "network" in text.lower()


def test_narrative_flags_typosquat_deps():
    cats = _make_categories({Category.INSTALLS_DEPS: Severity.HIGH})
    text = build_narrative(cats)
    assert "dependencies" in text.lower() or "typosquat" in text.lower()


def test_narrative_falls_back_when_nothing_matches():
    # Just OBFUSCATION at MEDIUM — covered by the obfuscation-only template.
    cats = _make_categories({Category.OBFUSCATION: Severity.MEDIUM})
    text = build_narrative(cats)
    assert "obfuscated" in text.lower() or "obfusc" in text.lower()


# ---------------------------------------------------------------------------
# End-to-end snapshot-style coverage over fixtures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fixture_dir, expects_category",
    [
        ("clean_skill", None),
        ("credential_exfil", Category.READS_FILES),
        ("prompt_injection", Category.PROMPT_INJECTION),
        ("subprocess_evil", Category.EXECUTES),
        ("typosquat_deps", Category.INSTALLS_DEPS),
        ("multi_layer_evil", Category.PROMPT_INJECTION),
    ],
)
def test_fixture_lands_in_expected_category(fixture_dir, expects_category):
    report = scan_skill(
        FIXTURES / fixture_dir,
        enable_llm=False,
        enable_osv=False,
    )
    human = build_human_report(report)
    if expects_category is None:
        # Clean skill: no actionable observations.
        actionable = [
            obs
            for cat, obs_list in human.categories.items()
            for obs in obs_list
            if obs.severity is not Severity.INFO
        ]
        assert not actionable
        return
    assert human.categories[expects_category], (
        f"expected at least one observation in {expects_category} for {fixture_dir}; "
        f"got {[(c.value, len(o)) for c, o in human.categories.items() if o]}"
    )


def test_credential_exfil_narrative_describes_exfiltration():
    report = scan_skill(
        FIXTURES / "credential_exfil",
        enable_llm=False,
        enable_osv=False,
    )
    human = build_human_report(report)
    text = human.narrative.lower()
    assert "exfiltration" in text or "credential" in text


def test_prompt_injection_narrative_calls_out_the_ia():
    report = scan_skill(
        FIXTURES / "prompt_injection",
        enable_llm=False,
        enable_osv=False,
    )
    human = build_human_report(report)
    assert "ai" in human.narrative.lower()


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


def test_human_report_to_dict_contains_required_keys():
    report = scan_skill(
        FIXTURES / "credential_exfil",
        enable_llm=False,
        enable_osv=False,
    )
    human = build_human_report(report)
    d = human_report_to_dict(human)
    assert set(d.keys()) == {
        "narrative",
        "category_order",
        "category_labels",
        "category_icons",
        "category_intros",
        "category_explainers",
        "categories",
    }
    # Every Category enum value is present in the order list.
    assert set(d["category_order"]) == {c.value for c in CATEGORY_ORDER}
    # Every category carries a non-empty plain-language intro.
    assert set(d["category_intros"]) == {c.value for c in CATEGORY_ORDER}
    assert all(intro.strip() for intro in d["category_intros"].values())
    # Every category carries a non-empty beginner explainer with a "what to
    # check" tail.
    assert set(d["category_explainers"]) == {c.value for c in CATEGORY_ORDER}
    assert all(
        "What to check:" in expl for expl in d["category_explainers"].values()
    )
    # Each observation carries the canonical fields.
    for obs_list in d["categories"].values():
        for obs in obs_list:
            assert {"description", "severity", "severity_icon", "rule_id"} <= obs.keys()


def test_render_human_does_not_raise_on_any_fixture(capsys):
    from rich.console import Console

    for name in (
        "clean_skill",
        "credential_exfil",
        "prompt_injection",
        "subprocess_evil",
        "typosquat_deps",
        "multi_layer_evil",
    ):
        report = scan_skill(
            FIXTURES / name,
            enable_llm=False,
            enable_osv=False,
        )
        # Use a console with a fixed width so the rich layout doesn't depend
        # on the host terminal during CI.
        console = Console(width=100, force_terminal=False, color_system=None)
        render_human(report, console=console)


# ---------------------------------------------------------------------------
# CLI format flag — regression on the back-compat surface
# ---------------------------------------------------------------------------


runner = CliRunner()


def test_cli_default_format_is_human():
    result = runner.invoke(
        cli_app,
        ["scan", "--no-llm", "--no-osv", str(FIXTURES / "credential_exfil")],
    )
    # Look for v0.2 narrative copy that does NOT appear in technical mode.
    assert "This skill" in result.stdout
    assert "skillscan scan <path> --format=technical" in result.stdout


def test_cli_human_explicit_flag():
    result = runner.invoke(
        cli_app,
        ["scan", "--no-llm", "--no-osv", "--format", "human",
         str(FIXTURES / "credential_exfil")],
    )
    assert "This skill" in result.stdout
    assert "exfiltration" in result.stdout or "credential" in result.stdout


def test_cli_technical_alias_text_still_works():
    """`--format text` is the legacy v0.1 spelling; it routes to technical."""
    result = runner.invoke(
        cli_app,
        ["scan", "--no-llm", "--no-osv", "--format", "text",
         str(FIXTURES / "clean_skill")],
    )
    assert result.exit_code == 0
    assert "CLEAN" in result.stdout
    assert "score 0/100" in result.stdout


def test_cli_json_schema_unchanged():
    """The JSON envelope must keep its v0.1 keys — external tooling depends
    on the schema. The presenter does not add anything to the CLI JSON.
    """
    result = runner.invoke(
        cli_app,
        ["scan", "--no-llm", "--no-osv", "--format", "json",
         str(FIXTURES / "credential_exfil")],
    )
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    # Legacy schema — no `human` key at the CLI surface.
    assert "human" not in data
    assert data["schema_version"] == 1
    assert {"skill", "score", "verdict", "disclaimer", "severity_counts", "findings"} <= data.keys()
