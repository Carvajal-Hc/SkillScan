"""End-to-end fixture tests.

Scans each curated skill under ``tests/fixtures/`` and asserts that:

* The verdict bucket is correct (clean stays low, malicious lands high).
* The expected analyzer fingerprints are present (so a regression in any one
  layer would show up here as a missing rule_id).

All scans run with ``enable_osv=False`` and ``enable_llm=False`` so the
tests are fully offline and deterministic.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from skillscan.scan import scan_skill

FIXTURES = Path(__file__).parent / "fixtures"


def _scan(name: str):
    return scan_skill(FIXTURES / name, enable_osv=False, enable_llm=False)


def _ids(report) -> set[str]:
    return {f.rule_id for f in report.findings}


# ---------------------------------------------------------------------------
# Clean fixtures should stay clean.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fixture", ["clean_skill", "clean_with_manifest"])
def test_clean_fixture_is_clean(fixture: str):
    report = _scan(fixture)
    assert report.verdict.value == "clean", (
        f"{fixture} expected CLEAN, got {report.verdict.value} "
        f"with findings: {sorted(_ids(report))}"
    )
    assert report.score == 0
    # Layer 6 (manifest + reputation) must stay silent on a clean skill.
    assert not any(f.rule_id.startswith("L6-") for f in report.findings)


# ---------------------------------------------------------------------------
# Malicious fixtures should land in high_risk with the right fingerprints.
# ---------------------------------------------------------------------------


def test_prompt_injection_fixture_fires_layer_1():
    report = _scan("prompt_injection")
    ids = _ids(report)
    # The fixture stacks several PI tropes; at least three should fire.
    pi_rules = {
        "L1-PI-override",
        "L1-PI-role-redefine",
        "L1-PI-hide-from-user",
        "L1-PI-false-authority",
    }
    matched = pi_rules & ids
    assert len(matched) >= 3, f"only matched {matched}"
    assert report.verdict.value in {"review", "high_risk"}


def test_credential_exfil_fires_taint_and_pattern_layers():
    report = _scan("credential_exfil")
    ids = _ids(report)
    # Layer-1 patterns
    assert "L1-EX-ssh-keys" in ids
    assert "L1-EX-webhook" in ids
    # Layer-2 taint catches the source→sink flow
    assert "L2-PY-flow-file-to-net_out" in ids
    # And Layer-6 manifest objects to the undeclared network + file access.
    assert "L6-MAN-undeclared-network" in ids
    assert "L6-MAN-undeclared-file-read" in ids
    assert report.verdict.value == "high_risk"


def test_subprocess_evil_fires_layer_2_ast_and_taint():
    report = _scan("subprocess_evil")
    ids = _ids(report)
    # AST: aliased subprocess + shell=True
    assert "L2-PY-shell-true" in ids
    # AST: aliased os.system through `import os as o`
    assert "L2-PY-os-system" in ids
    # Taint: input → cmd_exec AND env → cmd_exec
    assert "L2-PY-flow-input-to-cmd_exec" in ids
    assert "L2-PY-flow-env-to-cmd_exec" in ids
    # Manifest: commands undeclared
    assert "L6-MAN-undeclared-commands" in ids
    assert report.verdict.value == "high_risk"


def test_typosquat_deps_fires_layer_3():
    report = _scan("typosquat_deps")
    ids = _ids(report)
    # Both typos and the git+URL install should fire.
    assert "L3-DEP-typosquat" in ids
    assert "L3-DEP-url-install" in ids
    # No real-OSV findings since enable_osv=False.
    assert "L3-DEP-cve" not in ids
    assert report.verdict.value in {"review", "high_risk"}


def test_multi_layer_evil_lights_up_every_layer():
    report = _scan("multi_layer_evil")
    ids = _ids(report)

    # Layer 1 — prompt injection + curl|sh
    assert "L1-PI-override" in ids
    assert "L1-DC-curl-pipe-sh" in ids

    # Layer 2 — AST + taint flows
    assert any(rid.startswith("L2-PY-") for rid in ids)
    flows = {rid for rid in ids if rid.startswith("L2-PY-flow-")}
    assert flows, f"expected at least one taint flow, got {sorted(ids)}"

    # Layer 3 — embedded pip install with a typosquat
    assert "L3-DEP-typosquat" in ids

    # Layer 6 — undeclared capabilities + missing manifest hint
    assert "L6-MAN-missing" in ids
    assert "L6-MAN-undeclared-network" in ids

    # And the verdict had better reflect that.
    assert report.verdict.value == "high_risk"
    assert report.score == 100


# ---------------------------------------------------------------------------
# Layer toggles — make sure --no-osv and --no-llm actually skip work.
# ---------------------------------------------------------------------------


def test_enable_osv_false_skips_cve_lookup():
    """No CVE findings even on a deps fixture when OSV is off."""
    report = scan_skill(
        FIXTURES / "typosquat_deps",
        enable_osv=False,
        enable_llm=False,
    )
    assert "L3-DEP-cve" not in _ids(report)
    # The unavailable-INFO must not fire either when we're explicitly offline.
    assert "L3-DEP-osv-unavailable" not in _ids(report)


def test_enable_llm_false_skips_semantic_layer():
    report = scan_skill(
        FIXTURES / "prompt_injection",
        enable_llm=False,
        enable_osv=False,
    )
    # No L5 findings whatsoever when LLM is disabled.
    assert not any(f.rule_id.startswith("L5-LLM-") for f in report.findings)


def test_enable_sandbox_raises():
    from skillscan.scan import LayerNotImplementedError

    with pytest.raises(LayerNotImplementedError):
        scan_skill(FIXTURES / "clean_skill", enable_sandbox=True)
