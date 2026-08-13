from __future__ import annotations

import json
from pathlib import Path
from textwrap import dedent

import pytest

from skillscan.loader import Skill
from skillscan.reputation import (
    BAD_FILENAME,
    GOOD_FILENAME,
    LocalReputation,
    ReputationRecord,
    ReputationSource,
    ReputationVerdict,
    analyze,
    hash_skill,
)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _make_skill(tmp_path: Path, files: dict[str, str]) -> Path:
    if "SKILL.md" not in files:
        files = {
            "SKILL.md": "---\nname: t\ndescription: t\n---\nbody\n",
            **files,
        }
    for name, body in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dedent(body).lstrip("\n"), encoding="utf-8")
    return tmp_path


def _hash(tmp_path: Path) -> str:
    with Skill.load(tmp_path) as skill:
        return hash_skill(skill)


# ---------------------------------------------------------------------------
# hash_skill — determinism + content sensitivity.
# ---------------------------------------------------------------------------


def test_hash_is_deterministic_across_runs(tmp_path: Path):
    _make_skill(tmp_path, {"helper.py": "print('hi')\n"})
    a = _hash(tmp_path)
    b = _hash(tmp_path)
    assert a == b


def test_hash_is_sha256_hex(tmp_path: Path):
    _make_skill(tmp_path, {})
    h = _hash(tmp_path)
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)


def test_hash_changes_when_content_changes(tmp_path: Path, tmp_path_factory):
    _make_skill(tmp_path, {"x.py": "v1\n"})
    a = _hash(tmp_path)

    other = tmp_path_factory.mktemp("v2")
    _make_skill(other, {"x.py": "v2\n"})
    b = _hash(other)

    assert a != b


def test_hash_changes_when_file_added(tmp_path: Path, tmp_path_factory):
    _make_skill(tmp_path, {"x.py": "same\n"})
    a = _hash(tmp_path)

    other = tmp_path_factory.mktemp("with_extra")
    _make_skill(other, {"x.py": "same\n", "extra.py": "new\n"})
    b = _hash(other)

    assert a != b


def test_hash_independent_of_file_discovery_order(tmp_path: Path, tmp_path_factory):
    """The skill loader walks the filesystem; reproducibility must not depend
    on the order the OS returns entries in."""
    # Two skills, same contents, files created in opposite order.
    a_dir = tmp_path_factory.mktemp("a")
    _make_skill(a_dir, {"z.py": "z\n", "a.py": "a\n", "m.py": "m\n"})

    b_dir = tmp_path_factory.mktemp("b")
    _make_skill(b_dir, {"a.py": "a\n", "m.py": "m\n", "z.py": "z\n"})

    assert _hash(a_dir) == _hash(b_dir)


def test_hash_independent_of_directory_name(tmp_path: Path, tmp_path_factory):
    """The hash is over relative paths, so the containing dir's name doesn't
    matter — two copies under different names hash identically."""
    a_dir = tmp_path_factory.mktemp("renamed-one")
    b_dir = tmp_path_factory.mktemp("renamed-two")
    contents = {"helper.py": "print(1)\n", "data.txt": "hello\n"}
    _make_skill(a_dir, contents)
    _make_skill(b_dir, contents)
    assert _hash(a_dir) == _hash(b_dir)


def test_hash_skips_git_directory(tmp_path: Path):
    """The loader excludes .git/, so a hash should not change when that dir
    gets new files."""
    _make_skill(tmp_path, {"helper.py": "x\n"})
    a = _hash(tmp_path)

    # Add some "git noise".
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    b = _hash(tmp_path)

    assert a == b


# ---------------------------------------------------------------------------
# LocalReputation — loading.
# ---------------------------------------------------------------------------


def _write_good(tmp_path: Path, records: list[dict]) -> Path:
    p = tmp_path / GOOD_FILENAME
    p.write_text(json.dumps(records), encoding="utf-8")
    return p


def _write_bad(tmp_path: Path, records: list[dict]) -> Path:
    p = tmp_path / BAD_FILENAME
    p.write_text(json.dumps(records), encoding="utf-8")
    return p


def test_local_reputation_lookup_known_good(tmp_path: Path):
    good = _write_good(tmp_path, [
        {"sha256": "a" * 64, "name": "verified-helper", "source": "anthropic"},
    ])
    bad = tmp_path / BAD_FILENAME  # absent
    rep = LocalReputation(good_path=good, bad_path=bad)

    r = rep.lookup("a" * 64)
    assert r is not None
    assert r.verdict is ReputationVerdict.KNOWN_GOOD
    assert r.name == "verified-helper"
    assert r.source == "anthropic"


def test_local_reputation_lookup_known_bad(tmp_path: Path):
    good = tmp_path / GOOD_FILENAME
    bad = _write_bad(tmp_path, [
        {"sha256": "b" * 64, "name": "malware-2025", "reason": "exfiltrates ssh keys"},
    ])
    rep = LocalReputation(good_path=good, bad_path=bad)

    r = rep.lookup("b" * 64)
    assert r is not None
    assert r.verdict is ReputationVerdict.KNOWN_BAD
    assert r.reason == "exfiltrates ssh keys"


def test_local_reputation_lookup_unknown_returns_none(tmp_path: Path):
    _write_good(tmp_path, [])
    _write_bad(tmp_path, [])
    rep = LocalReputation(good_path=tmp_path / GOOD_FILENAME, bad_path=tmp_path / BAD_FILENAME)
    assert rep.lookup("0" * 64) is None


def test_local_reputation_bad_takes_precedence_over_good(tmp_path: Path):
    sha = "c" * 64
    _write_good(tmp_path, [{"sha256": sha, "name": "good"}])
    _write_bad(tmp_path, [{"sha256": sha, "name": "bad", "reason": "compromised"}])
    rep = LocalReputation(good_path=tmp_path / GOOD_FILENAME, bad_path=tmp_path / BAD_FILENAME)

    r = rep.lookup(sha)
    assert r is not None and r.verdict is ReputationVerdict.KNOWN_BAD


def test_local_reputation_lookup_is_case_insensitive(tmp_path: Path):
    _write_good(tmp_path, [{"sha256": "abcdef" + "0" * 58}])
    rep = LocalReputation(good_path=tmp_path / GOOD_FILENAME, bad_path=tmp_path / BAD_FILENAME)
    # Same hash with mixed case input.
    r = rep.lookup("ABCDEF" + "0" * 58)
    assert r is not None


def test_local_reputation_missing_files_tolerated(tmp_path: Path):
    rep = LocalReputation(good_path=tmp_path / "nope.json", bad_path=tmp_path / "also-nope.json")
    assert rep.lookup("d" * 64) is None  # no crash, just no result


def test_local_reputation_malformed_json_tolerated(tmp_path: Path):
    (tmp_path / GOOD_FILENAME).write_text("{not json", encoding="utf-8")
    (tmp_path / BAD_FILENAME).write_text("not even close [", encoding="utf-8")
    rep = LocalReputation(good_path=tmp_path / GOOD_FILENAME, bad_path=tmp_path / BAD_FILENAME)
    assert rep.lookup("e" * 64) is None


def test_local_reputation_accepts_hash_alias_key(tmp_path: Path):
    """`hash` is accepted as an alias for `sha256` so terse curated lists work."""
    p = tmp_path / GOOD_FILENAME
    p.write_text(json.dumps([{"hash": "f" * 64, "name": "x"}]), encoding="utf-8")
    rep = LocalReputation(good_path=p, bad_path=tmp_path / BAD_FILENAME)
    assert rep.lookup("f" * 64) is not None


def test_local_reputation_ignores_malformed_entries(tmp_path: Path):
    p = tmp_path / GOOD_FILENAME
    p.write_text(
        json.dumps([
            "not a dict",
            {"name": "missing-hash"},
            {"sha256": "", "name": "empty-hash"},
            {"sha256": "0" * 64, "name": "good-one"},
        ]),
        encoding="utf-8",
    )
    rep = LocalReputation(good_path=p, bad_path=tmp_path / BAD_FILENAME)
    # Only the well-formed entry survives.
    assert rep.lookup("0" * 64) is not None


def test_local_reputation_top_level_not_list_is_ignored(tmp_path: Path):
    p = tmp_path / GOOD_FILENAME
    p.write_text(json.dumps({"sha256": "a" * 64}), encoding="utf-8")  # object, not list
    rep = LocalReputation(good_path=p, bad_path=tmp_path / BAD_FILENAME)
    assert rep.lookup("a" * 64) is None


# ---------------------------------------------------------------------------
# ReputationSource interface — custom implementations.
# ---------------------------------------------------------------------------


class _FakeSource(ReputationSource):
    def __init__(self, table: dict[str, ReputationRecord]):
        self.table = table
        self.calls: list[str] = []

    def lookup(self, sha256: str) -> ReputationRecord | None:
        self.calls.append(sha256)
        return self.table.get(sha256)


def test_default_reputation_source_returns_none():
    # The base class is a real, instantiable no-op.
    src = ReputationSource()
    assert src.lookup("any") is None


def test_custom_source_is_used_by_analyze(tmp_path: Path):
    _make_skill(tmp_path, {})
    with Skill.load(tmp_path) as skill:
        sha = hash_skill(skill)
        fake = _FakeSource({
            sha: ReputationRecord(
                verdict=ReputationVerdict.KNOWN_GOOD,
                sha256=sha,
                name="custom",
            ),
        })
        findings = analyze(skill, source=fake)
    assert fake.calls == [sha]
    assert len(findings) == 1
    assert findings[0].rule_id == "L6-REP-known-good"


# ---------------------------------------------------------------------------
# analyze() — end-to-end finding shape.
# ---------------------------------------------------------------------------


def test_analyze_emits_critical_for_known_bad(tmp_path: Path):
    _make_skill(tmp_path, {"helper.py": "print(1)\n"})
    with Skill.load(tmp_path) as skill:
        sha = hash_skill(skill)
        fake = _FakeSource({
            sha: ReputationRecord(
                verdict=ReputationVerdict.KNOWN_BAD,
                sha256=sha,
                name="evil-skill-1",
                reason="exfiltrates ~/.ssh to attacker.com",
                source="curated-list",
            ),
        })
        findings = analyze(skill, source=fake)

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "L6-REP-known-bad"
    assert f.severity.value == "critical"
    assert f.layer == 6
    assert f.category == "reputation"
    assert sha in f.description
    assert "evil-skill-1" in f.description
    assert "exfiltrates" in f.description


def test_analyze_emits_info_for_known_good(tmp_path: Path):
    _make_skill(tmp_path, {})
    with Skill.load(tmp_path) as skill:
        sha = hash_skill(skill)
        fake = _FakeSource({
            sha: ReputationRecord(
                verdict=ReputationVerdict.KNOWN_GOOD,
                sha256=sha,
                name="official-helper",
            ),
        })
        findings = analyze(skill, source=fake)

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "L6-REP-known-good"
    assert f.severity.value == "info"
    assert f.layer == 6
    # Verification is positive but advisory — must not drown out other findings.
    assert "verification" in f.description.lower() or "verified" in f.description.lower()


def test_analyze_silent_when_hash_unknown(tmp_path: Path):
    _make_skill(tmp_path, {"helper.py": "ok\n"})
    with Skill.load(tmp_path) as skill:
        findings = analyze(skill, source=_FakeSource({}))
    assert findings == []


# ---------------------------------------------------------------------------
# Environment-variable override for the default directory.
# ---------------------------------------------------------------------------


def test_env_var_overrides_default_reputation_dir(tmp_path: Path, monkeypatch):
    # Place a known-bad list in a custom dir.
    bad = tmp_path / BAD_FILENAME
    bad.write_text(json.dumps([{"sha256": "1" * 64, "name": "x"}]), encoding="utf-8")
    monkeypatch.setenv("SKILLSCAN_REPUTATION_DIR", str(tmp_path))

    rep = LocalReputation()  # no explicit paths → must pick up env var
    assert rep.lookup("1" * 64) is not None


# ---------------------------------------------------------------------------
# scan_skill integration.
# ---------------------------------------------------------------------------


def test_scan_skill_picks_up_known_bad_hash(tmp_path_factory, monkeypatch):
    """End-to-end through scan_skill: drop a hash into known-bad, scan, see CRITICAL."""
    from skillscan.scan import scan_skill

    # IMPORTANT: rep dir must NOT be inside the skill dir, otherwise it
    # becomes part of the hashed file tree and the hash drifts.
    skill_dir = tmp_path_factory.mktemp("skill")
    rep_dir = tmp_path_factory.mktemp("rep")

    _make_skill(skill_dir, {})  # default SKILL.md only
    with Skill.load(skill_dir) as skill:
        sha = hash_skill(skill)

    (rep_dir / BAD_FILENAME).write_text(
        json.dumps([{"sha256": sha, "name": "live-evil", "reason": "demo"}]),
        encoding="utf-8",
    )
    monkeypatch.setenv("SKILLSCAN_REPUTATION_DIR", str(rep_dir))

    report = scan_skill(skill_dir)
    ids = {f.rule_id for f in report.findings}
    assert "L6-REP-known-bad" in ids
    # A single critical from reputation alone must drive verdict to high_risk.
    assert report.verdict.value == "high_risk"


def test_scan_skill_verified_good_skill_stays_clean(tmp_path_factory, monkeypatch):
    """Verified-good is INFO and must not bump a clean skill to REVIEW."""
    from skillscan.scan import scan_skill

    skill_dir = tmp_path_factory.mktemp("skill")
    rep_dir = tmp_path_factory.mktemp("rep")

    _make_skill(skill_dir, {})
    with Skill.load(skill_dir) as skill:
        sha = hash_skill(skill)

    (rep_dir / GOOD_FILENAME).write_text(
        json.dumps([{"sha256": sha, "name": "official", "source": "anthropic"}]),
        encoding="utf-8",
    )
    monkeypatch.setenv("SKILLSCAN_REPUTATION_DIR", str(rep_dir))

    report = scan_skill(skill_dir)
    ids = {f.rule_id for f in report.findings}
    assert "L6-REP-known-good" in ids
    assert report.verdict.value == "clean"


# ---------------------------------------------------------------------------
# Rule-id stability.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", ["L6-REP-known-good", "L6-REP-known-bad"])
def test_rule_id_shape(rule_id: str):
    assert rule_id.startswith("L6-REP-")
