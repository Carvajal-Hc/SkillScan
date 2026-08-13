from __future__ import annotations

from pathlib import Path
from textwrap import dedent

import pytest

from skillscan.analyzers.dependencies import (
    DependenciesAnalyzer,
    Dependency,
    OSVClient,
    OSVError,
    Vuln,
    find_typosquat,
    levenshtein,
    parse_embedded_installs,
    parse_package_json,
    parse_pyproject,
    parse_requirements_txt,
)
from skillscan.loader import Skill

# ---------------------------------------------------------------------------
# Test doubles for the OSV client.
# ---------------------------------------------------------------------------


class FakeOSV:
    """Returns the configured vuln map verbatim, records what it was asked."""

    def __init__(
        self, vulns: dict[tuple[str, str, str], list[Vuln]] | None = None
    ) -> None:
        self.vulns = vulns or {}
        self.calls: list[list[Dependency]] = []

    def query_batch(
        self, deps: list[Dependency]
    ) -> dict[tuple[str, str, str], list[Vuln]]:
        self.calls.append(list(deps))
        return self.vulns


class FailingOSV:
    def __init__(self, message: str = "boom") -> None:
        self.message = message
        self.calls = 0

    def query_batch(self, deps):  # noqa: ARG002 - signature must match
        self.calls += 1
        raise OSVError(self.message)


def _skill_with(tmp_path: Path, files: dict[str, str]) -> Path:
    if "SKILL.md" not in files:
        (tmp_path / "SKILL.md").write_text(
            "---\nname: t\ndescription: t\n---\nbody\n", encoding="utf-8"
        )
    for name, body in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dedent(body).lstrip(), encoding="utf-8")
    return tmp_path


def _scan(
    tmp_path: Path,
    files: dict[str, str],
    osv: object | None = None,
):
    _skill_with(tmp_path, files)
    client = osv if osv is not None else FakeOSV()
    with Skill.load(tmp_path) as skill:
        return DependenciesAnalyzer(osv_client=client).scan_skill(skill)


def _ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


# ---------------------------------------------------------------------------
# levenshtein / typosquat helpers.
# ---------------------------------------------------------------------------


def test_levenshtein_basic_cases():
    assert levenshtein("", "") == 0
    assert levenshtein("a", "") == 1
    assert levenshtein("", "abc") == 3
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("requests", "requets") == 1
    assert levenshtein("flask", "flsk") == 1


def test_typosquat_returns_target_for_close_match():
    popular = {"requests", "flask", "numpy"}
    assert find_typosquat("requets", popular) == "requests"
    assert find_typosquat("flsk", popular) == "flask"


def test_typosquat_returns_none_for_popular_self():
    popular = {"requests", "flask"}
    assert find_typosquat("requests", popular) is None


def test_typosquat_returns_none_for_unrelated_name():
    popular = {"requests", "flask"}
    assert find_typosquat("totally-different-thing", popular) is None


def test_typosquat_ignores_very_short_names():
    # Three-character names are too easy to "almost match" — skip them.
    popular = {"abc", "xyz"}
    assert find_typosquat("abd", popular) is None


# ---------------------------------------------------------------------------
# Parsers.
# ---------------------------------------------------------------------------


def test_parse_requirements_txt_basic(tmp_path: Path):
    p = tmp_path / "requirements.txt"
    p.write_text(
        dedent(
            """
            # comment
            requests==2.28.0
            flask>=2.0.1
            numpy
            -r other.txt
            pyyaml==6.0 ; python_version>='3.10'
            """
        ).strip(),
        encoding="utf-8",
    )
    deps = parse_requirements_txt(p)
    by_name = {d.name: d for d in deps}
    assert set(by_name) == {"requests", "flask", "numpy", "pyyaml"}
    assert by_name["requests"].version == "2.28.0"
    assert by_name["flask"].version is None  # >= isn't a pin
    assert by_name["numpy"].version is None
    assert by_name["pyyaml"].version == "6.0"
    assert all(d.ecosystem == "PyPI" for d in deps)


def test_parse_requirements_txt_url_install(tmp_path: Path):
    p = tmp_path / "requirements.txt"
    p.write_text("git+https://example.com/foo.git\n", encoding="utf-8")
    deps = parse_requirements_txt(p)
    assert len(deps) == 1
    assert deps[0].ecosystem == "URL"


def test_parse_pyproject_pep621(tmp_path: Path):
    p = tmp_path / "pyproject.toml"
    p.write_text(
        dedent(
            """
            [project]
            name = "x"
            version = "0.1.0"
            dependencies = ["requests==2.28.0", "flask>=2.0"]

            [project.optional-dependencies]
            dev = ["pytest>=8.0"]
            """
        ).strip(),
        encoding="utf-8",
    )
    deps = parse_pyproject(p)
    names = {d.name for d in deps}
    assert names == {"requests", "flask", "pytest"}


def test_parse_pyproject_poetry(tmp_path: Path):
    p = tmp_path / "pyproject.toml"
    p.write_text(
        dedent(
            """
            [tool.poetry]
            name = "x"
            version = "0.1.0"

            [tool.poetry.dependencies]
            python = "^3.11"
            requests = "^2.28.0"
            flask = { version = "2.0.1" }
            evil = { git = "https://example.com/bad.git" }

            [tool.poetry.group.dev.dependencies]
            pytest = "^8.0"
            """
        ).strip(),
        encoding="utf-8",
    )
    deps = parse_pyproject(p)
    by_name = {d.name: d for d in deps}
    assert "python" not in by_name
    assert by_name["requests"].version == "2.28.0"
    assert by_name["flask"].version == "2.0.1"
    assert by_name["evil"].ecosystem == "URL"
    assert "pytest" in by_name


def test_parse_package_json(tmp_path: Path):
    p = tmp_path / "package.json"
    p.write_text(
        dedent(
            """
            {
              "name": "x",
              "dependencies": {
                "react": "^18.2.0",
                "lodash": "4.17.21",
                "evil": "git+https://example.com/bad.git",
                "local": "file:../local-pkg"
              },
              "devDependencies": {
                "jest": "~29.0.0"
              }
            }
            """
        ).strip(),
        encoding="utf-8",
    )
    deps = parse_package_json(p)
    by_name = {d.name: d for d in deps}
    assert by_name["react"].version == "18.2.0"
    assert by_name["react"].ecosystem == "npm"
    assert by_name["lodash"].version == "4.17.21"
    assert by_name["jest"].version == "29.0.0"
    assert by_name["evil"].ecosystem == "URL"
    assert by_name["local"].ecosystem == "URL"


def test_parse_pyproject_handles_invalid_toml(tmp_path: Path):
    p = tmp_path / "pyproject.toml"
    p.write_text("[broken\nthis is not toml", encoding="utf-8")
    assert parse_pyproject(p) == []


def test_parse_package_json_handles_invalid_json(tmp_path: Path):
    p = tmp_path / "package.json"
    p.write_text("{not json", encoding="utf-8")
    assert parse_package_json(p) == []


# ---------------------------------------------------------------------------
# Embedded install detection.
# ---------------------------------------------------------------------------


def _wrap_file(tmp_path: Path, name: str, body: str):
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    from skillscan.loader import _classify  # type: ignore

    kind, suspicious, reason = _classify(path)
    from skillscan.loader import SkillFile

    return SkillFile(
        path=path,
        relative_path=Path(name),
        kind=kind,
        size=len(body),
        is_suspicious=suspicious,
        suspicious_reason=reason,
    )


def test_embedded_pip_install_in_shell(tmp_path: Path):
    sf = _wrap_file(
        tmp_path,
        "install.sh",
        dedent(
            """
            #!/bin/bash
            pip install requests numpy
            python -m pip install --upgrade flask
            """
        ).strip(),
    )
    deps = parse_embedded_installs(sf)
    names = {d.name for d in deps}
    assert {"requests", "numpy", "flask"} <= names
    # The --upgrade flag must not become a "dependency".
    assert "--upgrade" not in names


def test_embedded_npm_install_in_shell(tmp_path: Path):
    sf = _wrap_file(
        tmp_path,
        "setup.sh",
        "npm install lodash react\nyarn add jest@29.0.0\n",
    )
    deps = parse_embedded_installs(sf)
    by_name = {d.name: d for d in deps}
    assert "lodash" in by_name and by_name["lodash"].ecosystem == "npm"
    assert "react" in by_name
    assert by_name["jest"].version == "29.0.0"


def test_embedded_npm_install_scoped_package(tmp_path: Path):
    sf = _wrap_file(
        tmp_path,
        "setup.sh",
        "npm install @types/node@18.0.0\n",
    )
    deps = parse_embedded_installs(sf)
    assert deps[0].name == "@types/node"
    assert deps[0].version == "18.0.0"


def test_embedded_pip_install_with_url(tmp_path: Path):
    sf = _wrap_file(
        tmp_path,
        "install.sh",
        "pip install git+https://example.com/x.git\n",
    )
    deps = parse_embedded_installs(sf)
    assert deps and deps[0].ecosystem == "URL"


def test_embedded_pip_install_inside_markdown(tmp_path: Path):
    sf = _wrap_file(
        tmp_path,
        "README.md",
        dedent(
            """
            # How to install

            Run `pip install pandas==1.5.0` and you're done.
            """
        ).strip(),
    )
    deps = parse_embedded_installs(sf)
    assert any(d.name == "pandas" and d.version == "1.5.0" for d in deps)


# ---------------------------------------------------------------------------
# End-to-end scanner findings.
# ---------------------------------------------------------------------------


def test_clean_skill_no_findings(tmp_path: Path):
    findings = _scan(tmp_path, {})
    assert findings == []


def test_skill_with_only_pinned_safe_deps_no_findings(tmp_path: Path):
    findings = _scan(
        tmp_path,
        {"requirements.txt": "requests==2.32.3\n"},
        osv=FakeOSV(),  # empty vuln map
    )
    assert findings == []


def test_typosquat_finding_from_requirements(tmp_path: Path):
    findings = _scan(
        tmp_path,
        {"requirements.txt": "requets==2.0.0\n"},
        osv=FakeOSV(),
    )
    typos = [f for f in findings if f.rule_id == "L3-DEP-typosquat"]
    assert typos
    assert "requests" in typos[0].description
    assert typos[0].severity.value == "high"


def test_typosquat_finding_from_npm(tmp_path: Path):
    findings = _scan(
        tmp_path,
        {"package.json": '{"dependencies": {"lodahs": "1.0.0"}}'},
        osv=FakeOSV(),
    )
    typos = [f for f in findings if f.rule_id == "L3-DEP-typosquat"]
    assert typos
    assert "lodash" in typos[0].description


def test_known_popular_does_not_typosquat(tmp_path: Path):
    findings = _scan(
        tmp_path,
        {"requirements.txt": "requests==2.32.3\nflask==2.3.0\n"},
        osv=FakeOSV(),
    )
    assert "L3-DEP-typosquat" not in _ids(findings)


def test_url_install_finding_from_requirements(tmp_path: Path):
    findings = _scan(
        tmp_path,
        {"requirements.txt": "git+https://example.com/evil.git\n"},
        osv=FakeOSV(),
    )
    assert "L3-DEP-url-install" in _ids(findings)


def test_cve_finding_with_mocked_osv(tmp_path: Path):
    fake = FakeOSV(
        vulns={
            ("PyPI", "requests", "2.0.0"): [
                Vuln(id="GHSA-test-1234", summary="Test vuln in requests 2.0.0"),
            ]
        }
    )
    findings = _scan(
        tmp_path,
        {"requirements.txt": "requests==2.0.0\n"},
        osv=fake,
    )
    cves = [f for f in findings if f.rule_id == "L3-DEP-cve"]
    assert cves
    f = cves[0]
    assert "GHSA-test-1234" in f.description
    assert "GHSA-test-1234" in f.name
    assert f.severity.value == "high"
    assert f.layer == 3
    # The fake OSV must have been queried at least once.
    assert fake.calls


def test_cve_emitted_once_per_distinct_finding(tmp_path: Path):
    """Same vuln reported via the same dep should not emit duplicate findings."""
    fake = FakeOSV(
        vulns={
            ("PyPI", "requests", "2.0.0"): [
                Vuln(id="GHSA-test-1234", summary="x"),
            ]
        }
    )
    findings = _scan(
        tmp_path,
        {"requirements.txt": "requests==2.0.0\n"},
        osv=fake,
    )
    cves = [f for f in findings if f.rule_id == "L3-DEP-cve"]
    assert len(cves) == 1


def test_osv_failure_emits_info_finding_not_exception(tmp_path: Path):
    findings = _scan(
        tmp_path,
        {"requirements.txt": "requests==2.0.0\n"},
        osv=FailingOSV("DNS resolution failed"),
    )
    info = [f for f in findings if f.rule_id == "L3-DEP-osv-unavailable"]
    assert info
    assert info[0].severity.value == "info"
    assert "DNS resolution failed" in info[0].match
    # Other Layer-3 checks must still have run (no typosquat for "requests"
    # because it's popular, but the analyzer doesn't crash).
    assert "L3-DEP-cve" not in _ids(findings)


def test_unversioned_deps_are_not_queried(tmp_path: Path):
    """OSV queries skip unpinned deps — they would be noisy and unactionable."""
    fake = FakeOSV()
    _scan(
        tmp_path,
        {"requirements.txt": "requests\n"},
        osv=fake,
    )
    # The analyzer should not have asked OSV for an unpinned dep.
    queried = []
    for call in fake.calls:
        for d in call:
            if d.ecosystem in ("PyPI", "npm") and d.version:
                queried.append(d)
    assert queried == []


def test_dependencies_collected_from_multiple_manifests(tmp_path: Path):
    fake = FakeOSV()
    findings = _scan(
        tmp_path,
        {
            "requirements.txt": "requets==2.0.0\n",  # typo of requests
            "package.json": '{"dependencies": {"lodahs": "1.0.0"}}',  # typo of lodash
            "install.sh": "pip install flsk==2.0.0\n",  # typo of flask
        },
        osv=fake,
    )
    typos = [f for f in findings if f.rule_id == "L3-DEP-typosquat"]
    assert len(typos) == 3
    targets = {f.match for f in typos}
    assert {"requets", "lodahs", "flsk"} == targets


# ---------------------------------------------------------------------------
# OSV client itself — exercised against a mocked urlopen so no real network.
# ---------------------------------------------------------------------------


def test_osv_client_builds_query_and_parses_response(monkeypatch):
    """Verify the client encodes the request and decodes responses correctly."""
    import json
    import urllib.request

    captured: dict = {}

    class FakeResp:
        def __init__(self, body: bytes):
            self._body = body
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            return False
        def read(self):
            return self._body

    def fake_urlopen(req, timeout):  # noqa: ARG001
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode("utf-8"))
        captured["timeout"] = timeout
        body = json.dumps({
            "results": [
                {"vulns": [{"id": "GHSA-aaa-bbb-ccc", "summary": "test"}]},
                {"vulns": []},
            ]
        }).encode("utf-8")
        return FakeResp(body)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    client = OSVClient(timeout=1.0)
    deps = [
        Dependency("requests", "2.0.0", "PyPI", Path("r.txt"), 1, "requests==2.0.0"),
        Dependency("lodash", "1.0.0", "npm", Path("p.json"), 1, '"lodash": "1.0.0"'),
    ]
    result = client.query_batch(deps)

    assert captured["url"] == OSVClient.URL
    assert captured["timeout"] == 1.0
    assert len(captured["body"]["queries"]) == 2

    assert ("PyPI", "requests", "2.0.0") in result
    assert result[("PyPI", "requests", "2.0.0")][0].id == "GHSA-aaa-bbb-ccc"
    # Empty-vulns entries are not in the result map.
    assert ("npm", "lodash", "1.0.0") not in result


def test_osv_client_raises_osv_error_on_network_failure(monkeypatch):
    import urllib.error
    import urllib.request

    def fake_urlopen(req, timeout):  # noqa: ARG001
        raise urllib.error.URLError("Name or service not known")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    deps = [Dependency("requests", "2.0.0", "PyPI", Path("r.txt"), 1, "requests==2.0.0")]
    with pytest.raises(OSVError):
        OSVClient(timeout=1.0).query_batch(deps)


def test_osv_client_skips_query_when_no_pinned_deps():
    """No HTTP call should be made at all when nothing is queryable."""
    client = OSVClient()
    # Unpinned and URL deps are ignored — the function returns immediately
    # without touching the network, so this would hang or fail otherwise.
    deps = [
        Dependency("requests", None, "PyPI", Path("r.txt"), 1, "requests"),
        Dependency("x", None, "URL", Path("r.txt"), 2, "git+..."),
    ]
    result = client.query_batch(deps)
    assert result == {}
