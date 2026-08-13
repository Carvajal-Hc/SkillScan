"""Layer 3 — declared dependencies, typosquatting, and known CVEs (OSV.dev).

Walks the skill and extracts dependencies from four sources:

  * ``requirements.txt`` (PyPI),
  * ``pyproject.toml`` — PEP 621 ``[project.dependencies]`` and Poetry's
    ``[tool.poetry.dependencies]`` (PyPI),
  * ``package.json`` ``dependencies`` / ``devDependencies`` (npm),
  * embedded install commands in shell scripts and Markdown code blocks
    (``pip install foo``, ``npm install bar``).

For each parsed dependency it emits findings for:

  * **URL / git installs** — installing from a URL bypasses the registry
    and breaks reproducibility (HIGH).
  * **Typosquat** — name is within a small edit distance of a popular
    package on the same ecosystem (HIGH).
  * **Known vulnerabilities** — looked up via the public OSV.dev batch
    API (HIGH per vuln). If the network call fails, a single INFO
    finding is emitted in its place — no crash, no silent skip.

The OSV client is injectable so tests can stub responses without making
real HTTP calls.
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from skillscan import __version__
from skillscan.core.finding import Finding, Severity
from skillscan.loader import FileKind, Skill, SkillFile

CATEGORY = "dependency"

# ---------------------------------------------------------------------------
# Curated lists of popular packages, used for typosquat detection.
#
# These are intentionally short — exact-match against a popular name avoids
# false positives, while edit-distance ≤ 2 against any of them catches
# obvious typosquats (`requets`, `flsk`, `numpyy`).
# ---------------------------------------------------------------------------

POPULAR_PYPI: frozenset[str] = frozenset(
    {
        "requests", "urllib3", "numpy", "pandas", "scipy", "scikit-learn",
        "matplotlib", "seaborn", "pillow", "opencv-python",
        "flask", "django", "fastapi", "starlette", "uvicorn", "gunicorn",
        "pydantic", "sqlalchemy", "psycopg2", "psycopg2-binary", "pymysql",
        "redis", "pymongo", "boto3", "botocore",
        "tensorflow", "torch", "torchvision", "transformers", "huggingface-hub",
        "openai", "anthropic", "langchain", "tiktoken",
        "pytest", "tox", "nox", "coverage", "hypothesis",
        "black", "ruff", "flake8", "mypy", "isort",
        "setuptools", "wheel", "pip", "build", "hatchling", "poetry-core",
        "cryptography", "pyopenssl", "certifi", "charset-normalizer", "idna",
        "click", "typer", "rich", "tqdm", "colorama",
        "pyyaml", "toml", "tomli", "tomli-w",
        "jinja2", "markupsafe", "werkzeug",
        "lxml", "beautifulsoup4", "soupsieve", "html5lib",
        "selenium", "playwright",
        "httpx", "aiohttp", "websockets",
        "celery", "kombu", "rq",
        "alembic", "sqlmodel",
        "python-dotenv", "python-multipart",
        "requests-oauthlib", "oauthlib",
        "pyjwt", "passlib", "bcrypt", "argon2-cffi",
        "plotly", "bokeh", "altair",
        "ipython", "jupyter", "notebook", "nbformat", "ipykernel", "ipywidgets",
        "loguru", "structlog",
        "attrs", "cattrs", "msgspec", "marshmallow",
        "polars", "duckdb", "pyarrow",
        "anyio", "trio",
    }
)


POPULAR_NPM: frozenset[str] = frozenset(
    {
        "react", "react-dom", "react-router", "react-router-dom",
        "next", "vue", "svelte", "@angular/core",
        "vite", "webpack", "rollup", "parcel", "esbuild",
        "@babel/core", "@babel/preset-env",
        "typescript", "ts-node", "tsx",
        "eslint", "prettier", "stylelint",
        "jest", "mocha", "chai", "sinon", "vitest", "@playwright/test",
        "lodash", "underscore", "ramda",
        "axios", "node-fetch", "got",
        "express", "fastify", "koa", "@nestjs/core",
        "moment", "dayjs", "date-fns", "luxon",
        "chalk", "commander", "yargs", "minimist", "inquirer",
        "uuid", "nanoid",
        "debug", "winston", "pino", "bunyan",
        "fs-extra", "glob", "rimraf",
        "tailwindcss", "postcss", "autoprefixer",
        "redux", "zustand", "jotai", "recoil", "mobx",
        "graphql", "@apollo/client", "apollo-server",
        "socket.io", "ws",
        "puppeteer", "playwright", "cheerio", "jsdom",
        "openai", "@anthropic-ai/sdk",
        "dotenv", "cross-env",
        "nodemon", "pm2",
        "@types/node", "@types/react", "@types/jest",
        "bootstrap", "@mui/material", "@chakra-ui/react",
        "three", "d3", "chart.js",
        "mongoose", "sequelize", "prisma", "knex",
        "passport", "jsonwebtoken", "bcryptjs",
        "stripe", "@stripe/stripe-js",
        "marked", "remark",
    }
)


# ---------------------------------------------------------------------------
# Datatypes.
# ---------------------------------------------------------------------------


# Ecosystems we hand to OSV. Anything else (notably "URL") is parsed and
# reported but not queried.
ECO_PYPI = "PyPI"
ECO_NPM = "npm"
ECO_URL = "URL"


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str | None
    ecosystem: str
    source_path: Path
    source_line: int
    raw: str  # original spec as written, for the finding evidence


# ---------------------------------------------------------------------------
# Parsing.
# ---------------------------------------------------------------------------

_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(\[[^\]]+\])?\s*(.*)$")
_PINNED_VERSION_RE = re.compile(r"==\s*([^\s,;]+)")
_NPM_SEMVER_PREFIX_RE = re.compile(r"^[\^~>=< ]+")

_REQUIREMENTS_FLAG_TAKES_ARG = frozenset(
    {
        "-r", "--requirement",
        "-c", "--constraint",
        "-i", "--index-url",
        "--extra-index-url",
        "--find-links",
    }
)


def parse_requirements_txt(path: Path) -> list[Dependency]:
    text = _safe_read(path)
    out: list[Dependency] = []
    if text is None:
        return out
    for i, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("-"):
            # Options like -r, --index-url; ignore the directive itself.
            continue
        dep = _parse_pip_requirement(line, path, i)
        if dep is not None:
            out.append(dep)
    return out


def parse_pyproject(path: Path) -> list[Dependency]:
    text = _safe_read(path)
    out: list[Dependency] = []
    if text is None:
        return out
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return out

    # PEP 621
    project = data.get("project") or {}
    deps = project.get("dependencies") or []
    if isinstance(deps, list):
        for spec in deps:
            if isinstance(spec, str):
                dep = _parse_pip_requirement(spec, path, 1)
                if dep is not None:
                    out.append(dep)

    opt = project.get("optional-dependencies") or {}
    if isinstance(opt, dict):
        for group_deps in opt.values():
            if isinstance(group_deps, list):
                for spec in group_deps:
                    if isinstance(spec, str):
                        dep = _parse_pip_requirement(spec, path, 1)
                        if dep is not None:
                            out.append(dep)

    # Poetry
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    for section in ("dependencies", "dev-dependencies", "group"):
        if section == "group":
            groups = poetry.get("group") or {}
            if isinstance(groups, dict):
                for g in groups.values():
                    if isinstance(g, dict):
                        out.extend(_poetry_deps(g.get("dependencies") or {}, path))
            continue
        out.extend(_poetry_deps(poetry.get(section) or {}, path))
    return out


def _poetry_deps(spec: dict, path: Path) -> list[Dependency]:
    out: list[Dependency] = []
    if not isinstance(spec, dict):
        return out
    for name, version_spec in spec.items():
        if name == "python":
            continue
        version: str | None = None
        if isinstance(version_spec, str):
            version = _normalize_npm_version(version_spec)
        elif isinstance(version_spec, dict):
            v = version_spec.get("version")
            if isinstance(v, str):
                version = _normalize_npm_version(v)
            # `{git = "...", ...}` → URL install
            if version_spec.get("git") or version_spec.get("url") or version_spec.get("path"):
                out.append(Dependency(
                    name=name, version=None, ecosystem=ECO_URL,
                    source_path=path, source_line=1, raw=str(version_spec),
                ))
                continue
        out.append(Dependency(
            name=name, version=version, ecosystem=ECO_PYPI,
            source_path=path, source_line=1, raw=f"{name} = {version_spec!r}",
        ))
    return out


def parse_package_json(path: Path) -> list[Dependency]:
    text = _safe_read(path)
    out: list[Dependency] = []
    if text is None:
        return out
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return out
    if not isinstance(data, dict):
        return out
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        section = data.get(key) or {}
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            if not isinstance(spec, str):
                continue
            if _looks_like_url_install(spec) or spec.startswith(("file:", "link:", "workspace:")):
                out.append(Dependency(
                    name=name, version=None, ecosystem=ECO_URL,
                    source_path=path, source_line=1, raw=f'"{name}": "{spec}"',
                ))
                continue
            version = _normalize_npm_version(spec)
            out.append(Dependency(
                name=name, version=version, ecosystem=ECO_NPM,
                source_path=path, source_line=1, raw=f'"{name}": "{spec}"',
            ))
    return out


# Embedded install commands.

_PIP_INSTALL_RE = re.compile(
    r"(?:^|[;\s&|`(])"
    r"(?:python\d?\s+-m\s+pip|pip\d?)"
    r"\s+install\s+([^\n#;&|`)]+)",
    re.IGNORECASE,
)

_NPM_INSTALL_RE = re.compile(
    r"(?:^|[;\s&|`(])"
    r"(?:npm\s+(?:install|i|add)|pnpm\s+(?:install|i|add)|yarn\s+add)"
    r"\s+([^\n#;&|`)]+)",
    re.IGNORECASE,
)


def parse_embedded_installs(file: SkillFile) -> list[Dependency]:
    text = _safe_read(file.path)
    if text is None:
        return []
    deps: list[Dependency] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for m in _PIP_INSTALL_RE.finditer(line):
            deps.extend(
                _expand_install_tokens(
                    m.group(1), ECO_PYPI, file.relative_path, line_no
                )
            )
        for m in _NPM_INSTALL_RE.finditer(line):
            deps.extend(
                _expand_install_tokens(
                    m.group(1), ECO_NPM, file.relative_path, line_no
                )
            )
    return deps


def _expand_install_tokens(
    args_str: str, ecosystem: str, path: Path, line: int
) -> Iterable[Dependency]:
    tokens = args_str.strip().split()
    skip_next = False
    out: list[Dependency] = []
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok.startswith("-"):
            if tok in _REQUIREMENTS_FLAG_TAKES_ARG:
                skip_next = True
            continue
        if _looks_like_url_install(tok):
            out.append(Dependency(
                name=tok, version=None, ecosystem=ECO_URL,
                source_path=path, source_line=line, raw=tok,
            ))
            continue
        if ecosystem == ECO_PYPI:
            dep = _parse_pip_requirement(tok, path, line)
            if dep is not None:
                out.append(dep)
        else:  # npm
            # npm tokens look like `name`, `name@version`, `@scope/name@version`
            name, version = _split_npm_token(tok)
            if name:
                out.append(Dependency(
                    name=name, version=version, ecosystem=ECO_NPM,
                    source_path=path, source_line=line, raw=tok,
                ))
    return out


def _split_npm_token(tok: str) -> tuple[str | None, str | None]:
    # Scoped: @scope/name@version
    if tok.startswith("@"):
        # Split on the SECOND '@' (after scope/name)
        rest = tok[1:]
        at_pos = rest.find("@")
        if at_pos == -1:
            return ("@" + rest, None)
        return ("@" + rest[:at_pos], _normalize_npm_version(rest[at_pos + 1:]))
    if "@" in tok:
        name, _, version = tok.partition("@")
        return (name, _normalize_npm_version(version))
    return (tok, None)


def _parse_pip_requirement(
    spec: str, path: Path, line: int
) -> Dependency | None:
    spec = spec.strip().rstrip(",").strip()
    if not spec:
        return None
    if _looks_like_url_install(spec):
        return Dependency(
            name=spec, version=None, ecosystem=ECO_URL,
            source_path=path, source_line=line, raw=spec,
        )
    # Strip environment markers ("; python_version>='3.10'").
    spec_main = spec.split(";", 1)[0].strip()
    m = _REQ_NAME_RE.match(spec_main)
    if not m:
        return None
    name = m.group(1)
    rest = m.group(3).strip()
    version: str | None = None
    pin = _PINNED_VERSION_RE.search(rest)
    if pin:
        version = pin.group(1).strip()
    return Dependency(
        name=name, version=version, ecosystem=ECO_PYPI,
        source_path=path, source_line=line, raw=spec,
    )


def _normalize_npm_version(spec: str) -> str | None:
    """`^1.2.3` → `1.2.3`. Returns None for ranges / git / latest."""
    if not spec:
        return None
    if _looks_like_url_install(spec):
        return None
    s = _NPM_SEMVER_PREFIX_RE.sub("", spec).strip()
    if not s or s in {"*", "x", "latest"}:
        return None
    # If it's a range like "1.2.3 - 2.0.0" or "1 || 2", give up.
    if any(sep in s for sep in (" - ", "||", " ")):
        return None
    return s


def _looks_like_url_install(spec: str) -> bool:
    spec = spec.strip()
    return (
        "://" in spec
        or spec.startswith("git+")
        or spec.startswith("git@")
        or spec.startswith("ssh://")
        or spec.startswith(("http://", "https://"))
    )


def _safe_read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Typosquat detection.
# ---------------------------------------------------------------------------


def levenshtein(a: str, b: str) -> int:
    """Iterative Levenshtein distance — O(len(a) * len(b)) time, O(min) space."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(
                prev[j] + 1,         # deletion
                cur[j - 1] + 1,      # insertion
                prev[j - 1] + (ca != cb),  # substitution
            )
        prev = cur
    return prev[-1]


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal String Alignment distance — Levenshtein + adjacent transpositions.

    Counts a swap of two neighbouring characters (``lodahs`` vs ``lodash``) as a
    single edit. This is the metric typosquatting hunters actually want, since
    transpositions are the dominant kind of human typo.
    """
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,         # deletion
                d[i][j - 1] + 1,         # insertion
                d[i - 1][j - 1] + cost,  # substitution
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)  # transposition
    return d[la][lb]


def find_typosquat(name: str, popular: Iterable[str]) -> str | None:
    """If `name` looks like a typosquat of a name in `popular`, return that target."""
    name_l = name.lower()
    if name_l in popular:
        return None
    if len(name_l) < 4:
        # Too short — every short name is "close" to many others.
        return None
    best: tuple[int, str] | None = None
    for p in popular:
        d = damerau_levenshtein(name_l, p)
        max_d = 2 if len(p) >= 7 else 1
        if 0 < d <= max_d and (best is None or d < best[0]):
            best = (d, p)
    return best[1] if best else None


# ---------------------------------------------------------------------------
# OSV.dev client.
# ---------------------------------------------------------------------------


class OSVError(RuntimeError):
    """Raised when a batch query to OSV cannot complete."""


@dataclass(frozen=True)
class Vuln:
    id: str
    summary: str
    aliases: tuple[str, ...] = ()


class OSVClient:
    """Minimal client for the OSV batch endpoint.

    Uses ``urllib`` so the analyzer has no extra runtime dependency. The
    short default timeout means an offline environment slows a scan by at
    most a few seconds; the response is then converted into a single INFO
    finding instead of crashing.
    """

    URL = "https://api.osv.dev/v1/querybatch"

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout

    def query_batch(
        self, deps: list[Dependency]
    ) -> dict[tuple[str, str, str], list[Vuln]]:
        queries: list[dict] = []
        keys: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str, str]] = set()
        for d in deps:
            if d.ecosystem not in (ECO_PYPI, ECO_NPM):
                continue
            if not d.version:
                continue
            key = (d.ecosystem, d.name, d.version)
            if key in seen:
                continue
            seen.add(key)
            keys.append(key)
            queries.append({
                "package": {"name": d.name, "ecosystem": d.ecosystem},
                "version": d.version,
            })
        if not queries:
            return {}

        body = json.dumps({"queries": queries}).encode("utf-8")
        req = urllib.request.Request(
            self.URL,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"skillscan/{__version__}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
            raise OSVError(str(e)) from e

        results = payload.get("results") or []
        out: dict[tuple[str, str, str], list[Vuln]] = {}
        for key, entry in zip(keys, results, strict=False):
            vulns_raw = (entry or {}).get("vulns") or []
            vulns: list[Vuln] = []
            for v in vulns_raw:
                if not isinstance(v, dict):
                    continue
                vid = str(v.get("id") or "")
                if not vid:
                    continue
                vulns.append(Vuln(
                    id=vid,
                    summary=str(v.get("summary") or v.get("details") or "")[:240],
                    aliases=tuple(v.get("aliases") or ()),
                ))
            if vulns:
                out[key] = vulns
        return out


# ---------------------------------------------------------------------------
# Top-level analyzer.
# ---------------------------------------------------------------------------


class DependenciesAnalyzer:
    """Collects dependencies from the skill and emits findings.

    The OSV client is injectable, which keeps tests fast and deterministic.
    Pass ``osv_client=None`` (the default) to use the real client; pass
    ``enable_osv=False`` to skip the CVE network call entirely (typosquat
    and URL-install checks still run).
    """

    def __init__(
        self,
        osv_client: OSVClient | None = None,
        enable_osv: bool = True,
        popular_pypi: Iterable[str] | None = None,
        popular_npm: Iterable[str] | None = None,
    ) -> None:
        if osv_client is not None:
            self.osv: OSVClient | None = osv_client
        elif enable_osv:
            self.osv = OSVClient()
        else:
            self.osv = None
        self.popular_pypi = frozenset(popular_pypi) if popular_pypi is not None else POPULAR_PYPI
        self.popular_npm = frozenset(popular_npm) if popular_npm is not None else POPULAR_NPM

    def scan_skill(self, skill: Skill) -> list[Finding]:
        deps = list(self._collect(skill))
        findings: list[Finding] = []

        # File-level: URL installs are flagged immediately.
        for d in deps:
            if d.ecosystem == ECO_URL:
                findings.append(_url_install_finding(d))

        # Typosquats are emitted per-dependency (so location info is precise).
        for d in deps:
            popular = self._popular_for(d.ecosystem)
            if popular is None:
                continue
            target = find_typosquat(d.name, popular)
            if target:
                findings.append(_typosquat_finding(d, target))

        # CVE lookup.
        if self.osv is not None:
            try:
                vuln_map = self.osv.query_batch(deps)
            except OSVError as e:
                findings.append(_osv_unavailable_finding(deps, e))
            else:
                seen: set[tuple] = set()
                for d in deps:
                    if d.ecosystem not in (ECO_PYPI, ECO_NPM) or not d.version:
                        continue
                    key = (d.ecosystem, d.name, d.version)
                    vulns = vuln_map.get(key)
                    if not vulns:
                        continue
                    for v in vulns:
                        dedup = (key, v.id, str(d.source_path), d.source_line)
                        if dedup in seen:
                            continue
                        seen.add(dedup)
                        findings.append(_cve_finding(d, v))

        return findings

    # ---- collection ----

    def _collect(self, skill: Skill) -> Iterable[Dependency]:
        for sf in skill.files:
            if sf.kind is FileKind.BINARY:
                continue
            name = sf.path.name.lower()
            if name == "requirements.txt" or name.endswith(".requirements.txt"):
                for d in parse_requirements_txt(sf.path):
                    yield _retarget(d, sf.relative_path)
            elif name == "pyproject.toml":
                for d in parse_pyproject(sf.path):
                    yield _retarget(d, sf.relative_path)
            elif name == "package.json":
                for d in parse_package_json(sf.path):
                    yield _retarget(d, sf.relative_path)
            # Embedded installs — scan any text file (shell, md, py, etc.).
            if sf.kind in (FileKind.CODE, FileKind.MARKDOWN, FileKind.CONFIG, FileKind.UNKNOWN):
                yield from parse_embedded_installs(sf)

    def _popular_for(self, ecosystem: str) -> frozenset[str] | None:
        if ecosystem == ECO_PYPI:
            return self.popular_pypi
        if ecosystem == ECO_NPM:
            return self.popular_npm
        return None


def _retarget(d: Dependency, rel: Path) -> Dependency:
    return Dependency(
        name=d.name,
        version=d.version,
        ecosystem=d.ecosystem,
        source_path=rel,
        source_line=d.source_line,
        raw=d.raw,
    )


# ---------------------------------------------------------------------------
# Finding builders.
# ---------------------------------------------------------------------------


def _typosquat_finding(d: Dependency, target: str) -> Finding:
    return Finding(
        rule_id="L3-DEP-typosquat",
        severity=Severity.HIGH,
        category=CATEGORY,
        name="Possible typosquat",
        path=d.source_path,
        line=d.source_line,
        column=1,
        snippet=d.raw[:240],
        match=d.name[:120],
        description=(
            f"Dependency '{d.name}' on {d.ecosystem} is one edit away from the "
            f"popular package '{target}'. Typosquats often ship malware that runs "
            f"on install."
        ),
        recommendation=(
            f"Confirm the spelling; if you meant '{target}', use that name. "
            f"If '{d.name}' is intentional, verify the publisher."
        ),
        layer=3,
    )


def _cve_finding(d: Dependency, v: Vuln) -> Finding:
    aliases = f" ({', '.join(v.aliases)})" if v.aliases else ""
    return Finding(
        rule_id="L3-DEP-cve",
        severity=Severity.HIGH,
        category=CATEGORY,
        name=f"Known vulnerability: {v.id}",
        path=d.source_path,
        line=d.source_line,
        column=1,
        snippet=d.raw[:240],
        match=v.id[:120],
        description=(
            f"OSV.dev reports {v.id}{aliases} affecting "
            f"{d.ecosystem}:{d.name}@{d.version}.\n\n{v.summary}"
        ),
        recommendation=(
            f"Upgrade {d.name} past the fixed version. See "
            f"https://osv.dev/vulnerability/{v.id} for details."
        ),
        layer=3,
    )


def _url_install_finding(d: Dependency) -> Finding:
    return Finding(
        rule_id="L3-DEP-url-install",
        severity=Severity.HIGH,
        category=CATEGORY,
        name="Install from URL / git",
        path=d.source_path,
        line=d.source_line,
        column=1,
        snippet=d.raw[:240],
        match=d.raw[:120],
        description=(
            "This dependency is installed directly from a URL, git repo, or local "
            "path. Such installs bypass the official package registry and its "
            "integrity checks, and the target can change at any time."
        ),
        recommendation=(
            "Replace with a registered package + pinned version, or vendor the code "
            "into the skill and review it."
        ),
        layer=3,
    )


def _osv_unavailable_finding(deps: list[Dependency], err: OSVError) -> Finding:
    queryable = [d for d in deps if d.ecosystem in (ECO_PYPI, ECO_NPM) and d.version]
    path = queryable[0].source_path if queryable else Path("(workspace)")
    return Finding(
        rule_id="L3-DEP-osv-unavailable",
        severity=Severity.INFO,
        category=CATEGORY,
        name="Vulnerability lookup unavailable",
        path=path,
        line=1,
        column=1,
        snippet="",
        match=str(err)[:120],
        description=(
            f"Could not reach OSV.dev to check {len(queryable)} pinned dependencies "
            f"for known vulnerabilities ({err}). The dependencies were still "
            f"parsed and other Layer 3 checks ran; only the CVE lookup was skipped."
        ),
        recommendation=(
            "Re-run with a working network connection, or check the dependencies "
            "manually against osv.dev / GitHub Advisories."
        ),
        layer=3,
    )


def analyze_skill(skill: Skill) -> list[Finding]:
    """Convenience wrapper mirroring the other analyzers."""
    return DependenciesAnalyzer().scan_skill(skill)
