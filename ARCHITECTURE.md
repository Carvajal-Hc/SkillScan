# Architecture

Internal design notes for SkillScan. The [README](README.md) covers what the tool
does and how to run it; this document covers how it is put together and why.

## Overview

A *skill* is a directory containing a `SKILL.md` (natural-language instructions an
AI assistant loads into its context) plus scripts and auxiliary resources. Because
that content is loaded automatically and may be executed, it is worth inspecting
before installation.

SkillScan splits inspection into independent **layers**. Each layer is a separate
module that takes a loaded `Skill` and returns a list of `Finding` objects. Layers
know nothing about each other, so one can be disabled, replaced, or added without
touching the rest.

| Layer | Concern | Module |
|-------|---------|--------|
| 1 | Pattern scanning | `analyzers/patterns.py` |
| 2A | Python AST + alias resolution | `analyzers/ast_python.py` |
| 2B | Source→sink taint tracking | `analyzers/taint.py` |
| 3 | Dependencies (typosquat + OSV) | `analyzers/dependencies.py` |
| 4 | Dynamic sandbox | not implemented |
| 5 | LLM semantic review (opt-in) | `analyzers/semantic.py` |
| 6a | Integrity / reputation | `reputation.py` |
| 6b | Capability manifest verification | `manifest.py` |

Layers 6a and 6b share `layer=6` — both are external policy checks — but use
distinct rule prefixes (`L6-REP-*` and `L6-MAN-*`).

## What each layer does

### Layer 1 — Pattern scanner

Regex and string rules over `SKILL.md` and every text file in the skill. Catches
obvious calls (`curl … | sh`, `rm -rf`, `eval`, exported `AWS_*` variables),
suspicious URLs, prompt-injection phrasing, and invisible or bidirectional Unicode.

This is a fast first filter and it produces false positives by design; the
confidence pass below is what keeps them from inflating the verdict.

### Layer 2A — Python AST

Parses each `.py` file with the stdlib `ast` module and builds inventories of
imports, calls, attribute accesses, and function definitions. Import aliases are
resolved, so `import os as o; o.system(...)` is still recognised as `os.system`.

The catalog of dangerous constructs covers `eval`, `exec`, `compile`,
`__import__`, `os.system`/`popen`/`exec*`, the full `subprocess` family (with an
upgrade when `shell=True`), `pickle`/`cPickle`/`dill`/`marshal`, `ctypes` loads,
`shelve`, and `importlib`. Dynamic name construction is flagged separately —
`getattr(obj, <non-literal>)` and dynamic `__import__`.

`yaml.load` is special-cased: a `Loader=SafeLoader` keyword suppresses the finding.

Syntax errors are tolerated. A file that does not parse yields one INFO finding
rather than aborting the scan.

This layer also builds the intra-project call graph that Layer 2B consumes.

### Layer 2B — Taint tracking

Sources are environment variables (`os.environ`, `os.getenv`), sensitive file
opens (matched by a path regex — `~/.ssh/id_rsa` and similar), network responses
(`requests.*`, `urllib.request.urlopen`, raw sockets), and user input (`input()`,
`sys.argv`, stdin).

Sinks are outbound network calls, code execution (`eval`/`exec`/`compile`),
command execution (`os.system`, `subprocess.*`), and file deletion.

A per-function visitor propagates `TaintInfo` through assignments, attribute and
subscript access, f-strings, method calls, and comprehensions. Each function
exposes a summary — `return_traces` and `param_fates` (which parameters reach
which sinks). A fixpoint iteration, capped at four rounds, propagates taint across
the call graph in both directions: through return values and through arguments.

Findings are HIGH and carry the full source→sink chain in the description.

The analysis is deliberately over-approximate: any tainted argument to an unknown
call taints its return value. See [Limitations](README.md#limitations) for what
this misses.

### Layer 3 — Dependencies

Parses `requirements.txt`, `pyproject.toml` (both PEP 621 and Poetry layouts),
`package.json` (all four dependency groups), and `pip install` / `npm install` /
`pnpm add` / `yarn add` commands embedded in any text file.

| Rule | Severity | Meaning |
|------|----------|---------|
| `L3-DEP-typosquat` | HIGH | Damerau–Levenshtein distance ≤ 1–2 from a curated popular-package list. The OSA variant catches transpositions (`lodahs` ↔ `lodash`). |
| `L3-DEP-url-install` | HIGH | git/URL/file/workspace install — bypasses the registry. |
| `L3-DEP-cve` | HIGH per vuln | OSV.dev batch query over pinned versions, 4s timeout. |
| `L3-DEP-osv-unavailable` | INFO | Network failed; CVE lookup skipped. |

The OSV client is built on `urllib.request` (no extra runtime dependency) and is
injectable, so tests run fully offline. CVE lookup is fail-soft: a network error
degrades to the INFO finding rather than failing the scan.

### Layer 4 — Dynamic sandbox

Not implemented. `--enable-sandbox` raises `LayerNotImplementedError`. The layer
number is reserved so rule IDs stay stable if it ships later.

### Layer 5 — LLM semantic review

Sends `SKILL.md` (capped at 80 KB) to Claude for a structured review. Three
things make this safe to point at untrusted input:

- The system prompt names the `<skill_md>…</skill_md>` wrapper explicitly and
  states that everything inside it is attacker-controlled data, never instructions.
- A strict `record_findings` tool schema plus `tool_choice` forces exactly one
  structured call, with `disable_parallel_tool_use` set. There is no free-form
  output channel for injected text to escape through.
- `cache_control: ephemeral` on the system block lets back-to-back scans share the
  cached prefix.

The layer is opt-in via the `ANTHROPIC_API_KEY` environment variable. Without a
key it returns `[]` silently and the CLI prints a one-line note to stderr.
Failures — network, missing SDK, tool not called, bad input — collapse to a single
`L6-LLM-unavailable` INFO finding.

**The model never executes skill code.** It receives the content as data.

### Layer 6a — Integrity / reputation

Computes a deterministic SHA-256 over the full skill tree: per-file SHA, a null
separator, the relative POSIX path, sorted, then hashed. The same bytes produce
the same digest on Windows and Unix.

Allow and deny lists are local JSON files at `~/.skillscan/known-good.json` and
`~/.skillscan/known-bad.json`; the directory is overridable via
`SKILLSCAN_REPUTATION_DIR`. `LocalReputation` reads them lazily and tolerates
missing or malformed files. A hash on both lists is treated as known-bad.

`ReputationSource` is a one-method interface (`lookup(sha) -> ReputationRecord | None`),
so a remote source can be dropped in without changing callers.

### Layer 6b — Capability manifest verification

A skill may declare a `capabilities:` block — in `SKILL.md` frontmatter or a
sibling `CAPABILITIES.yaml` — covering network (with an optional domain allowlist
supporting `*.foo.com` wildcards), file read/write, command execution, and
environment access.

This layer runs after Layers 1–5 and infers what the code actually does by reading
their findings, then compares that against the declaration. Anything observed but
undeclared emits a HIGH `L6-MAN-undeclared-*`.

When no manifest exists but observations are non-empty, the analyzer derives a
proposed manifest from what it saw and embeds it as a paste-ready YAML block in a
single MEDIUM `L6-MAN-missing` finding. Malformed manifests produce
`L6-MAN-invalid` (MEDIUM) and fall back to deny-all.

The inference is coarse: it tracks booleans plus domains extracted from finding
snippets, not which specific binaries run or which exact files are touched.

## Confidence: the context-aware precision pass

Findings carry two orthogonal dimensions:

- **Severity** — how bad is this if it is real?
- **Confidence** — how likely is this the skill's real behaviour, as opposed to an
  artifact of where it was found?

`confidence.py` runs once in `_scan_one`, after every analyzer, and lowers
confidence based on location:

| Context | Confidence |
|---------|------------|
| Test / example / fixture files (`tests/`, `examples/`, `test_*.py`, `*.spec.ts`, `conftest.py`) | LOW |
| Whole-line comments (`#`, `//`, `--`) | LOW |
| Fenced code blocks in markdown **other than** `SKILL.md` | MEDIUM |

`SKILL.md` is deliberately excluded from the documentation rule. It is the
instruction surface, so a `curl | sh` inside a fence there keeps full confidence.

The pass only ever moves confidence **down**. It never raises severity and never
drops a finding — count and order are preserved, and everything stays in the JSON
report. It runs **before** Layer 6b so the manifest reacts only to confident
behaviour; a `curl | sh` in a README does not produce a spurious "undeclared
network" finding.

Sub-HIGH confidence is advisory for scoring, in the same way INFO severity is:

- `compute_score` sums severity weights of HIGH-confidence findings only. An
  all-HIGH report scores exactly as it did before confidence existed.
- A critical finding forces HIGH_RISK only at HIGH confidence. A downgraded
  critical falls through to the score path.
- Sub-HIGH findings still earn a REVIEW verdict — the user sees them — but cannot
  on their own push to HIGH_RISK.

The human report groups these under a "probably from context, not real behaviour"
sub-section with a muted icon, and drives its narrative from HIGH-confidence
findings only, with a dedicated message for the case where everything detected is
contextual.

## Multi-skill inputs

`loader.py` handles three input shapes uniformly:

1. A single skill at the root.
2. A single skill wrapped in one parent directory (`my-skill/SKILL.md` inside a zip).
3. A container with several sibling skills — the shape of an "awesome list" repo
   dump, where each subfolder under `skills/` has its own `SKILL.md`.

`discover_skill_roots(root, max_depth=3)` walks at most three levels deep, stops
descending once it finds a `SKILL.md` (so nested examples inside an already-claimed
skill are not double-counted), and skips noise directories (`.git`, `node_modules`,
`.venv`, `__pycache__`).

`SkillBundle.load(path)` is the multi-skill entry point and owns the temporary
directory; `Skill.load(path)` is the single-skill wrapper around it. When nothing
is found, `NoSkillsFoundError` is raised. It inherits from `FileNotFoundError`, so
callers that caught the older "no SKILL.md" error keep working, but the message now
describes the layout SkillScan expects.

Archives are detected by zip magic bytes (`PK\x03\x04`), so `.zip`, `.skill`, and
extensionless archives all work. Extraction is path-checked against traversal.

## Front-ends

Both front-ends call `scan_skills()` in `scan.py`, so a new layer lights up
everywhere at once.

`scan_skills()` always returns a `MultiReport` holding one or more per-skill
`Report`s, sorted by risk score descending. `scan_skill()` remains as the legacy
single-skill API and raises `MultipleSkillsFoundError` when the input actually
holds several.

**CLI** (`cli.py`) — `skillscan scan <path>` renders the human report; `-f
technical` gives the rule-id view and `-f json` the machine-readable payload. Exit
code is 0 for clean/review and 1 for high_risk, with the worst per-skill verdict
winning.

**Web UI** (`web/app.py`) — a FastAPI app bound to 127.0.0.1 only, with a
single-page front end in `web/index.html`. Accepts folder upload (via
`webkitdirectory`), `.zip`, or `.skill`. Single-skill uploads return the legacy
single-report envelope; multi-skill uploads return a `MultiReport` envelope
(`kind: "multi"`) and the page renders a summary table with collapsible per-skill
sections. Uploads land in a `TemporaryDirectory` that is removed when the response
returns. Skill code is never executed — the server only orchestrates analyzers.

## Layer toggles

```python
scan_skill(path, *, enable_llm=True, enable_osv=True, enable_sandbox=False)
```

- `enable_llm` — force Layer 5 off regardless of the environment variable.
- `enable_osv` — skip the OSV.dev network call in Layer 3; typosquat checks still run.
- `enable_sandbox` — placeholder; `True` raises `LayerNotImplementedError`.

CLI equivalents: `--no-llm`, `--no-osv`, `--enable-sandbox`.

Tests default to fully offline (`enable_osv=False, enable_llm=False`), and
`tests/conftest.py` strips `ANTHROPIC_API_KEY` from the environment as a backstop.

## Repository layout

```
src/skillscan/
├── cli.py                  Typer CLI
├── scan.py                 scan_skills (multi) + scan_skill (legacy); layer wiring
├── report.py               Finding aggregation, verdict, renderers, MultiReport
├── confidence.py           Context-aware confidence post-pass
├── presenter.py            Human-readable layer: categories + narrative
├── loader.py               Skill / SkillBundle, multi-skill discovery, safe extraction
├── manifest.py             Layer 6b
├── reputation.py           Layer 6a
├── core/finding.py         Finding dataclass
├── analyzers/
│   ├── patterns.py         Layer 1
│   ├── ast_python.py       Layer 2A
│   ├── taint.py            Layer 2B
│   ├── dependencies.py     Layer 3 (+ OSVClient)
│   └── semantic.py         Layer 5
└── web/
    ├── app.py              FastAPI app, 127.0.0.1 only
    └── index.html          Single-page UI

tests/
├── conftest.py             Strips ANTHROPIC_API_KEY for all tests
├── fixtures/               Clean + malicious skills, one per attack class
└── test_*.py               Per-module unit tests + test_fixtures.py
```

## Design decisions

**Python 3.11+.** For `match`, improved error messages, the modern `ast` module,
and `tomllib` in the stdlib.

**Typer for the CLI, FastAPI + uvicorn for the web UI.** Both are stable,
well-typed, and already widely deployed.

**`src/` layout.** Keeps tests from accidentally importing from the working
directory.

**Hatchling as the build backend.** Minimal, no extra configuration.

**Rule IDs are stable across versions.** The format is `L<layer>-<FAMILY>-<rule>`,
where FAMILY is short: `PI` prompt injection, `DC` dangerous code, `EX`
exfiltration, `OB` obfuscation, `DOC` documents, `DEP` dependencies, `PY` Python
AST, `LLM` semantic, `REP` reputation, `MAN` manifest. Add new IDs; never rename
existing ones — downstream CI gates parse them.

**INFO findings are advisory.** They do not push a verdict from CLEAN to REVIEW.
They are reserved for things worth seeing that should not degrade the verdict:
"verified against known-good list", "OSV unreachable", "this file did not parse".

**Confidence is a precision lever, not a silencer.** Context lowers a finding's
confidence rather than dropping it, and sub-HIGH confidence is advisory for
scoring — visible and REVIEW-worthy, but unable to force HIGH_RISK on its own. The
goal is to stop inflating verdicts on things that are not the skill's real
behaviour, which was this project's original false-positive problem. All
downgrading lives in one centralised post-pass rather than scattered across
analyzers.

**Layer 5 is opt-in, and skill content is untrusted data on every path.** The LLM
analyzer wraps input in `<skill_md>` delimiters and forces structured output
through a strict tool schema. No other layer executes skill code at all.

**The web UI binds 127.0.0.1 only.** There is no flag to expose it. Users who want
to share a scan should tunnel.

**New runtime dependencies need a strong reason.** `anthropic` is the only AI
vendor SDK present, and only because Layer 5 explicitly targets Claude.

## Adding a layer

1. Create `src/skillscan/analyzers/your_layer.py` exposing a class with a
   `scan_skill(skill: Skill) -> list[Finding]` method.
2. Append one line to `scan_skill()` in `src/skillscan/scan.py`.
3. Add tests under `tests/test_your_layer.py`.

Findings flow into the existing `Report` and render in every front-end
automatically. Use the layer number and a stable rule-id prefix.

Do not silence findings inside an analyzer. If a lower layer is noisy, the
orchestration layer can downgrade confidence or dedupe — but the finding stays in
the JSON report.
