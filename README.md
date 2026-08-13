# SkillScan

> **SkillScan doesn't tell you whether a skill is safe.
> It shows you what it does, in language you understand, before you install it.**

A skill is a folder with a `SKILL.md` plus scripts that an AI assistant loads into its context and may execute. SkillScan takes that folder (or a `.zip` / `.skill` archive, or a container of several skills) and produces a plain-language breakdown: which files it reads, which commands it runs, which network destinations it contacts, which dependencies it installs, whether it includes obfuscated content, and whether the text tries to manipulate the assistant.

Underneath is a layered static analysis engine: Python AST inspection, source→sink taint tracking, dependency typosquat detection, deterministic hash reputation, capability-manifest verification, and an optional LLM semantic review. On top of it sits a presentation layer that turns raw findings into something readable — grouped into seven categories, each with a one-line description and a severity icon, plus a short narrative summarising the combination ("reads your SSH key AND sends data to an anonymous webhook — classic exfiltration"). The raw rule IDs, severities, and scores stay available behind `--format=technical`, and `--format=json` is schema-stable for tooling.

> **Status: experimental.** SkillScan is a heuristic static analyzer. It is not a replacement for code review — see [Limitations](#limitations) below for an honest accounting of what each layer does and doesn't catch.

> **Scope of deep analysis**
>
> Structural analysis (AST + taint) is Python-only. JavaScript, TypeScript,
> shell and other languages are covered by regex-based pattern matching
> (Layer 1). Structural support for shell is planned for v0.3 and for
> JS/TS for v0.4 — see [ROADMAP.md](ROADMAP.md).

---

## Installation

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

This installs SkillScan in editable mode along with `pytest`, `ruff`, and `httpx` for the test suite. The `skillscan` CLI lands on your `$PATH`.

---

## Usage

SkillScan has two entry points over the same engine — a terminal CLI and a local
web UI. Same layers, same findings, same JSON.

| Mode | Command | Where the output goes |
|------|---------|-----------------------|
| Terminal | `skillscan scan ./path/to/skill` | stdout |
| Local web | `uvicorn skillscan.web.app:app --reload` → `http://127.0.0.1:8000` | browser |

### Mode 1 — Terminal (CLI)

```bash
skillscan scan ./path/to/my-skill              # default: human-readable breakdown
skillscan scan ./path/to/my-skill -f technical # legacy rule-id / severity view
skillscan scan ./path/to/my-skill -f json      # machine-readable JSON (unchanged schema)
skillscan scan skill.zip                       # accepts .zip archives too
skillscan scan skill.skill                     # …and .skill files (zip in disguise)
skillscan scan awesome-skills.zip              # …and containers holding several skills
```

Archives are detected by the zip magic bytes (`PK\x03\x04`), so a `.skill` upload, a `.zip`, or even an extensionless archive all work. If the archive wraps its contents in a single top-level folder (e.g. `my-skill/SKILL.md`), SkillScan automatically descends into it.

**Multi-skill containers.** A folder or archive that holds several sibling skills (the common shape of an "awesome list" repo) is also accepted. SkillScan walks up to three levels deep looking for `SKILL.md` files, runs a full scan on each one it finds, and prints a summary table followed by one detailed section per skill — sorted by risk score so the most suspicious surface first. The CLI exit code reflects the worst per-skill verdict. If nothing resembling a skill is found, you get a friendly error explaining what layout SkillScan expects (a directory with a `SKILL.md`, or a container holding one or more such directories), not a stack trace.

Exit code is `0` for *clean* / *review* verdicts and `1` for *high_risk*, so the CLI is friendly to CI gates.

#### Flags

| Flag | What it does |
|------|--------------|
| `--format {human,technical,json}` / `-f` | Output format. Default: `human`. `text` is accepted as a back-compat alias for `technical`. |
| `--no-llm` | Skip Layer 5 (LLM semantic review) even if `ANTHROPIC_API_KEY` is set. |
| `--no-osv` | Skip the OSV.dev CVE lookup in Layer 3. Typosquat checks still run. |
| `--enable-sandbox` | Reserved for Layer 4 (dynamic sandbox); currently exits with an error. |

### Mode 2 — Local web UI (localhost)

Run it directly with uvicorn — this is the standard ASGI entry point, useful when
you want `--reload` during development or a specific port:

```bash
uvicorn skillscan.web.app:app --reload
```

Then open **<http://127.0.0.1:8000>**.

Or use the bundled command, which picks port 8765 and opens your browser for you:

```bash
skillscan serve              # opens http://127.0.0.1:8765/ in your browser
skillscan serve --no-browser # bind only, don't open a browser
```

Both start the same FastAPI app (`app` in [`src/skillscan/web/app.py`](src/skillscan/web/app.py)); they differ only in port and browser-opening convenience.

The web UI binds to `127.0.0.1` only — nothing is ever exposed beyond your machine. Drag a skill folder, `.zip`, or `.skill` onto the page and you get the same report the CLI produces — including the multi-skill view for containers that hold several skills, where the page renders a summary table with collapsible per-skill sections. Uploaded files are written to a temp directory and deleted as soon as the scan completes; skill code is **never executed**.

---

## Configuration

### Optional: Layer 5 (LLM semantic review)

Set `ANTHROPIC_API_KEY` in your environment and Layer 5 will send the SKILL.md text to Claude (`claude-opus-4-7` by default) for a structured semantic review. It is opt-in by default — the layer skips silently with a one-line stderr note if no key is present. See [`src/skillscan/analyzers/semantic.py`](src/skillscan/analyzers/semantic.py) for the system-prompt hardening (untrusted-data wrapping, forced tool-call output).

### Local reputation database

SkillScan checks each skill's deterministic SHA-256 against two local JSON files:

| File | Purpose |
|------|---------|
| `~/.skillscan/known-good.json` | Verified-good entries → INFO finding ("verified"). |
| `~/.skillscan/known-bad.json`  | Known-malicious entries → **CRITICAL** finding (immediate high-risk verdict). |

Override the directory via `SKILLSCAN_REPUTATION_DIR`. Each file is a JSON list of records like:

```json
[
  {
    "sha256": "f179e696f26b90700476ebafccbc58f9924aef5ca97519725957c664207dc383",
    "name": "official-greeter",
    "source": "anthropic-registry",
    "added_at": "2026-05-15",
    "notes": "Reviewed by …"
  }
]
```

A `known-bad.json` record can additionally carry a `"reason"` explaining the listing. The reputation interface is pluggable — see `ReputationSource` in [`src/skillscan/reputation.py`](src/skillscan/reputation.py) for the shape a future remote service would implement.

### Capability manifest

A skill can declare what it intends to do, and SkillScan will hold it to that. Add a `capabilities:` block to the SKILL.md frontmatter (or place a sibling `CAPABILITIES.yaml`):

```yaml
---
name: backup-helper
description: Uploads encrypted backups to S3.
capabilities:
  network:
    enabled: true
    domains: ["*.s3.amazonaws.com"]
  files:
    read: true
    write: false
  commands:
    enabled: false
  env:
    enabled: true
---
```

Anything observed but **not declared** triggers a HIGH `L6-MAN-undeclared-*` finding. If no manifest is present, SkillScan derives a proposed one from the observations and embeds it in the finding's description, ready to paste in. This is the *deny-by-default* principle: silence in the manifest means no.

---

## What each layer does

| Layer | What it checks | Network | Cost |
|-------|----------------|:-------:|:----:|
| **1. Patterns** | Regex/string rules for prompt injection, dangerous code, exfiltration, obfuscation, Office macros, etc. | — | cheap |
| **2A. AST (Python)** | Parses every `.py` file, resolves import aliases, flags dangerous calls (`eval`, `os.system`, `pickle.loads`, `subprocess.* shell=True`, dynamic `getattr`/`__import__`, …), and builds a basic call graph. | — | cheap |
| **2B. Taint** | Source→sink data-flow analysis (env, sensitive files, network input → outbound network, code/cmd exec, file deletion) with intra- and interprocedural propagation. Emits HIGH findings with the full chain. | — | cheap |
| **3. Dependencies** | Parses `requirements.txt`, `pyproject.toml` (PEP 621 + Poetry), `package.json`, and embedded `pip install` / `npm install` commands. Flags typosquats against curated popular-package lists, URL/git installs, and queries OSV.dev for known CVEs on pinned versions. | OSV (4s timeout, fail-soft) | cheap |
| **4. Sandbox** | *Not implemented yet.* Reserved for dynamic execution under containment. | — | — |
| **5. LLM semantic** | Sends the SKILL.md text to Claude with a hardened reviewer prompt and a forced structured-output tool. Catches prompt-injection language and intent-mismatch the regex layer would miss. Opt-in via `ANTHROPIC_API_KEY`. | Anthropic API | tokens |
| **6a. Reputation** | Deterministic SHA-256 over the full skill tree, looked up against local known-good / known-bad lists. | — | cheap |
| **6b. Manifest** | Compares declared `capabilities:` against what the analyzers actually observed. Deny-by-default; suggests a manifest when one is missing. | — | cheap |

Every front-end (CLI, web UI) calls the same `scan_skill()` entry point in [`src/skillscan/scan.py`](src/skillscan/scan.py), so adding a future layer is a one-liner that lights up automatically everywhere.

---

## Output formats

SkillScan emits three views of the same scan:

* **`human` (default)** — what the skill actually does, in plain language. Findings are grouped into seven categories (reads files · executes commands · network · installs deps · obfuscation · prompt-injection patterns · other), each prefixed with a severity icon (`✓` informative, `⚠` unusual, `🚨` suspicious) and the file:line. A short narrative at the top summarises the combination. Use this when deciding whether to install a skill.
* **`technical`** — the legacy detail view. One panel per finding with rule ID, layer, severity, location, snippet, description, and recommended fix. Use this when investigating a specific finding or when feeding output into a CI gate that already parses rule IDs.
* **`json`** — machine-readable, schema-stable. The payload returned by `skillscan scan -f json` is identical to v0.1 (`schema_version: 1`), so external tooling keeps working. The web UI adds a `human` key alongside the existing fields with the v0.2 presentation payload; consumers that don't care can ignore it.

### Findings

Every finding has the same shape:

| Field | Meaning |
|-------|---------|
| `rule_id` | Stable identifier — e.g. `L1-DC-curl-pipe-sh`, `L2-PY-flow-env-to-net_out`, `L6-REP-known-bad`. |
| `severity` | `info` · `low` · `medium` · `high` · `critical` |
| `category` | Family of the finding (e.g. `prompt_injection`, `data_flow`, `reputation`). |
| `path:line:column` | Where in the skill it was detected. |
| `snippet` | The matching line, clipped. |
| `description` | What's wrong and why. For taint findings, the full source→sink chain. |
| `recommendation` | Suggested remediation. |
| `layer` | Which analysis layer produced it. |

### Score and verdict

The unified report aggregates findings into:

* **Score 0–100** — weighted sum of severities (`CRITICAL=50, HIGH=20, MEDIUM=8, LOW=2, INFO=0`), capped at 100.
* **Verdict** — `clean` (no actionable findings), `review` (anything LOW–MEDIUM, or score ≥ 1), `high_risk` (any CRITICAL, or score ≥ 40).

INFO findings are advisory and do **not** push a clean skill to REVIEW — useful for things like "verified against known-good list" or "OSV unreachable".

---

## Limitations

SkillScan tries to be honest about what it can and can't see.

* **Layer 1 (patterns)** is regex-based. It catches obvious attacks but is easy to evade with light obfuscation (string concatenation, base64, Unicode tricks). Use it as a fast triage filter, not as a guarantee.
* **Layer 2A (AST)** is **Python-only**. JavaScript, shell, and other languages aren't parsed structurally yet — they only get Layer 1's pattern coverage. The catalog of dangerous calls is curated; novel exploit primitives won't trip until added.
* **Layer 2B (taint)** is intentionally over-approximate: any tainted argument to an unknown call taints the return. Interprocedural propagation iterates to a fixpoint capped at 4 rounds and matches arguments to parameters positionally + by keyword; it does **not** model `*args`/`**kwargs` splats, decorators, descriptors, or values stored in containers (lists/dicts) at the index level. Expect some false positives on heavily metaprogrammed code and some misses on flows that go through complex containers.
* **Layer 3 (dependencies)** only queries OSV.dev for **pinned** versions (`==X.Y.Z` or exact npm versions). Range constraints and unpinned deps are surfaced as typosquat candidates but **not** checked against the CVE database. The popular-package list used for typosquat detection is intentionally short — exotic packages can sneak through. URL/git installs are flagged unconditionally as HIGH; if your workflow legitimately needs them, expect noise.
* **Layer 4 (sandbox)** is not implemented in this release. `--enable-sandbox` exits with an error.
* **Layer 5 (LLM)** is probabilistic. The model may refuse, hallucinate findings, or miss attacks that depend on context outside the SKILL.md. Costs API tokens and adds seconds of latency. The system prompt is hardened against the SKILL.md hijacking the model (untrusted-data wrapping, forced tool-call output), but no defense is perfect.
* **Layer 6a (reputation)** is only as good as the local lists. There is no remote service yet — you curate the JSON files yourself.
* **Layer 6b (manifest)** infers observed capabilities by **post-processing finding rule_ids**. It tracks coarse booleans (network on/off, commands on/off, files read/write) plus domains extracted from URLs in finding snippets. It does **not** track which specific binaries are run or which exact files are accessed — that's a future refinement.

Treat every report as a **starting point for human review**, not a final verdict. A `clean` report means "the configured checks didn't catch anything", not "this skill is safe to install".

---

## Development

```bash
pytest -ra        # full test suite (452 tests, all offline)
ruff check .
```

CI runs `ruff` + `pytest` on Python 3.11, 3.12, and 3.13 for every push and PR (`.github/workflows/ci.yml`).

See [ARCHITECTURE.md](ARCHITECTURE.md) for the internal design — how each layer works, how the confidence pass keeps context-only matches from inflating the verdict, and how the multi-skill loader is structured.

Add a new layer:

1. Create `src/skillscan/analyzers/your_layer.py` exposing `class YourAnalyzer:` with a `scan_skill(skill: Skill) -> list[Finding]` method.
2. Append one line to `scan_skill()` in `src/skillscan/scan.py`.
3. Add tests under `tests/test_your_layer.py`.

Findings flow into the existing `Report` and render in every front-end automatically. Use the layer number and a stable rule-id prefix (`L<n>-<SLUG>-<rule>`). IDs are immutable across versions — add new ones, never rename.

---

## License

MIT.
