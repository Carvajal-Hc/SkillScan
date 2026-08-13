# SkillScan Roadmap

## v0.2 — Human-readable disassembler (shipped)

- Default CLI/web output is now a plain-language breakdown of what the skill
  does, grouped into seven categories (reads files, executes commands, network,
  installs dependencies, obfuscated content, prompt-injection patterns, other).
- Each observation carries a severity icon (`✓ / ⚠ / 🚨`) instead of a raw
  rule id.
- A short deterministic narrative ("This skill reads your SSH key AND sends
  data to an anonymous webhook…") summarises the categories present. Layer 5
  remains opt-in and substitutes the template when enabled.
- New `--format=human` (default), `--format=technical` (the previous output),
  and the existing `--format=json` (unchanged JSON schema).
- Web UI redesigned around the same categories with a collapsible "See
  technical detail" block that exposes the legacy rule-id / severity view.
- Detection engine (Layers 1, 2A, 2B, 3, 5, 6) and the JSON schema are
  unchanged — the new layer is presentation-only.

## v0.3 — Shell coverage (planned)

- Structural parsing of shell scripts (`bash`, `sh`).
- Detection of pipe-to-shell installers (`curl ... | sh`), `eval` on
  dynamic strings, sensitive env reads, command substitution chains.

## v0.4 — Multi-language structural analysis (planned)

- AST-based analysis for JavaScript and TypeScript (parser TBD: Babel,
  TypeScript compiler API, or tree-sitter).
- Catalog of dangerous calls: `child_process.exec`, `eval`, `Function()`,
  dynamic `require`, outbound `fetch`/`axios` to non-allowlisted hosts.
- Same finding schema and rule ID convention as Layer 2A Python
  (`L2-JS-*` prefix).

## Beyond

- Layer 4 (sandbox execution) remains explicitly out of scope until a clean
  sandboxing primitive is identified.
- Server-side scanning service / shared known-bad database: under
  evaluation, no commitment yet.
