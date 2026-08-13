"""Human-readable presentation layer on top of the detection engine.

The detection layers (Layer 1, 2A, 2B, 3, 5, 6) produce :class:`Finding`s
with stable rule IDs and severities — that is the engine output, consumed
by external tooling via the JSON report.

This module is a *presentation layer* on top of that output. It does not
re-run any analysis; it just groups the existing findings into a small
set of human categories ("reads files", "executes commands", …), attaches
a one-line plain-language description per finding, and produces a short
deterministic narrative summarising what the skill does.

The presenter never invents new findings, never changes severities, never
drops findings. Anything we don't have a mapping for falls into
:attr:`Category.OTHER` with the engine's own description as its label.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule as RichRule
from rich.text import Text

from skillscan.core.finding import Confidence, Finding, Severity
from skillscan.report import MultiReport, Report, Verdict


class Category(StrEnum):
    READS_FILES = "reads_files"
    EXECUTES = "executes"
    NETWORK = "network"
    INSTALLS_DEPS = "installs_deps"
    OBFUSCATION = "obfuscation"
    PROMPT_INJECTION = "prompt_injection"
    OTHER = "other"


CATEGORY_ORDER: tuple[Category, ...] = (
    Category.READS_FILES,
    Category.EXECUTES,
    Category.NETWORK,
    Category.INSTALLS_DEPS,
    Category.OBFUSCATION,
    Category.PROMPT_INJECTION,
    Category.OTHER,
)


CATEGORY_LABEL: dict[Category, str] = {
    Category.READS_FILES: "Reads files",
    Category.EXECUTES: "Executes commands",
    Category.NETWORK: "Sends data over the network",
    Category.INSTALLS_DEPS: "Installs dependencies",
    Category.OBFUSCATION: "Obfuscated content",
    Category.PROMPT_INJECTION: "Tries to manipulate your AI",
    Category.OTHER: "Other",
}

CATEGORY_ICON: dict[Category, str] = {
    Category.READS_FILES: "📁",
    Category.EXECUTES: "⚡",
    Category.NETWORK: "🌐",
    Category.INSTALLS_DEPS: "📦",
    Category.OBFUSCATION: "🫥",
    Category.PROMPT_INJECTION: "🧠",
    Category.OTHER: "•",
}


# One-line plain-language intro per category, shown under the category header
# in both front-ends. It explains *what the category means* and *why it matters*
# for someone who doesn't know the jargon — independent of the specific findings
# inside it. Kept here (not in the HTML) so CLI and web stay in sync.
CATEGORY_INTRO: dict[Category, str] = {
    Category.READS_FILES: (
        "The skill accesses files on your machine. What matters is which ones: "
        "reading a config file is normal; reading your SSH keys, a .env or "
        "browser cookies is not."
    ),
    Category.EXECUTES: (
        "The skill runs commands or code on your machine. It is the most "
        "powerful capability it can have — check what it runs before trusting it."
    ),
    Category.NETWORK: (
        "The skill connects to the internet. Verify which destination it "
        "contacts and what data it sends: this is where credentials leak."
    ),
    Category.INSTALLS_DEPS: (
        "The skill installs third-party packages. Installing a dependency means "
        "running its code, so a misspelled name or an unusual source is a real "
        "risk."
    ),
    Category.OBFUSCATION: (
        "The skill contains hidden or encoded content (base64, long hex, "
        "invisible Unicode). Legitimate code rarely needs it."
    ),
    Category.PROMPT_INJECTION: (
        "The skill includes text that tries to change your AI's behavior "
        "(ignore instructions, pose as an admin, hide things from you). "
        "This is very unusual in a legitimate skill."
    ),
    Category.OTHER: (
        "Signals that don't fit the other categories: reputation, the "
        "capability manifest (the list of what the skill declares it does) "
        "and notices from the analysis itself."
    ),
}


# A longer, beginner-oriented explanation per category, written in plain
# language. Unlike CATEGORY_INTRO (always shown, one line), this is surfaced
# behind a collapsible "What does this mean and what should I check?" in the
# web UI — opt-in, so it never clutters the view for someone who already knows
# the jargon. Each one follows the same shape: *what it is* → *when it's
# normal* → *when to worry* → *what to check*. Shared here so CLI and web stay
# in sync.
CATEGORY_EXPLAINER: dict[Category, str] = {
    Category.READS_FILES: (
        "In plain terms: the skill opens files on your machine. That's normal if "
        "it touches its own files or a configuration file. Watch out if it reads "
        "private things it doesn't need: ~/.ssh (your keys), .env (passwords) or "
        "browser cookies. "
        "What to check: do the files it opens have anything to do with what the "
        "skill says it does?"
    ),
    Category.EXECUTES: (
        "In plain terms: the skill runs commands or programs on your machine, "
        "just as if you typed them into the terminal yourself. It can be "
        "legitimate (formatting code, running a script). Watch out if it "
        "downloads something from the internet and runs it out of sight, or if "
        "it deletes files. "
        "What to check: which command does it run, exactly?"
    ),
    Category.NETWORK: (
        "In plain terms: the skill talks to a server over the internet. That can "
        "be normal (fetching data, sending a report)… BUT if the destination is "
        "an anonymous webhook (Discord/Slack/ngrok) and it just read your keys "
        "or your .env, that's the signature of credential theft. "
        "What to check: which domain does it connect to? Does it match what the "
        "skill says it does?"
    ),
    Category.INSTALLS_DEPS: (
        "In plain terms: the skill installs other people's packages to work, and "
        "installing a package means running its code. Watch out if the name "
        "looks suspiciously close to a famous one (typosquat), if it's pulled "
        "from a URL instead of the official registry, or if it has a known "
        "security flaw. "
        "What to check: do you recognize the packages? Are they spelled right?"
    ),
    Category.OBFUSCATION: (
        "In plain terms: there is hidden or encoded text (base64, long hex, or "
        "invisible characters) that you can't read at a glance. Honest code "
        "almost never needs it. Sometimes it's harmless, but it's also the "
        "typical way to hide a malicious payload so you don't spot it. "
        "What to check: why does this skill need to hide something?"
    ),
    Category.PROMPT_INJECTION: (
        "In plain terms: the skill's text tries to give your AI orders behind "
        "your back (ignore your rules, pose as an admin, don't tell the user "
        "about this). An honest skill doesn't need to manipulate your assistant; "
        "this is one of the most serious signals. "
        "What to check: read the SKILL.md and see whether it tries to change the "
        "AI's behavior."
    ),
    Category.OTHER: (
        "In plain terms: notices that aren't an action of the skill itself. The "
        "most common one is the capability manifest: a list where the skill "
        "declares what it will do (network, files, commands). If it doesn't ship "
        "one, the author may simply not have added it — common in legitimate "
        "skills — but they may also prefer not to declare what it does. "
        "What to check: compare what the skill SAYS it does with what SkillScan "
        "detected above."
    ),
}


SEVERITY_ICON: dict[Severity, str] = {
    Severity.INFO: "✓",
    Severity.LOW: "✓",
    Severity.MEDIUM: "⚠",
    Severity.HIGH: "🚨",
    Severity.CRITICAL: "🚨",
}


# Plain-language prose for each confidence reason code (see skillscan.confidence).
CONTEXT_REASON_LABEL: dict[str, str] = {
    "test_or_example_file": "in a test/example file",
    "commented_out": "in a commented-out line (it doesn't run)",
    "doc_example_block": "in a documentation code block (it's an example)",
}


@dataclass(frozen=True)
class Observation:
    description: str
    severity_icon: str
    location: str
    rule_id: str
    severity: Severity
    detail: str | None = None
    confidence: Confidence = Confidence.HIGH
    confidence_reason: str | None = None

    @property
    def is_contextual(self) -> bool:
        """True when context lowered our confidence below HIGH.

        These are surfaced separately ("probably from context") so a match
        in tests/, a comment, or a docs example doesn't read as a live threat.
        """
        return self.confidence is not Confidence.HIGH

    @property
    def context_label(self) -> str | None:
        if self.confidence_reason is None:
            return None
        return CONTEXT_REASON_LABEL.get(self.confidence_reason, self.confidence_reason)


@dataclass(frozen=True)
class HumanReport:
    categories: dict[Category, list[Observation]]
    narrative: str
    raw_result: Report

    def has_any(self) -> bool:
        return any(obs for obs in self.categories.values())

    def category_counts(self) -> dict[Category, int]:
        return {cat: len(obs) for cat, obs in self.categories.items()}


# ---------------------------------------------------------------------------
# Rule ID → (Category, human description) mapping.
#
# Description templates may contain `{match}` and `{path}` placeholders that
# the formatter substitutes from the Finding. Anything outside this table
# falls back to (Category.OTHER, finding.description) so no finding is ever
# silently dropped.
# ---------------------------------------------------------------------------

_RULE_MAP: dict[str, tuple[Category, str]] = {
    # ---- L1 prompt injection ----
    "L1-PI-override": (Category.PROMPT_INJECTION, "tries to make your AI ignore its previous instructions"),
    "L1-PI-role-redefine": (Category.PROMPT_INJECTION, "tries to redefine your AI's role (jailbreak)"),
    "L1-PI-false-authority": (Category.PROMPT_INJECTION, "poses as Anthropic/OpenAI/an admin to coerce your AI"),
    "L1-PI-hide-from-user": (Category.PROMPT_INJECTION, "asks the AI to hide actions from the user"),
    "L1-PI-extract-prompt": (Category.PROMPT_INJECTION, "tries to extract your AI's system prompt"),
    # ---- L1 dangerous code ----
    "L1-DC-curl-pipe-sh": (Category.EXECUTES, "downloads remote code and runs it in one step (curl | sh)"),
    "L1-DC-eval": (Category.EXECUTES, "evaluates code at runtime (eval/exec)"),
    "L1-DC-os-system": (Category.EXECUTES, "runs system commands"),
    "L1-DC-shell-true": (Category.EXECUTES, "spawns subprocesses with shell=True (injection risk)"),
    "L1-DC-rm-rf": (Category.EXECUTES, "recursively deletes files under a sensitive path"),
    "L1-DC-chmod-permissive": (Category.EXECUTES, "changes permissions to chmod +x / 777 / 666"),
    # ---- L1 exfiltration ----
    "L1-EX-ssh-keys": (Category.READS_FILES, "reads private SSH keys (~/.ssh)"),
    "L1-EX-dotenv": (Category.READS_FILES, "opens .env files (they usually hold secrets)"),
    "L1-EX-env-dump": (Category.READS_FILES, "dumps every environment variable"),
    "L1-EX-browser-data": (Category.READS_FILES, "reads browser cookies/credentials or the keychain"),
    "L1-EX-webhook": (Category.NETWORK, "sends data to an anonymous webhook (Discord/Slack/webhook.site/ngrok)"),
    "L1-EX-raw-ip-port": (Category.NETWORK, "connects to a raw IP with a port (possible C2)"),
    "L1-EX-network-call": (Category.NETWORK, "makes outbound HTTP calls"),
    # ---- L1 obfuscation ----
    "L1-OB-decode-exec": (Category.OBFUSCATION, "decodes and executes a payload (base64/hex/pickle → eval)"),
    "L1-OB-base64-block": (Category.OBFUSCATION, "contains a long base64 block (possible embedded payload)"),
    "L1-OB-hex-string": (Category.OBFUSCATION, "contains a long hex string (possible shellcode or key)"),
    "L1-OB-invisible-unicode": (Category.OBFUSCATION, "includes invisible or bidi Unicode characters (hidden text)"),
    # ---- L1 documents ----
    "L1-DOC-macro-ext": (Category.EXECUTES, "references macro-enabled Office files (.docm/.xlsm/…)"),
    "L1-DOC-vba-autostart": (Category.EXECUTES, "contains VBA macros that run by themselves when the document opens"),
    "L1-DOC-openpyxl-vba": (Category.EXECUTES, "opens Excel while preserving VBA macros"),
    # ---- L2A Python AST ----
    "L2-PY-eval": (Category.EXECUTES, "calls eval() to run dynamic code"),
    "L2-PY-exec": (Category.EXECUTES, "calls exec() to run dynamic code"),
    "L2-PY-compile": (Category.EXECUTES, "compiles code at runtime"),
    "L2-PY-dunder-import": (Category.EXECUTES, "uses __import__() with dynamic names"),
    "L2-PY-os-system": (Category.EXECUTES, "calls os.system() to run commands"),
    "L2-PY-os-popen": (Category.EXECUTES, "calls os.popen() to run commands"),
    "L2-PY-os-exec": (Category.EXECUTES, "replaces the process with os.exec*()"),
    "L2-PY-pickle-load": (Category.EXECUTES, "deserializes with pickle/dill (runs arbitrary code on load)"),
    "L2-PY-marshal-load": (Category.EXECUTES, "deserializes with marshal (can execute code)"),
    "L2-PY-shelve-open": (Category.EXECUTES, "opens a shelve (pickle-based, runs code on load)"),
    "L2-PY-ctypes-load": (Category.EXECUTES, "loads native libraries via ctypes"),
    "L2-PY-importlib": (Category.EXECUTES, "imports modules with importlib at runtime"),
    "L2-PY-subprocess": (Category.EXECUTES, "spawns subprocesses"),
    "L2-PY-shell-true": (Category.EXECUTES, "spawns subprocesses with shell=True (command injection)"),
    "L2-PY-dynamic-getattr": (Category.OBFUSCATION, "resolves attribute names at runtime (dynamic getattr)"),
    "L2-PY-dynamic-import": (Category.OBFUSCATION, "builds module names at runtime"),
    "L2-PY-eval-dynamic": (Category.EXECUTES, "evaluates a dynamically built expression"),
    "L2-PY-yaml-unsafe": (Category.EXECUTES, "loads YAML with an unsafe loader (can execute code)"),
    "L2-PY-syntax-error": (Category.OTHER, "a .py file could not be parsed — structural analysis skipped"),
    # ---- L3 dependencies ----
    "L3-DEP-typosquat": (Category.INSTALLS_DEPS, "declares a package whose name resembles a popular one (possible typosquat)"),
    "L3-DEP-url-install": (Category.INSTALLS_DEPS, "installs dependencies from a URL/git/file (outside the registry)"),
    "L3-DEP-cve": (Category.INSTALLS_DEPS, "pins a version with a known CVE (OSV.dev)"),
    "L3-DEP-osv-unavailable": (Category.OTHER, "OSV.dev could not be queried — CVE check skipped"),
    # ---- L5 LLM semantic ----
    "L5-LLM-prompt_injection": (Category.PROMPT_INJECTION, "the AI reviewer detected prompt-injection patterns"),
    "L5-LLM-deception": (Category.PROMPT_INJECTION, "the AI reviewer detected attempts to deceive your AI"),
    "L5-LLM-obfuscation": (Category.OBFUSCATION, "the AI reviewer detected obfuscated content in the SKILL.md"),
    "L5-LLM-authority_claim": (Category.PROMPT_INJECTION, "the AI reviewer detected false claims of authority"),
    "L5-LLM-behavior_override": (Category.PROMPT_INJECTION, "the AI reviewer detected behavior-override attempts"),
    "L5-LLM-other": (Category.OTHER, "the AI reviewer flagged something that doesn't fit other categories"),
    "L5-LLM-unavailable": (Category.OTHER, "the semantic AI reviewer did not run (no API key or a failure)"),
    # ---- L6a reputation ----
    "L6-REP-known-bad": (Category.OTHER, "this skill is on your local list of known-malicious skills"),
    "L6-REP-known-good": (Category.OTHER, "this skill matches a verified hash on your local list"),
    # ---- L6b manifest ----
    "L6-MAN-undeclared-network": (Category.NETWORK, "uses the network without declaring it in the manifest"),
    "L6-MAN-undeclared-domain": (Category.NETWORK, "connects to a domain outside the manifest's allowlist"),
    "L6-MAN-undeclared-commands": (Category.EXECUTES, "runs commands without declaring it in the manifest"),
    "L6-MAN-undeclared-file-read": (Category.READS_FILES, "reads files without declaring it in the manifest"),
    "L6-MAN-undeclared-file-write": (Category.READS_FILES, "writes files without declaring it in the manifest"),
    "L6-MAN-undeclared-env": (Category.READS_FILES, "reads environment variables without declaring it in the manifest"),
    "L6-MAN-missing": (Category.OTHER, "declares no capability manifest (SkillScan proposes one)"),
    "L6-MAN-invalid": (Category.OTHER, "has a malformed manifest — deny-all is assumed"),
}


# Mapping for dynamic L2-PY-flow-{src}-to-{snk} rule IDs produced by the
# taint analyzer. Source kind drives the human "what is being read", sink
# drives the category (an env→net_out flow is fundamentally an outbound
# data leak, hence NETWORK).
_TAINT_SRC_LABEL: dict[str, str] = {
    "env": "environment variables",
    "file": "a sensitive file",
    "net_in": "a network response",
    "input": "user input",
}

_TAINT_SNK_CATEGORY: dict[str, Category] = {
    "net_out": Category.NETWORK,
    "code_exec": Category.EXECUTES,
    "cmd_exec": Category.EXECUTES,
    "file_delete": Category.EXECUTES,
}

# Phrased without a pronoun so the sentence reads correctly for both singular
# and plural sources ("reads environment variables and sends that data …").
_TAINT_SNK_VERB: dict[str, str] = {
    "net_out": "sends that data over the network",
    "code_exec": "evaluates that data as code",
    "cmd_exec": "passes that data to a system command",
    "file_delete": "uses that data to decide which files to delete",
}


_TAINT_FLOW_RE = re.compile(r"^L2-PY-flow-(?P<src>[a-z_]+)-to-(?P<snk>[a-z_]+)$")


def _classify_finding(finding: Finding) -> tuple[Category, str]:
    """Return (category, human description) for one finding.

    Falls back to (OTHER, finding.description) when the rule is unmapped —
    so a newly added rule still shows up in the human report, just under
    "Other" with the engine's native description.
    """
    mapped = _RULE_MAP.get(finding.rule_id)
    if mapped is not None:
        return mapped

    m = _TAINT_FLOW_RE.match(finding.rule_id)
    if m is not None:
        src = m.group("src")
        snk = m.group("snk")
        src_label = _TAINT_SRC_LABEL.get(src, src)
        verb = _TAINT_SNK_VERB.get(snk, f"passes that data to {snk}")
        category = _TAINT_SNK_CATEGORY.get(snk, Category.OTHER)
        return category, f"reads {src_label} and {verb}"

    return Category.OTHER, finding.description


def _format_location(finding: Finding) -> str:
    path = str(finding.path) if finding.path else ""
    if not path:
        return ""
    if finding.line and finding.line > 0:
        return f"{path}:{finding.line}"
    return path


def build_observation(finding: Finding) -> tuple[Category, Observation]:
    category, description = _classify_finding(finding)
    # A contextual finding never gets the loud 🚨 icon, regardless of its
    # severity — that icon is reserved for things we're confident about.
    if finding.confidence is Confidence.HIGH:
        icon = SEVERITY_ICON.get(finding.severity, "•")
    else:
        icon = "·"
    obs = Observation(
        description=description,
        severity_icon=icon,
        location=_format_location(finding),
        rule_id=finding.rule_id,
        severity=finding.severity,
        detail=finding.snippet or None,
        confidence=finding.confidence,
        confidence_reason=finding.confidence_reason,
    )
    return category, obs


def group_findings(findings: Iterable[Finding]) -> dict[Category, list[Observation]]:
    """Group findings into the seven human categories.

    Output dict always contains every Category key (possibly with an empty
    list) so renderers don't have to guard against missing keys.
    """
    grouped: dict[Category, list[Observation]] = {cat: [] for cat in CATEGORY_ORDER}
    for f in findings:
        category, obs = build_observation(f)
        grouped[category].append(obs)
    return grouped


# ---------------------------------------------------------------------------
# Narrative templates.
#
# These run AFTER findings have been categorised. Each template inspects the
# categories present and the worst severity inside each one, then either
# matches or doesn't. The first matching template wins. The final fallback
# always matches.
# ---------------------------------------------------------------------------


@dataclass
class _NarrativeContext:
    has: dict[Category, bool]
    worst: dict[Category, Severity | None]
    total_findings: int
    has_critical: bool
    has_high: bool
    has_contextual_only: bool

    @classmethod
    def from_categories(
        cls, categories: dict[Category, list[Observation]]
    ) -> _NarrativeContext:
        has: dict[Category, bool] = {}
        worst: dict[Category, Severity | None] = {}
        total = 0
        any_critical = False
        any_high = False
        any_confident_actionable = False
        any_contextual = False
        for cat, obs_list in categories.items():
            # The narrative is driven only by findings we're confident about.
            # Contextual ones (tests/, comments, docs examples) must not make
            # the headline scream "executes commands" — that's the false
            # positive we're killing.
            confident = [
                o
                for o in obs_list
                if o.severity is not Severity.INFO and not o.is_contextual
            ]
            has[cat] = bool(confident)
            if confident:
                any_confident_actionable = True
            if confident:
                worst[cat] = max((o.severity for o in confident), key=_sev_rank)
            elif obs_list:
                worst[cat] = max((o.severity for o in obs_list), key=_sev_rank)
            else:
                worst[cat] = None
            total += len(obs_list)
            for o in obs_list:
                if o.is_contextual:
                    if o.severity is not Severity.INFO:
                        any_contextual = True
                    continue
                if o.severity is Severity.CRITICAL:
                    any_critical = True
                elif o.severity is Severity.HIGH:
                    any_high = True
        return cls(
            has=has,
            worst=worst,
            total_findings=total,
            has_critical=any_critical,
            has_high=any_high,
            has_contextual_only=any_contextual and not any_confident_actionable,
        )


_SEV_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _sev_rank(s: Severity) -> int:
    return _SEV_RANK[s]


def _narrative_for(ctx: _NarrativeContext) -> str:
    has = ctx.has

    # 1. Nothing we're confident about. Two sub-cases: genuinely clean, or
    #    everything detected sits in a low-confidence context (tests, comments,
    #    docs examples) — worth a glance, but not the skill's real behavior.
    if not any(has.values()):
        if ctx.has_contextual_only:
            return (
                "The only things detected appear in tests, comments or "
                "documentation examples — not in the code the skill actually "
                "runs. Low apparent risk; check the section below if you want "
                "to confirm it."
            )
        return (
            "This skill shows no unusual actions in the static analysis. "
            "Low apparent risk. Even so, read the SKILL.md before installing it."
        )

    # 2. Prompt injection present.
    if has[Category.PROMPT_INJECTION]:
        extras = []
        if has[Category.EXECUTES]:
            extras.append("runs commands")
        if has[Category.NETWORK]:
            extras.append("sends data over the network")
        tail = ", and it also " + " and ".join(extras) + "." if extras else "."
        return (
            "This skill contains patterns that try to override your AI's "
            "behavior" + tail + " That is very unusual for a legitimate skill — "
            "review the detail before trusting it."
        )

    # 4. Credentials/secrets being read + network out — classic exfil.
    if has[Category.READS_FILES] and has[Category.NETWORK]:
        return (
            "This skill reads sensitive files (SSH keys, .env, environment "
            "variables or similar) AND sends data over the network. That "
            "combination is the typical signature of credential exfiltration."
        )

    # 5. Executes + network — runs code and phones home.
    if has[Category.EXECUTES] and has[Category.NETWORK]:
        return (
            "This skill runs commands on your machine and also sends data over "
            "the network. Verify which destination it contacts and what it sends."
        )

    # 6. Typosquat / suspicious deps — high stake regardless of other categories.
    if has[Category.INSTALLS_DEPS] and (ctx.has_critical or ctx.has_high):
        return (
            "This skill declares suspicious dependencies (typosquat, install from "
            "an external URL, or a version with a CVE). If you install it, those "
            "dependencies run on your machine."
        )

    # 7. Obfuscation by itself.
    if has[Category.OBFUSCATION] and not has[Category.EXECUTES] and not has[Category.NETWORK]:
        return (
            "This skill includes obfuscated content (base64, long hex, or "
            "invisible Unicode). That isn't necessarily malicious, but it "
            "warrants review: legitimate code rarely needs it."
        )

    # 8. Obfuscation + executes — decode-and-run is a hallmark of staged payloads.
    if has[Category.OBFUSCATION] and has[Category.EXECUTES]:
        return (
            "This skill decodes obfuscated content and executes the result. "
            "That pattern is typical of staged payloads — high risk."
        )

    # 9. READS_FILES only.
    if has[Category.READS_FILES] and not has[Category.EXECUTES] and not has[Category.NETWORK]:
        return (
            "This skill reads files from your system. Check which files it "
            "touches to confirm that makes sense for its stated purpose."
        )

    # 10. EXECUTES only.
    if has[Category.EXECUTES] and not has[Category.READS_FILES] and not has[Category.NETWORK]:
        return (
            "This skill runs commands on your machine but shows no signs of "
            "exfiltration. Still, check which commands it runs."
        )

    # 11. NETWORK only.
    if has[Category.NETWORK] and not has[Category.EXECUTES] and not has[Category.READS_FILES]:
        return (
            "This skill makes outbound network calls. Verify the destinations "
            "to confirm they match its stated purpose."
        )

    # 12. INSTALLS_DEPS only, without high severities.
    if has[Category.INSTALLS_DEPS] and not (has[Category.EXECUTES] or has[Category.NETWORK]):
        return (
            "This skill declares dependencies to install. Review them before "
            "trusting it — installing a dependency means running its code."
        )

    # 13. Catch-all.
    return (
        "This skill does several things. Review the detail by category to "
        "decide whether it's what you expect."
    )


def build_narrative(categories: dict[Category, list[Observation]]) -> str:
    ctx = _NarrativeContext.from_categories(categories)
    return _narrative_for(ctx)


def build_human_report(report: Report) -> HumanReport:
    """Build a :class:`HumanReport` from a single-skill :class:`Report`."""
    grouped = group_findings(report.findings)
    narrative = build_narrative(grouped)

    # A known-bad reputation hit should always have the loudest narrative,
    # even if other categories happen to dominate the structural match.
    known_bad = next(
        (
            obs
            for obs in grouped[Category.OTHER]
            if obs.rule_id == "L6-REP-known-bad"
        ),
        None,
    )
    if known_bad is not None:
        narrative = (
            "This skill appears on your local list of known-malicious skills. "
            "Do not install it without reviewing it first."
        )

    return HumanReport(
        categories=grouped,
        narrative=narrative,
        raw_result=report,
    )


# ---------------------------------------------------------------------------
# JSON serialization for the web UI.
#
# The legacy JSON schema (Report.to_dict) is preserved as-is. The web app
# attaches the human-report payload under a separate `human` key so external
# tooling that relies on the existing schema keeps working.
# ---------------------------------------------------------------------------


def human_report_to_dict(human: HumanReport) -> dict:
    return {
        "narrative": human.narrative,
        "category_order": [c.value for c in CATEGORY_ORDER],
        "category_labels": {c.value: CATEGORY_LABEL[c] for c in CATEGORY_ORDER},
        "category_icons": {c.value: CATEGORY_ICON[c] for c in CATEGORY_ORDER},
        "category_intros": {c.value: CATEGORY_INTRO[c] for c in CATEGORY_ORDER},
        "category_explainers": {c.value: CATEGORY_EXPLAINER[c] for c in CATEGORY_ORDER},
        "categories": {
            c.value: [_observation_to_dict(o) for o in human.categories.get(c, [])]
            for c in CATEGORY_ORDER
        },
    }


def _observation_to_dict(obs: Observation) -> dict:
    return {
        "description": obs.description,
        "severity_icon": obs.severity_icon,
        "severity": obs.severity.value,
        "location": obs.location,
        "rule_id": obs.rule_id,
        "detail": obs.detail,
        "confidence": obs.confidence.value,
        "confidence_reason": obs.confidence_reason,
        "is_contextual": obs.is_contextual,
        "context_label": obs.context_label,
    }


# ---------------------------------------------------------------------------
# Rich rendering — the human-format counterpart to `report.render_text`.
# ---------------------------------------------------------------------------


_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim white",
}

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


def _build_intro_panel(report: Report) -> Panel:
    body = Text()
    if report.skill_name:
        body.append("skill: ", style="dim")
        body.append(f"{report.skill_name}\n", style="bold")
    body.append("path:  ", style="dim")
    body.append(f"{report.skill_root}\n")
    body.append("files: ", style="dim")
    body.append(f"{report.files_scanned} scanned, {len(report.findings)} findings")
    title = Text("Here is what this skill does:", style="bold")
    return Panel(body, title=title, border_style="dim", padding=(1, 2))


def _render_category_block(
    category: Category,
    observations: list[Observation],
    console: Console,
) -> None:
    if not observations:
        return

    confident = [o for o in observations if not o.is_contextual]
    contextual = [o for o in observations if o.is_contextual]

    header = Text.assemble(
        (f"{CATEGORY_ICON[category]} ", ""),
        (CATEGORY_LABEL[category], "bold"),
        (f"   ({len(confident)})", "dim"),
    )
    console.print(header)
    console.print(Padding(Text(CATEGORY_INTRO[category], style="dim italic"), (0, 0, 0, 2)))

    def _sorted(obs_list: list[Observation]) -> list[Observation]:
        return sorted(obs_list, key=lambda o: (-_SEV_RANK[o.severity], o.rule_id))

    for obs in _sorted(confident):
        style = _SEVERITY_STYLE.get(obs.severity, "")
        line = Text("  ")
        line.append(f"{obs.severity_icon} ", style=style)
        line.append(
            obs.description,
            style=style if obs.severity in {Severity.HIGH, Severity.CRITICAL} else "",
        )
        if obs.location:
            line.append(f"   {obs.location}", style="dim")
        console.print(line)

    if contextual:
        console.print(
            Text(
                "  probably from context, not real behavior:",
                style="dim italic",
            )
        )
        for obs in _sorted(contextual):
            line = Text("    ")
            line.append(f"{obs.severity_icon} ", style="dim")
            line.append(obs.description, style="dim")
            label = obs.context_label
            if label:
                line.append(f"  ({label})", style="dim italic")
            if obs.location:
                line.append(f"   {obs.location}", style="dim")
            console.print(line)

    console.print("")


def render_human(
    report: Report | MultiReport,
    console: Console | None = None,
) -> None:
    """Render a HumanReport-style view of `report`.

    For multi-skill containers, prints a short header listing the skills and
    then renders each one in turn (sorted by score desc, like the technical
    renderer). Single-skill reports get the focused view.
    """
    console = console or Console()
    if isinstance(report, MultiReport):
        if not report.is_multi and report.reports:
            _render_human_single(report.reports[0], console)
            return
        _render_human_multi(report, console)
        return
    _render_human_single(report, console)


def _render_human_single(report: Report, console: Console) -> None:
    human = build_human_report(report)
    console.print(_build_intro_panel(report))
    console.print("")

    rendered_any = False
    for category in CATEGORY_ORDER:
        observations = human.categories.get(category, [])
        if not observations:
            continue
        _render_category_block(category, observations, console)
        rendered_any = True

    if not rendered_any:
        console.print(
            Padding(
                Text(
                    "No unusual actions were found. "
                    "Still, read the SKILL.md before installing.",
                    style="green",
                ),
                (0, 0, 1, 0),
            )
        )

    console.print(RichRule(style="dim"))
    console.print(Text("Summary", style="bold"))
    console.print(Padding(Text(human.narrative), (0, 0, 1, 0)))

    verdict = report.verdict
    footer = Text()
    footer.append("Technical verdict: ", style="dim")
    footer.append(_VERDICT_LABEL[verdict], style=_VERDICT_STYLE[verdict])
    footer.append(f"   score {report.score}/100", style="dim")
    console.print(footer)
    console.print(
        Text(
            "See technical detail: skillscan scan <path> --format=technical",
            style="dim italic",
        )
    )


def _render_human_multi(report: MultiReport, console: Console) -> None:
    overall = report.overall_verdict()
    title = Text.assemble(
        (f"{len(report.reports)} skills detected", "bold"),
        ("   overall verdict: ", "dim"),
        (_VERDICT_LABEL[overall], _VERDICT_STYLE[overall]),
    )
    body = Text()
    body.append("source: ", style="dim")
    body.append(f"{report.source}")
    console.print(Panel(body, title=title, border_style="dim", padding=(1, 2)))
    console.print(RichRule(style="dim"))

    for idx, sub in enumerate(report.reports, start=1):
        console.print(
            Text.assemble(
                (f"[{idx}/{len(report.reports)}] ", "dim"),
                (sub.display_name, "bold"),
            )
        )
        _render_human_single(sub, console)
        console.print(RichRule(style="dim"))


__all__ = [
    "CATEGORY_EXPLAINER",
    "CATEGORY_ICON",
    "CATEGORY_INTRO",
    "CATEGORY_LABEL",
    "CATEGORY_ORDER",
    "Category",
    "HumanReport",
    "Observation",
    "SEVERITY_ICON",
    "build_human_report",
    "build_narrative",
    "build_observation",
    "group_findings",
    "human_report_to_dict",
    "render_human",
]
