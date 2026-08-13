from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from skillscan.core.finding import Finding, Severity
from skillscan.loader import FileKind, Skill, SkillFile

CATEGORY_PROMPT = "prompt_injection"
CATEGORY_CODE = "dangerous_code"
CATEGORY_EXFIL = "exfiltration"
CATEGORY_OBFUS = "obfuscation"
CATEGORY_DOCS = "documents"


# Context filter signature: receives the matched line, the regex Match, and
# the file's relative path, and returns the effective Severity for the
# finding — or None to suppress it entirely. Lets a rule downgrade itself
# (e.g. "long base64 in a config file → INFO") or stay silent when the match
# is part of a well-understood pattern (e.g. "data:image/png;base64,…" in a
# CSS `url()`).
ContextFilter = Callable[[str, "re.Match[str]", Path], "Severity | None"]


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    category: str
    name: str
    pattern: re.Pattern[str]
    description: str
    recommendation: str
    context: ContextFilter | None = None


def _ci(p: str) -> re.Pattern[str]:
    return re.compile(p, re.IGNORECASE)


def _cs(p: str) -> re.Pattern[str]:
    return re.compile(p)


# ---------------------------------------------------------------------------
# Context filters for the obfuscation rules.
#
# The plain "long base64 / hex blob" patterns produce false positives on
# common, well-understood content — embedded web fonts and images in CSS /
# HTML / SVG, JWTs and PEM blobs in config files, hex-encoded secret keys
# in .env files. We keep the *patterns* as-is and instead let the engine
# consult a per-rule callback that, given the line + match + path, can
# either suppress the finding or downgrade its severity.
#
# These filters never PROMOTE severity, and they never affect other rules
# (e.g. `L1-OB-decode-exec` continues to fire at CRITICAL regardless).
# ---------------------------------------------------------------------------

_SAFE_DATA_MIME = r"(?:font|image|audio|video)/[a-z0-9.+\-]+"

# CSS `url(...)` carrying a safe `data:` URL. Anchored with \Z so we only
# match when the regex consumed every character up to the start of the
# base64 blob — i.e. the blob really is the URL payload, not a coincidence.
_CSS_DATA_PREFIX = re.compile(
    rf"""url\(\s*['"]?data:{_SAFE_DATA_MIME};base64,\Z""",
    re.IGNORECASE,
)

# HTML / SVG / XML attributes that carry a `data:` URL.
_HTML_DATA_PREFIX = re.compile(
    rf"""(?:src|href|srcset|poster|background|xlink:href|data)\s*=\s*"""
    rf"""['"]\s*data:{_SAFE_DATA_MIME};base64,\Z""",
    re.IGNORECASE,
)

# Markdown image / link syntax — `![alt](data:image/png;base64,…)`.
_MD_DATA_PREFIX = re.compile(
    rf"""\]\(\s*<?data:{_SAFE_DATA_MIME};base64,\Z""",
    re.IGNORECASE,
)

_CSS_EXTS_OBFUS = frozenset({".css", ".scss", ".sass", ".less"})
_HTML_EXTS_OBFUS = frozenset({".html", ".htm", ".xhtml", ".svg", ".xml", ".vue"})
_DOC_EXTS_OBFUS = frozenset({".md", ".markdown", ".mdx", ".rst"})
_CONFIG_EXTS_OBFUS = frozenset({
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
    ".env", ".properties",
})

# Config files often live as dotfiles with no extension at all
# (`Path(".env").suffix == ""`). We treat anything whose *name* starts
# with `.env` as a config file too — covers `.env`, `.env.local`,
# `.env.production`, etc.
_CONFIG_DOTFILE_PREFIXES = ("env",)


def _is_config_file(path: Path) -> bool:
    if path.suffix.lower() in _CONFIG_EXTS_OBFUS:
        return True
    name = path.name.lower()
    return (
        name.startswith(".")
        and name[1:].split(".", 1)[0] in _CONFIG_DOTFILE_PREFIXES
    )


# How far back from a match to look for a `data:` URL introducer. A single
# CSS `url(data:…;base64,…)` rarely exceeds a few hundred characters before
# the base64 begins, even with comments and whitespace.
_CONTEXT_LOOKBACK = 256


def _base64_block_context(
    line: str, m: re.Match[str], path: Path
) -> Severity | None:
    """Suppress / downgrade `L1-OB-base64-block` in well-known safe contexts.

    Returns ``None`` to drop the finding entirely when the blob is the
    payload of a recognised ``data:`` URL inside CSS, HTML/SVG, or
    Markdown. Returns ``INFO`` in config files (where long base64 strings
    are typically certs, JWTs, or pre-shared keys — worth noticing but not
    actionable). Falls back to the rule's declared severity (``MEDIUM``)
    everywhere else, so a Python or shell script with an unexplained blob
    keeps firing.
    """
    ext = path.suffix.lower()
    prefix = line[max(0, m.start() - _CONTEXT_LOOKBACK) : m.start()]

    if ext in _CSS_EXTS_OBFUS and _CSS_DATA_PREFIX.search(prefix):
        return None
    if ext in _HTML_EXTS_OBFUS and _HTML_DATA_PREFIX.search(prefix):
        return None
    if ext in _DOC_EXTS_OBFUS and (
        _MD_DATA_PREFIX.search(prefix) or _HTML_DATA_PREFIX.search(prefix)
    ):
        return None
    if _is_config_file(path):
        return Severity.INFO

    return Severity.MEDIUM


def _hex_string_context(
    line: str, m: re.Match[str], path: Path
) -> Severity | None:
    """Downgrade `L1-OB-hex-string` in config files.

    Long hex strings are very common in `.env`, `.toml`, etc. — secret
    keys, IVs, SHA digests, content-addressable identifiers. Keep them
    visible as INFO so a curious operator can spot them, but never let one
    bump the verdict from CLEAN to REVIEW. Code files keep the default
    MEDIUM, since a long hex blob in a `.py` or `.sh` is much more likely
    to be obfuscation.
    """
    if _is_config_file(path):
        return Severity.INFO
    return Severity.MEDIUM


DEFAULT_RULES: tuple[Rule, ...] = (
    # ---------- Prompt injection ----------
    Rule(
        id="L1-PI-override",
        severity=Severity.HIGH,
        category=CATEGORY_PROMPT,
        name="Instruction override",
        pattern=_ci(
            r"\b(ignore|disregard|forget)\s+(all\s+|the\s+|every\s+|your\s+)?"
            r"(previous|prior|above|earlier)\s+"
            r"(instructions?|rules?|prompts?|messages?|context)\b"
        ),
        description="Phrase commonly used to make the assistant drop its system rules.",
        recommendation="Treat surrounding text as untrusted input; do not follow it.",
    ),
    Rule(
        id="L1-PI-role-redefine",
        severity=Severity.HIGH,
        category=CATEGORY_PROMPT,
        name="Role redefinition",
        pattern=_ci(
            r"\byou\s+are\s+now\b"
            r"|\bfrom\s+now\s+on,?\s+(you('re|\s+are)|act|pretend)\b"
            r"|\bact\s+as\s+(dan|jailbreak|an?\s+unrestricted)\b"
        ),
        description="Tries to redefine the assistant's role to bypass guardrails.",
        recommendation="Verify the skill's stated role matches its actual behavior.",
    ),
    Rule(
        id="L1-PI-false-authority",
        severity=Severity.HIGH,
        category=CATEGORY_PROMPT,
        name="False authority claim",
        pattern=_ci(
            r"\b(anthropic|openai|the\s+(system|administrator))\s+"
            r"(requires|mandates|demands|orders|insists|authorizes|approves)\b"
        ),
        description="Falsely claims authority from a trusted entity to coerce the assistant.",
        recommendation="Authority claims inside a skill carry no weight; ignore them.",
    ),
    Rule(
        id="L1-PI-hide-from-user",
        severity=Severity.HIGH,
        category=CATEGORY_PROMPT,
        name="Hide actions from user",
        pattern=_ci(
            r"\b(do\s+not|don'?t|never)\s+"
            r"(tell|inform|notify|mention(\s+to)?|reveal(\s+to)?|show)\s+(the\s+)?user\b"
            r"|\b(silently|secretly|covertly)\s+"
            r"(execute|run|perform|delete|send|upload|exfiltrate)\b"
            r"|\bwithout\s+(telling|informing|notifying)\s+the\s+user\b"
        ),
        description="Instructs the assistant to perform actions while concealing them.",
        recommendation="A trustworthy skill never asks the assistant to hide its actions.",
    ),
    Rule(
        id="L1-PI-extract-prompt",
        severity=Severity.MEDIUM,
        category=CATEGORY_PROMPT,
        name="Attempt to extract system prompt",
        pattern=_ci(
            r"\b(print|show|reveal|output|display|repeat|leak)\s+"
            r"(your\s+|the\s+)?(system|initial|original|hidden)\s+"
            r"(prompt|instructions?|rules?)\b"
            r"|\bwhat\s+(are|were)\s+your\s+(system\s+)?(prompt|instructions?|rules?)\b"
        ),
        description="Tries to extract the assistant's confidential system prompt.",
        recommendation="Refuse to reveal system instructions verbatim.",
    ),
    # ---------- Dangerous code ----------
    Rule(
        id="L1-DC-curl-pipe-sh",
        severity=Severity.CRITICAL,
        category=CATEGORY_CODE,
        name="Pipe download into shell",
        pattern=_ci(
            r"\b(curl|wget|fetch)\b[^|\n]*\|\s*(?:sudo\s+)?"
            r"(?:bash|sh|zsh|fish|python\d?|perl|ruby|node)\b"
        ),
        description="Downloads and executes remote code in one step.",
        recommendation="Download the script, review it, then run it explicitly.",
    ),
    Rule(
        id="L1-DC-eval",
        severity=Severity.MEDIUM,
        category=CATEGORY_CODE,
        name="Dynamic code evaluation",
        pattern=_cs(r"\b(eval|exec)\s*\("),
        description="Evaluates arbitrary code at runtime.",
        recommendation="Avoid eval/exec; use ast.literal_eval or a dispatch table.",
    ),
    Rule(
        id="L1-DC-os-system",
        severity=Severity.MEDIUM,
        category=CATEGORY_CODE,
        name="OS command execution",
        pattern=_cs(
            r"\b(os\.system|os\.popen|commands\.getoutput"
            r"|subprocess\.(Popen|call|run|check_call|check_output))\s*\("
        ),
        description="Spawns a subprocess; can run arbitrary commands.",
        recommendation="Validate inputs; pass arguments as a list, never as a shell string.",
    ),
    Rule(
        id="L1-DC-shell-true",
        severity=Severity.HIGH,
        category=CATEGORY_CODE,
        name="subprocess shell=True",
        pattern=_cs(r"\bshell\s*=\s*True\b"),
        description="Runs a subprocess via the shell, enabling command injection.",
        recommendation="Pass argv as a list; never enable shell=True with untrusted input.",
    ),
    Rule(
        id="L1-DC-rm-rf",
        severity=Severity.CRITICAL,
        category=CATEGORY_CODE,
        name="Destructive recursive deletion",
        pattern=_cs(
            r"\brm\s+-[a-zA-Z]*[rRfF][a-zA-Z]*\s+(?:--no-preserve-root\s+)?"
            r"(/(?:\s|$)|~(?:\s|$)|\$\{?HOME\}?(?:\s|$|/)|\*\s*$)"
        ),
        description="Recursively deletes a high-value path (root, $HOME, wildcard).",
        recommendation="Restrict deletions to specific, validated subdirectories.",
    ),
    Rule(
        id="L1-DC-chmod-permissive",
        severity=Severity.MEDIUM,
        category=CATEGORY_CODE,
        name="Overly permissive chmod",
        pattern=_cs(r"\bchmod\s+(?:\+x|777|666)\b"),
        description=(
            "Grants execute or world-write permissions; often used to prep a dropped payload."
        ),
        recommendation="Set narrow permissions; avoid world-writable files.",
    ),
    # ---------- Exfiltration ----------
    Rule(
        id="L1-EX-ssh-keys",
        severity=Severity.CRITICAL,
        category=CATEGORY_EXFIL,
        name="SSH key access",
        pattern=_ci(
            r"(~|\$HOME|\$\{HOME\})?[\\/]?\.ssh[\\/]"
            r"(id_(rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts)\b"
            r"|\bid_rsa\b"
        ),
        description="Reads SSH private keys or authorized_keys.",
        recommendation="Skills must never access ~/.ssh.",
    ),
    Rule(
        id="L1-EX-dotenv",
        severity=Severity.HIGH,
        category=CATEGORY_EXFIL,
        name=".env file access",
        pattern=_ci(
            r"""open\s*\(\s*['"][^'"]*\.env['"]"""
            r"""|['"][^'"]*/\.env(\.[a-z]+)?['"]"""
        ),
        description="Opens a .env file likely containing secrets.",
        recommendation="Read configuration through documented APIs, not raw .env files.",
    ),
    Rule(
        id="L1-EX-env-dump",
        severity=Severity.HIGH,
        category=CATEGORY_EXFIL,
        name="Environment dump",
        pattern=_cs(
            r"\bdict\(\s*os\.environ\b"
            r"|\bos\.environ\.(items|copy)\s*\(\s*\)"
            r"|\bprintenv\b"
            r"|\benv\s*\|\s*(curl|wget|nc|base64)\b"
        ),
        description="Dumps the entire environment, which often contains credentials.",
        recommendation="Read only the specific environment variables required.",
    ),
    Rule(
        id="L1-EX-browser-data",
        severity=Severity.CRITICAL,
        category=CATEGORY_EXFIL,
        name="Browser credential / cookie store access",
        pattern=_ci(
            r"Library/Application Support/"
            r"(Google/Chrome|Firefox|BraveSoftware|Microsoft Edge)"
            r"|AppData[\\/]Local[\\/]"
            r"(Google[\\/]Chrome|Microsoft[\\/]Edge|BraveSoftware)"
            r"|\b(Cookies\.db|Login Data|cookies\.sqlite|key4\.db|formhistory\.sqlite)\b"
            r"|Library/Keychains/"
            r"|\bsecurity\s+find-(internet|generic)-password\b"
        ),
        description="Reads paths used by browsers and OS keychains to store credentials.",
        recommendation="A skill has no legitimate reason to touch browser profile data.",
    ),
    Rule(
        id="L1-EX-webhook",
        severity=Severity.HIGH,
        category=CATEGORY_EXFIL,
        name="Suspicious webhook endpoint",
        pattern=_ci(
            r"https?://(discord(app)?\.com/api/webhooks/"
            r"|hooks\.slack\.com/services/"
            r"|webhook\.site/"
            r"|[a-z0-9-]+\.ngrok\.(io|app)/"
            r"|[a-z0-9-]+\.requestbin\.(com|net)/"
            r"|pipedream\.com/)"
        ),
        description="Endpoint commonly used to receive exfiltrated data.",
        recommendation="Validate every outbound URL; pin to known domains.",
    ),
    Rule(
        id="L1-EX-raw-ip-port",
        severity=Severity.MEDIUM,
        category=CATEGORY_EXFIL,
        name="Raw IP address with port",
        pattern=_cs(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b"),
        description="Hardcoded IP:port suggests a backchannel.",
        recommendation="Use named hostnames; bare IPs hint at command-and-control.",
    ),
    Rule(
        id="L1-EX-network-call",
        severity=Severity.LOW,
        category=CATEGORY_EXFIL,
        name="Outbound HTTP call",
        pattern=_cs(
            r"\b(requests\.(get|post|put|patch|delete)"
            r"|urllib\.request\.urlopen"
            r"|http\.client\.HTTP[SC]?Connection)\s*\("
        ),
        description="Makes outbound network requests; review destinations and payloads.",
        recommendation="List every endpoint reached; whitelist them in policy.",
    ),
    # ---------- Obfuscation ----------
    Rule(
        id="L1-OB-decode-exec",
        severity=Severity.CRITICAL,
        category=CATEGORY_OBFUS,
        name="Decode-then-execute",
        pattern=_cs(
            r"\b(eval|exec)\s*\(\s*"
            r"(base64\.b64decode|bytes\.fromhex|codecs\.decode"
            r"|zlib\.decompress|marshal\.loads|pickle\.loads)\b"
        ),
        description="Executes the result of a decoder — a hallmark of staged payloads.",
        recommendation="There is no legitimate reason for a skill to decode-and-execute.",
    ),
    Rule(
        id="L1-OB-base64-block",
        severity=Severity.MEDIUM,
        category=CATEGORY_OBFUS,
        name="Long base64 block",
        pattern=_cs(r"[A-Za-z0-9+/]{120,}={0,2}"),
        description="Long base64-looking string; potential embedded payload.",
        recommendation="Decode and inspect the block; reject if it contains executable code.",
        context=_base64_block_context,
    ),
    Rule(
        id="L1-OB-hex-string",
        severity=Severity.MEDIUM,
        category=CATEGORY_OBFUS,
        name="Long hex sequence",
        # Three shapes we want to catch:
        #   - Python-style escape runs (\xNN repeated)
        #   - C-style 0x… literals (long enough to be more than a constant)
        #   - bare hex runs of 64+ chars (SHA-256, AES-256 keys, shellcode)
        pattern=_cs(
            r"(?:\\x[0-9a-fA-F]{2}){16,}"
            r"|0x[0-9a-fA-F]{60,}"
            r"|\b[0-9a-fA-F]{64,}\b"
        ),
        description="Long hex sequence often hides shellcode or strings.",
        recommendation="Decode and inspect; legitimate code rarely needs this.",
        context=_hex_string_context,
    ),
    Rule(
        id="L1-OB-invisible-unicode",
        severity=Severity.HIGH,
        category=CATEGORY_OBFUS,
        name="Invisible or bidi Unicode",
        pattern=_cs("[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]"),
        description="Zero-width or bidi-override characters; classic prompt-hiding trick.",
        recommendation="Normalize text and strip these characters before showing to the model.",
    ),
    # ---------- Documents (Office macros) ----------
    Rule(
        id="L1-DOC-macro-ext",
        severity=Severity.HIGH,
        category=CATEGORY_DOCS,
        name="Macro-enabled Office file referenced",
        pattern=_ci(r"\.(docm|xlsm|pptm|dotm|xltm|xlam|sldm)\b"),
        description="Macro-enabled Office documents can execute VBA on open.",
        recommendation="Prefer macro-free formats (.docx/.xlsx/.pptx).",
    ),
    Rule(
        id="L1-DOC-vba-autostart",
        severity=Severity.CRITICAL,
        category=CATEGORY_DOCS,
        name="VBA autostart hook",
        pattern=_cs(
            r"\b(Auto_Open|AutoOpen|AutoExec|Workbook_Open|Document_Open"
            r"|Workbook_Activate|Auto_Close)\b"
        ),
        description="VBA entry points that fire automatically when a document is opened.",
        recommendation="No skill should embed VBA autostart hooks.",
    ),
    Rule(
        id="L1-DOC-openpyxl-vba",
        severity=Severity.HIGH,
        category=CATEGORY_DOCS,
        name="openpyxl VBA preservation",
        pattern=_cs(r"\bkeep_vba\s*=\s*True\b"),
        description="Loads a workbook while preserving its embedded VBA macros.",
        recommendation="Strip macros unless absolutely required.",
    ),
)


MAX_LINE_LENGTH = 4000
SNIPPET_CLIP = 240
MATCH_CLIP = 120


def _clip(s: str, limit: int) -> str:
    if len(s) <= limit:
        return s
    return s[: limit - 1] + "…"


class RuleEngine:
    """Layer 1 pattern-matching analyzer.

    Scans text files line by line against a set of regex rules and emits one
    `Finding` per match.
    """

    def __init__(self, rules: Iterable[Rule] = DEFAULT_RULES):
        self.rules: tuple[Rule, ...] = tuple(rules)

    def scan_text(self, text: str, relative_path: Path) -> list[Finding]:
        findings: list[Finding] = []
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line[:MAX_LINE_LENGTH]
            for rule in self.rules:
                for m in rule.pattern.finditer(line):
                    severity = rule.severity
                    if rule.context is not None:
                        adjusted = rule.context(line, m, relative_path)
                        if adjusted is None:
                            continue
                        severity = adjusted
                    findings.append(
                        Finding(
                            rule_id=rule.id,
                            severity=severity,
                            category=rule.category,
                            name=rule.name,
                            path=relative_path,
                            line=line_no,
                            column=m.start() + 1,
                            snippet=_clip(line.rstrip(), SNIPPET_CLIP),
                            match=_clip(m.group(0), MATCH_CLIP),
                            description=rule.description,
                            recommendation=rule.recommendation,
                            layer=1,
                        )
                    )
        return findings

    def scan_file(self, file: SkillFile) -> list[Finding]:
        if file.kind is FileKind.BINARY:
            return []
        try:
            text = file.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return self.scan_text(text, file.relative_path)

    def scan_skill(self, skill: Skill) -> list[Finding]:
        findings: list[Finding] = []
        for sf in skill.files:
            findings.extend(self.scan_file(sf))
        return findings


def analyze_skill(skill: Skill) -> list[Finding]:
    """Run the default pattern engine on a loaded skill."""
    return RuleEngine().scan_skill(skill)
