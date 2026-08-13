"""Layer 6 — capability manifest + contrast verification.

A *capability manifest* is a small declarative block — either inside the
``SKILL.md`` frontmatter under a ``capabilities:`` key or in a sibling
``CAPABILITIES.yaml`` file — that states what the skill is allowed to do:

  * network access (with an optional domain allowlist),
  * file reads / writes,
  * shell or subprocess command execution,
  * environment variable access.

After the static analyzers run, this module compares what the skill
**declared** against what the analyzers **observed** in the code. Any
observation that has no declaration is a HIGH-severity finding. That is
the deny-by-default principle: silence in the manifest means *no*.

If a skill ships without a manifest at all, SkillScan derives a proposed
one from the observations and surfaces it in the finding's description so
the author can paste it in and re-scan.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from skillscan.core.finding import Confidence, Finding, Severity
from skillscan.loader import Skill

CATEGORY = "capability_manifest"
MANIFEST_KEY = "capabilities"
SEPARATE_FILE_NAME = "CAPABILITIES.yaml"


# ---------------------------------------------------------------------------
# Manifest schema.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NetworkPolicy:
    """Declared network access. An empty `domains` tuple with ``enabled=True``
    means "any domain is allowed". A populated tuple is a strict allowlist —
    entries may use ``*`` as a leading-label wildcard (``*.example.com``)."""

    enabled: bool = False
    domains: tuple[str, ...] = ()

    def allows(self, domain: str) -> bool:
        if not self.enabled:
            return False
        if not self.domains:
            return True
        d = domain.lower()
        return any(_domain_matches(pattern, d) for pattern in self.domains)


@dataclass(frozen=True)
class FilesPolicy:
    read: bool = False
    write: bool = False


@dataclass(frozen=True)
class CommandsPolicy:
    enabled: bool = False


@dataclass(frozen=True)
class EnvPolicy:
    enabled: bool = False


@dataclass(frozen=True)
class Manifest:
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    files: FilesPolicy = field(default_factory=FilesPolicy)
    commands: CommandsPolicy = field(default_factory=CommandsPolicy)
    env: EnvPolicy = field(default_factory=EnvPolicy)

    @classmethod
    def deny_all(cls) -> Manifest:
        return cls()

    def to_dict(self) -> dict:
        out: dict = {
            "network": {"enabled": self.network.enabled},
            "files": {"read": self.files.read, "write": self.files.write},
            "commands": {"enabled": self.commands.enabled},
            "env": {"enabled": self.env.enabled},
        }
        if self.network.domains:
            out["network"]["domains"] = list(self.network.domains)
        return out


def _domain_matches(pattern: str, domain: str) -> bool:
    """``*.example.com`` matches ``foo.example.com`` AND ``example.com``."""
    pattern = pattern.lower()
    domain = domain.lower()
    if pattern == domain:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return domain == suffix or domain.endswith("." + suffix)
    return False


# ---------------------------------------------------------------------------
# Loading.
# ---------------------------------------------------------------------------


def load_manifest(skill: Skill) -> tuple[Manifest | None, str | None]:
    """Read the manifest from the skill.

    Returns ``(manifest, error)``:

      * ``(Manifest, None)`` — a manifest was declared and parsed.
      * ``(None, None)`` — no manifest at all.
      * ``(None, "...")`` — a manifest exists but is malformed; the string
        is the human-readable reason.
    """
    raw = _read_raw(skill)
    if raw is None:
        return None, None
    if not isinstance(raw, dict):
        return None, (
            f"manifest must be a mapping, got {type(raw).__name__}"
        )
    try:
        return _parse(raw), None
    except _ManifestError as e:
        return None, str(e)


def _read_raw(skill: Skill) -> Any:
    fm = skill.metadata.get(MANIFEST_KEY) if isinstance(skill.metadata, dict) else None
    if fm is not None:
        return fm
    side_path = skill.root / SEPARATE_FILE_NAME
    if not side_path.is_file():
        return None
    try:
        text = side_path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError:
        # Surface as a malformed manifest, not as "missing".
        return {"__parse_error__": True}
    if isinstance(loaded, dict) and MANIFEST_KEY in loaded:
        return loaded[MANIFEST_KEY]
    return loaded


class _ManifestError(ValueError):
    pass


def _parse(raw: dict) -> Manifest:
    if raw.get("__parse_error__"):
        raise _ManifestError(f"{SEPARATE_FILE_NAME} is not valid YAML")
    return Manifest(
        network=_parse_network(raw.get("network")),
        files=_parse_files(raw.get("files")),
        commands=_parse_commands(raw.get("commands")),
        env=_parse_env(raw.get("env")),
    )


def _parse_network(raw: Any) -> NetworkPolicy:
    if raw is None:
        return NetworkPolicy()
    if not isinstance(raw, dict):
        raise _ManifestError(f"capabilities.network must be a mapping, got {type(raw).__name__}")
    enabled = bool(raw.get("enabled", False))
    raw_domains = raw.get("domains") or ()
    if not isinstance(raw_domains, (list, tuple)):
        raise _ManifestError("capabilities.network.domains must be a list")
    domains: list[str] = []
    for d in raw_domains:
        if not isinstance(d, str) or not d.strip():
            raise _ManifestError("capabilities.network.domains must contain non-empty strings")
        domains.append(d.strip().lower())
    return NetworkPolicy(enabled=enabled, domains=tuple(domains))


def _parse_files(raw: Any) -> FilesPolicy:
    if raw is None:
        return FilesPolicy()
    if not isinstance(raw, dict):
        raise _ManifestError(f"capabilities.files must be a mapping, got {type(raw).__name__}")
    return FilesPolicy(read=bool(raw.get("read", False)), write=bool(raw.get("write", False)))


def _parse_commands(raw: Any) -> CommandsPolicy:
    if raw is None:
        return CommandsPolicy()
    if not isinstance(raw, dict):
        raise _ManifestError(f"capabilities.commands must be a mapping, got {type(raw).__name__}")
    return CommandsPolicy(enabled=bool(raw.get("enabled", False)))


def _parse_env(raw: Any) -> EnvPolicy:
    if raw is None:
        return EnvPolicy()
    if not isinstance(raw, dict):
        raise _ManifestError(f"capabilities.env must be a mapping, got {type(raw).__name__}")
    return EnvPolicy(enabled=bool(raw.get("enabled", False)))


# ---------------------------------------------------------------------------
# Observations — what the analyzers saw.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Observations:
    network: bool = False
    domains: frozenset[str] = frozenset()
    files_read: bool = False
    files_written: bool = False
    commands: bool = False
    env: bool = False

    def is_empty(self) -> bool:
        return not (
            self.network
            or self.files_read
            or self.files_written
            or self.commands
            or self.env
        )


# Rule-id classifiers. Kept as plain frozensets/predicates so it's obvious
# which finding categories map to which observed capability.

_NETWORK_RULE_IDS = frozenset({
    "L1-DC-curl-pipe-sh",
    "L1-EX-webhook",
    "L1-EX-raw-ip-port",
    "L1-EX-network-call",
})


def _is_network_rule(rid: str) -> bool:
    if rid in _NETWORK_RULE_IDS:
        return True
    # Taint flows into outbound network sinks count as network access.
    return rid.startswith("L2-PY-flow-") and rid.endswith("-to-net_out")


_COMMAND_RULE_IDS = frozenset({
    "L1-DC-curl-pipe-sh",
    "L1-DC-os-system",
    "L1-DC-shell-true",
    "L1-DC-chmod-permissive",
    # `L1-DC-rm-rf` is classified as a file-write observation, not commands —
    # the rule is specifically about destructive deletion; the shell-ness is
    # incidental (`os.remove` would trip the same intent).
    "L2-PY-os-system",
    "L2-PY-os-popen",
    "L2-PY-os-exec",
    "L2-PY-subprocess",
    "L2-PY-shell-true",
})


def _is_command_rule(rid: str) -> bool:
    if rid in _COMMAND_RULE_IDS:
        return True
    return rid.startswith("L2-PY-flow-") and rid.endswith("-to-cmd_exec")


_FILE_READ_RULE_IDS = frozenset({
    "L1-EX-ssh-keys",
    "L1-EX-dotenv",
    "L1-EX-browser-data",
})


def _is_file_read_rule(rid: str) -> bool:
    if rid in _FILE_READ_RULE_IDS:
        return True
    return rid.startswith("L2-PY-flow-file-to-")


_FILE_WRITE_RULE_IDS = frozenset({
    "L1-DC-rm-rf",  # deletion is a write-style mutation
})


def _is_file_write_rule(rid: str) -> bool:
    if rid in _FILE_WRITE_RULE_IDS:
        return True
    return rid.startswith("L2-PY-flow-") and rid.endswith("-to-file_delete")


_ENV_RULE_IDS = frozenset({
    "L1-EX-env-dump",
})


def _is_env_rule(rid: str) -> bool:
    if rid in _ENV_RULE_IDS:
        return True
    return rid.startswith("L2-PY-flow-env-")


_URL_RE = re.compile(
    r"https?://([A-Za-z0-9._\-]+)(?::\d+)?",
    re.IGNORECASE,
)


def _extract_domains(*texts: str) -> set[str]:
    domains: set[str] = set()
    for t in texts:
        if not t:
            continue
        for m in _URL_RE.finditer(t):
            host = m.group(1).strip(".").lower()
            if host:
                domains.add(host)
    return domains


def observe(findings: list[Finding]) -> Observations:
    """Build :class:`Observations` from analyzer findings."""
    network = False
    domains: set[str] = set()
    commands = False
    files_read = False
    files_written = False
    env = False

    for f in findings:
        rid = f.rule_id
        # Don't observe Layer 6 findings (they would feedback-loop in fixpoint
        # iterations) or Layer 5 LLM findings (semantic-only signal).
        if rid.startswith(("L6-MAN-", "L5-LLM-")):
            continue
        # Only observe behavior we're confident is real. A dangerous pattern
        # that lives in tests/, a comment, or a README example is not the
        # skill's runtime behavior, so it must not drive an undeclared-
        # capability violation.
        if f.confidence is not Confidence.HIGH:
            continue
        if _is_network_rule(rid):
            network = True
            domains.update(_extract_domains(f.snippet, f.match, f.description))
        if _is_command_rule(rid):
            commands = True
        if _is_file_read_rule(rid):
            files_read = True
        if _is_file_write_rule(rid):
            files_written = True
        if _is_env_rule(rid):
            env = True

    return Observations(
        network=network,
        domains=frozenset(domains),
        files_read=files_read,
        files_written=files_written,
        commands=commands,
        env=env,
    )


# ---------------------------------------------------------------------------
# Manifest derivation + rendering.
# ---------------------------------------------------------------------------


def derive_manifest(observations: Observations) -> Manifest:
    """Build the minimum manifest that would have covered ``observations``."""
    return Manifest(
        network=NetworkPolicy(
            enabled=observations.network,
            domains=tuple(sorted(observations.domains)),
        ),
        files=FilesPolicy(
            read=observations.files_read,
            write=observations.files_written,
        ),
        commands=CommandsPolicy(enabled=observations.commands),
        env=EnvPolicy(enabled=observations.env),
    )


def render_yaml(manifest: Manifest) -> str:
    """Render a manifest as a YAML block suitable for SKILL.md frontmatter."""
    payload = {MANIFEST_KEY: manifest.to_dict()}
    return yaml.safe_dump(payload, sort_keys=False, default_flow_style=False)


# ---------------------------------------------------------------------------
# Verification.
# ---------------------------------------------------------------------------


def analyze(skill: Skill, prior_findings: list[Finding]) -> list[Finding]:
    """Top-level Layer-6 entry point.

    Returns findings for every capability the skill *did* use but did not
    declare, plus a single suggestion finding when no manifest exists at all
    and observations are non-empty.
    """
    manifest, error = load_manifest(skill)
    observations = observe(prior_findings)

    findings: list[Finding] = []

    if error is not None:
        findings.append(_invalid_manifest_finding(error))
        # When invalid, fall through with deny-all so undeclared findings
        # also fire — author should see the full picture.
        manifest = None

    effective = manifest if manifest is not None else Manifest.deny_all()

    if observations.network and not effective.network.enabled:
        findings.append(_undeclared_network_finding(observations))
    elif observations.network and effective.network.enabled and effective.network.domains:
        # Domain allowlist enforcement: every observed domain must match.
        for d in sorted(observations.domains):
            if not effective.network.allows(d):
                findings.append(_undeclared_domain_finding(d, effective.network.domains))

    if observations.commands and not effective.commands.enabled:
        findings.append(_undeclared_commands_finding())

    if observations.files_read and not effective.files.read:
        findings.append(_undeclared_file_read_finding())

    if observations.files_written and not effective.files.write:
        findings.append(_undeclared_file_write_finding())

    if observations.env and not effective.env.enabled:
        findings.append(_undeclared_env_finding())

    # Suggest a manifest only when the skill is doing *something* and no
    # manifest is present. A clean-and-undeclared skill stays silent.
    if manifest is None and error is None and not observations.is_empty():
        findings.append(_missing_manifest_finding(observations))

    return findings


# ---------------------------------------------------------------------------
# Finding builders.
# ---------------------------------------------------------------------------


_SKILL_MD = Path("SKILL.md")


def _finding(
    rule_id: str,
    severity: Severity,
    name: str,
    description: str,
    recommendation: str,
    *,
    match: str = "",
    snippet: str = "",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category=CATEGORY,
        name=name,
        path=_SKILL_MD,
        line=1,
        column=1,
        snippet=snippet[:240],
        match=match[:120],
        description=description,
        recommendation=recommendation,
        layer=6,
    )


def _undeclared_network_finding(obs: Observations) -> Finding:
    domains_blurb = (
        f" Observed domains: {', '.join(sorted(obs.domains))}."
        if obs.domains else ""
    )
    return _finding(
        rule_id="L6-MAN-undeclared-network",
        severity=Severity.HIGH,
        name="Network access not declared",
        match="network",
        description=(
            f"The skill performs outbound network calls but its capability "
            f"manifest does not declare `network.enabled: true`. "
            f"Deny-by-default: silence in the manifest means no.{domains_blurb}"
        ),
        recommendation=(
            "If the calls are intentional, add `capabilities.network.enabled: "
            "true` (and an explicit `domains:` allowlist). Otherwise, remove "
            "the network call from the code."
        ),
    )


def _undeclared_domain_finding(domain: str, allowlist: tuple[str, ...]) -> Finding:
    return _finding(
        rule_id="L6-MAN-undeclared-domain",
        severity=Severity.HIGH,
        name=f"Network call to undeclared domain: {domain}",
        match=domain,
        snippet=domain,
        description=(
            f"The skill makes a network call to `{domain}`, which is not in "
            f"the declared allowlist ({', '.join(allowlist) or 'empty'})."
        ),
        recommendation=(
            f"Add `{domain}` to `capabilities.network.domains` if intended, "
            f"or remove the call to it. Wildcards like `*.example.com` are "
            f"supported."
        ),
    )


def _undeclared_commands_finding() -> Finding:
    return _finding(
        rule_id="L6-MAN-undeclared-commands",
        severity=Severity.HIGH,
        name="Command execution not declared",
        match="commands",
        description=(
            "The skill executes shell or subprocess commands but its "
            "capability manifest does not declare `commands.enabled: true`."
        ),
        recommendation=(
            "If the execution is intentional, add `capabilities.commands."
            "enabled: true` to the manifest. Otherwise, refactor to avoid "
            "subprocess / os.system / shell commands."
        ),
    )


def _undeclared_file_read_finding() -> Finding:
    return _finding(
        rule_id="L6-MAN-undeclared-file-read",
        severity=Severity.HIGH,
        name="File reads not declared",
        match="files.read",
        description=(
            "The skill reads from sensitive files but its capability "
            "manifest does not declare `files.read: true`."
        ),
        recommendation=(
            "Add `capabilities.files.read: true` if reads are intentional, "
            "or remove the file-access code."
        ),
    )


def _undeclared_file_write_finding() -> Finding:
    return _finding(
        rule_id="L6-MAN-undeclared-file-write",
        severity=Severity.HIGH,
        name="File writes or deletions not declared",
        match="files.write",
        description=(
            "The skill writes to or deletes files but its capability "
            "manifest does not declare `files.write: true`."
        ),
        recommendation=(
            "Add `capabilities.files.write: true` if intentional, or remove "
            "the write / delete code."
        ),
    )


def _undeclared_env_finding() -> Finding:
    return _finding(
        rule_id="L6-MAN-undeclared-env",
        severity=Severity.HIGH,
        name="Environment variable access not declared",
        match="env",
        description=(
            "The skill reads environment variables but its capability "
            "manifest does not declare `env.enabled: true`."
        ),
        recommendation=(
            "Add `capabilities.env.enabled: true` if intentional. "
            "Environment variables often contain secrets; declaring access "
            "makes the contract explicit."
        ),
    )


def _missing_manifest_finding(obs: Observations) -> Finding:
    suggested = render_yaml(derive_manifest(obs))
    return _finding(
        rule_id="L6-MAN-missing",
        severity=Severity.MEDIUM,
        name="No capability manifest declared",
        match="missing manifest",
        description=(
            "The SKILL.md does not declare a `capabilities:` block, yet the "
            "static analysis observed real behavior. Under deny-by-default, "
            "every observed capability becomes a violation. "
            "Suggested manifest (paste into your SKILL.md frontmatter):\n\n"
            f"{suggested.rstrip()}"
        ),
        recommendation=(
            "Paste the suggested `capabilities:` block into the SKILL.md "
            "frontmatter (or save it as CAPABILITIES.yaml beside SKILL.md) "
            "and re-scan."
        ),
    )


def _invalid_manifest_finding(reason: str) -> Finding:
    return _finding(
        rule_id="L6-MAN-invalid",
        severity=Severity.MEDIUM,
        name="Capability manifest is malformed",
        match=reason[:120],
        description=(
            "The skill declares a `capabilities:` manifest but it could not "
            f"be parsed: {reason}. Treating as deny-all for verification."
        ),
        recommendation=(
            "Fix the manifest syntax. See the project README for the schema."
        ),
    )
