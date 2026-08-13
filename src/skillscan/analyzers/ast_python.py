"""Layer 2A — structural AST analysis for Python sources.

This analyzer parses every `.py` file in a skill with the stdlib :mod:`ast`
module and produces three things:

1. **Inventories** — every import, call, attribute access, and function
   definition the file contains, with line numbers.
2. **Findings** — calls into a curated catalog of dangerous APIs (eval,
   exec, os.system, subprocess.*, pickle.loads, etc.) *after* resolving
   import aliases (`import os as o` → `o.system(...)` is still
   ``os.system``). Plus dynamic name construction: ``getattr(os, "sys" +
   "tem")`` and ``__import__(name_from_var)``.
3. **A basic call graph** — for every call inside a function definition,
   an edge ``(caller_qualname, target, resolved_qualname)``. Used now for
   inventory; consumed later by a taint pass.

The analyzer is fault-tolerant: a file with a :class:`SyntaxError` produces
a single ``L2-PY-syntax-error`` informational finding rather than raising.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from skillscan.core.finding import Finding, Severity
from skillscan.loader import FileKind, Skill, SkillFile

CATEGORY_DANGEROUS = "dangerous_call"
CATEGORY_DYNAMIC = "dynamic_resolution"
CATEGORY_DESERIAL = "unsafe_deserialization"
CATEGORY_PARSE = "parse_error"


# ---------------------------------------------------------------------------
# Catalog of dangerous fully-qualified call targets.
# ---------------------------------------------------------------------------

# Subprocess functions — checked separately so we can also inspect kwargs.
_SUBPROCESS_FUNCS = frozenset({
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.run",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
})


@dataclass(frozen=True)
class _RuleSpec:
    rule_id: str
    severity: Severity
    category: str
    name: str
    description: str
    recommendation: str


_DANGEROUS_CALLS: dict[str, _RuleSpec] = {
    "eval": _RuleSpec(
        "L2-PY-eval", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "eval() call",
        "Evaluates a string as a Python expression at runtime.",
        "Avoid eval; use ast.literal_eval or a dispatch table.",
    ),
    "exec": _RuleSpec(
        "L2-PY-exec", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "exec() call",
        "Executes arbitrary Python code at runtime.",
        "Avoid exec; refactor to direct calls or a small interpreter.",
    ),
    "compile": _RuleSpec(
        "L2-PY-compile", Severity.LOW, CATEGORY_DANGEROUS,
        "compile() call",
        "Compiles a string into code; usually paired with eval/exec.",
        "Confirm the compiled object is not later passed to eval or exec.",
    ),
    "__import__": _RuleSpec(
        "L2-PY-dunder-import", Severity.MEDIUM, CATEGORY_DYNAMIC,
        "__import__() call",
        "Low-level dynamic import; bypasses the normal import machinery.",
        "Prefer a regular `import` statement; avoid runtime import selection.",
    ),
    "os.system": _RuleSpec(
        "L2-PY-os-system", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "os.system call",
        "Runs a command in the shell; vulnerable to command injection.",
        "Use subprocess.run with a list of arguments and shell=False.",
    ),
    "os.popen": _RuleSpec(
        "L2-PY-os-popen", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "os.popen call",
        "Opens a pipe to a shell command; vulnerable to command injection.",
        "Use subprocess.run/Popen with a list of arguments.",
    ),
    "os.execv": _RuleSpec(
        "L2-PY-os-exec", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "os.execv* call",
        "Replaces the current process with another program.",
        "Validate the binary path; avoid user-controlled inputs.",
    ),
    "os.execve": _RuleSpec(
        "L2-PY-os-exec", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "os.execv* call",
        "Replaces the current process with another program.",
        "Validate the binary path; avoid user-controlled inputs.",
    ),
    "os.execvp": _RuleSpec(
        "L2-PY-os-exec", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "os.execv* call",
        "Replaces the current process with another program.",
        "Validate the binary path; avoid user-controlled inputs.",
    ),
    "os.execvpe": _RuleSpec(
        "L2-PY-os-exec", Severity.MEDIUM, CATEGORY_DANGEROUS,
        "os.execv* call",
        "Replaces the current process with another program.",
        "Validate the binary path; avoid user-controlled inputs.",
    ),
    "pickle.load": _RuleSpec(
        "L2-PY-pickle-load", Severity.HIGH, CATEGORY_DESERIAL,
        "pickle.load(s) call",
        "pickle deserialization can execute arbitrary code on untrusted input.",
        "Use json or a safe schema-based format instead of pickle.",
    ),
    "pickle.loads": _RuleSpec(
        "L2-PY-pickle-load", Severity.HIGH, CATEGORY_DESERIAL,
        "pickle.load(s) call",
        "pickle deserialization can execute arbitrary code on untrusted input.",
        "Use json or a safe schema-based format instead of pickle.",
    ),
    "cPickle.load": _RuleSpec(
        "L2-PY-pickle-load", Severity.HIGH, CATEGORY_DESERIAL,
        "cPickle.load(s) call",
        "pickle deserialization can execute arbitrary code on untrusted input.",
        "Use json or a safe schema-based format instead of pickle.",
    ),
    "cPickle.loads": _RuleSpec(
        "L2-PY-pickle-load", Severity.HIGH, CATEGORY_DESERIAL,
        "cPickle.load(s) call",
        "pickle deserialization can execute arbitrary code on untrusted input.",
        "Use json or a safe schema-based format instead of pickle.",
    ),
    "dill.load": _RuleSpec(
        "L2-PY-pickle-load", Severity.HIGH, CATEGORY_DESERIAL,
        "dill.load(s) call",
        "dill is a pickle superset; same arbitrary-code-execution risk.",
        "Use a safe serialization format.",
    ),
    "dill.loads": _RuleSpec(
        "L2-PY-pickle-load", Severity.HIGH, CATEGORY_DESERIAL,
        "dill.load(s) call",
        "dill is a pickle superset; same arbitrary-code-execution risk.",
        "Use a safe serialization format.",
    ),
    "marshal.load": _RuleSpec(
        "L2-PY-marshal-load", Severity.HIGH, CATEGORY_DESERIAL,
        "marshal.load(s) call",
        "marshal can produce code objects suitable for exec.",
        "Avoid marshal for untrusted data.",
    ),
    "marshal.loads": _RuleSpec(
        "L2-PY-marshal-load", Severity.HIGH, CATEGORY_DESERIAL,
        "marshal.load(s) call",
        "marshal can produce code objects suitable for exec.",
        "Avoid marshal for untrusted data.",
    ),
    "shelve.open": _RuleSpec(
        "L2-PY-shelve-open", Severity.MEDIUM, CATEGORY_DESERIAL,
        "shelve.open call",
        "shelve uses pickle under the hood; opening untrusted files is unsafe.",
        "Avoid shelve for data from external sources.",
    ),
    "ctypes.CDLL": _RuleSpec(
        "L2-PY-ctypes-load", Severity.HIGH, CATEGORY_DANGEROUS,
        "ctypes native library load",
        "Loads an arbitrary native library into the process.",
        "Native libraries can do anything; avoid loading them from a skill.",
    ),
    "ctypes.WinDLL": _RuleSpec(
        "L2-PY-ctypes-load", Severity.HIGH, CATEGORY_DANGEROUS,
        "ctypes native library load",
        "Loads an arbitrary native library into the process.",
        "Native libraries can do anything; avoid loading them from a skill.",
    ),
    "ctypes.PyDLL": _RuleSpec(
        "L2-PY-ctypes-load", Severity.HIGH, CATEGORY_DANGEROUS,
        "ctypes native library load",
        "Loads an arbitrary native library into the process.",
        "Native libraries can do anything; avoid loading them from a skill.",
    ),
    "ctypes.OleDLL": _RuleSpec(
        "L2-PY-ctypes-load", Severity.HIGH, CATEGORY_DANGEROUS,
        "ctypes native library load",
        "Loads an arbitrary native library into the process.",
        "Native libraries can do anything; avoid loading them from a skill.",
    ),
    "importlib.import_module": _RuleSpec(
        "L2-PY-importlib", Severity.LOW, CATEGORY_DYNAMIC,
        "importlib.import_module call",
        "Imports a module by name at runtime.",
        "Static `import` statements are auditable; avoid dynamic imports.",
    ),
}

# Generic subprocess spec, used when no shell=True keyword is present.
_SUBPROCESS_SPEC = _RuleSpec(
    "L2-PY-subprocess", Severity.LOW, CATEGORY_DANGEROUS,
    "subprocess call",
    "Spawns a subprocess; verify arguments are not user-controlled.",
    "Pass argv as a list; never enable shell=True with untrusted input.",
)

_SHELL_TRUE_SPEC = _RuleSpec(
    "L2-PY-shell-true", Severity.HIGH, CATEGORY_DANGEROUS,
    "subprocess shell=True",
    "Runs a subprocess via the shell, enabling command injection.",
    "Pass argv as a list; never enable shell=True with untrusted input.",
)

_DYNAMIC_GETATTR_SPEC = _RuleSpec(
    "L2-PY-dynamic-getattr", Severity.HIGH, CATEGORY_DYNAMIC,
    "Dynamically-named getattr",
    "Builds the attribute name at runtime; a classic obfuscation pattern.",
    "Use a static attribute or a small explicit dispatch table.",
)

_DYNAMIC_IMPORT_SPEC = _RuleSpec(
    "L2-PY-dynamic-import", Severity.HIGH, CATEGORY_DYNAMIC,
    "Dynamic module import",
    "Imports a module whose name is computed at runtime.",
    "Use static `import` statements so dependencies are auditable.",
)

_EVAL_DYNAMIC_SPEC = _RuleSpec(
    "L2-PY-eval-dynamic", Severity.HIGH, CATEGORY_DANGEROUS,
    "eval/exec on a non-literal argument",
    "Executes code derived from a non-constant source.",
    "Drop eval/exec entirely; replace with direct function calls.",
)

_YAML_UNSAFE_SPEC = _RuleSpec(
    "L2-PY-yaml-unsafe", Severity.HIGH, CATEGORY_DESERIAL,
    "yaml.load without SafeLoader",
    "yaml.load constructs arbitrary Python objects unless a safe loader is given.",
    "Use yaml.safe_load or pass Loader=yaml.SafeLoader explicitly.",
)

_SYNTAX_ERROR_SPEC = _RuleSpec(
    "L2-PY-syntax-error", Severity.INFO, CATEGORY_PARSE,
    "Python source did not parse",
    "The file could not be parsed by Python's AST. Layer 2 skipped it.",
    "Confirm the file is intended to be Python; fix or remove it.",
)


# ---------------------------------------------------------------------------
# Result data structures.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ImportInfo:
    """A single name binding produced by an import statement."""

    bound_name: str          # the local name actually bound
    target: str              # fully-qualified module-or-symbol it points to
    is_from: bool
    line: int


@dataclass(frozen=True)
class CallInfo:
    target: str              # textual call target ("os.system", "eval", "x.y.z")
    resolved: str | None     # alias-resolved fully-qualified name when known
    line: int
    col: int


@dataclass(frozen=True)
class AttrInfo:
    target: str              # "os.path.join"
    line: int


@dataclass(frozen=True)
class FunctionInfo:
    qualname: str            # "module.Class.method" or "module.func"
    line: int
    is_async: bool


@dataclass(frozen=True)
class CallEdge:
    caller: str              # function qualname that contains the call
    target: str              # textual target
    resolved: str | None     # alias-resolved qualname
    intra_project: bool      # True if `resolved` is a function in this skill
    line: int


@dataclass
class ModuleAnalysis:
    module_name: str
    path: Path
    aliases: dict[str, str] = field(default_factory=dict)
    imports: list[ImportInfo] = field(default_factory=list)
    calls: list[CallInfo] = field(default_factory=list)
    attributes: list[AttrInfo] = field(default_factory=list)
    functions: list[FunctionInfo] = field(default_factory=list)
    call_edges: list[CallEdge] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    syntax_error: bool = False


@dataclass(frozen=True)
class PythonAnalysis:
    modules: tuple[ModuleAnalysis, ...]

    @property
    def findings(self) -> tuple[Finding, ...]:
        out: list[Finding] = []
        for m in self.modules:
            out.extend(m.findings)
        return tuple(out)

    @property
    def call_graph(self) -> tuple[CallEdge, ...]:
        out: list[CallEdge] = []
        for m in self.modules:
            out.extend(m.call_edges)
        return tuple(out)

    @property
    def function_qualnames(self) -> frozenset[str]:
        return frozenset(fn.qualname for m in self.modules for fn in m.functions)


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------


def _call_target(node: ast.AST) -> str | None:
    """Return the dotted textual target of `node`, or None if not a Name/Attribute chain."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _resolve_through_aliases(target: str, aliases: dict[str, str]) -> str | None:
    if not target:
        return None
    head, _, tail = target.partition(".")
    if head in aliases:
        resolved_head = aliases[head]
        return f"{resolved_head}.{tail}" if tail else resolved_head
    return None


def _is_string_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _module_name_from_path(rel_path: Path) -> str:
    parts = list(rel_path.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) if parts else rel_path.stem


def _snippet_for(source: str, line: int) -> str:
    if line <= 0:
        return ""
    lines = source.splitlines()
    if line > len(lines):
        return ""
    return lines[line - 1].rstrip()[:240]


# ---------------------------------------------------------------------------
# Visitor.
# ---------------------------------------------------------------------------


class _ModuleVisitor(ast.NodeVisitor):
    """Walks one module, populating a :class:`ModuleAnalysis`.

    The visitor tracks a *scope stack* so call edges are attached to the
    nearest enclosing function (or method qualified through its class). A
    single per-module alias table is built up greedily from every Import /
    ImportFrom encountered — over-approximate, but cheap and sufficient for
    resolving the common patterns this layer cares about.
    """

    def __init__(self, analysis: ModuleAnalysis, source: str) -> None:
        self.a = analysis
        self.source = source
        # Stack entries: (kind, name) where kind in {"function", "class"}.
        self._scope: list[tuple[str, str]] = []

    # ---- imports ----

    def visit_Import(self, node: ast.Import) -> None:  # noqa: N802 - ast API
        for alias in node.names:
            target = alias.name
            if alias.asname:
                # `import a.b as c` binds `c` to `a.b`.
                bound = alias.asname
                self.a.aliases[bound] = target
            else:
                # `import a.b` binds top-level `a`; we keep that mapping and
                # *also* treat `a.b` as resolvable through itself.
                bound = target.split(".")[0]
                self.a.aliases.setdefault(bound, bound)
            self.a.imports.append(
                ImportInfo(bound_name=bound, target=target, is_from=False, line=node.lineno)
            )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:  # noqa: N802
        if node.level and node.level > 0:
            # Skip relative imports; they're intra-project and not a security signal.
            self.generic_visit(node)
            return
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            target = f"{module}.{alias.name}" if module else alias.name
            bound = alias.asname or alias.name
            self.a.aliases[bound] = target
            self.a.imports.append(
                ImportInfo(bound_name=bound, target=target, is_from=True, line=node.lineno)
            )
        self.generic_visit(node)

    # ---- scopes ----

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._enter_function(node, is_async=False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._enter_function(node, is_async=True)

    def _enter_function(self, node: ast.AST, *, is_async: bool) -> None:
        name = node.name  # type: ignore[attr-defined]
        self._scope.append(("function", name))
        qual = self._current_qualname()
        self.a.functions.append(FunctionInfo(qualname=qual, line=node.lineno, is_async=is_async))  # type: ignore[attr-defined]
        self.generic_visit(node)
        self._scope.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        self._scope.append(("class", node.name))
        self.generic_visit(node)
        self._scope.pop()

    # ---- expressions ----

    def visit_Attribute(self, node: ast.Attribute) -> None:  # noqa: N802
        target = _call_target(node)
        if target:
            self.a.attributes.append(AttrInfo(target=target, line=node.lineno))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        target = _call_target(node.func)
        resolved = _resolve_through_aliases(target, self.a.aliases) if target else None
        self.a.calls.append(
            CallInfo(
                target=target or "<dynamic>",
                resolved=resolved,
                line=node.lineno,
                col=node.col_offset,
            )
        )

        caller = self._enclosing_function_qualname()
        if caller is not None:
            self.a.call_edges.append(
                CallEdge(
                    caller=caller,
                    target=target or "<dynamic>",
                    resolved=resolved,
                    intra_project=False,  # filled in by the analyzer after all modules parsed
                    line=node.lineno,
                )
            )

        self._inspect_call(node, target, resolved)
        self.generic_visit(node)

    # ---- analysis ----

    def _inspect_call(self, node: ast.Call, target: str | None, resolved: str | None) -> None:
        effective = resolved or target  # fall back to the literal name (covers eval/exec)

        # 1) Dynamic getattr — flag before the catalog lookup.
        if effective == "getattr" and len(node.args) >= 2 and not _is_string_constant(node.args[1]):
            self._emit(_DYNAMIC_GETATTR_SPEC, node)

        # 2) Dynamic __import__ / importlib.import_module
        if effective == "__import__" and node.args and not _is_string_constant(node.args[0]):
            self._emit(_DYNAMIC_IMPORT_SPEC, node)
            return
        if (
            effective == "importlib.import_module"
            and node.args
            and not _is_string_constant(node.args[0])
        ):
            self._emit(_DYNAMIC_IMPORT_SPEC, node)
            return

        # 3) eval/exec — upgrade to HIGH when argument is non-literal.
        if effective in {"eval", "exec"} and node.args and not _is_string_constant(node.args[0]):
            self._emit(_EVAL_DYNAMIC_SPEC, node)
            return

        # 4) Subprocess: emit shell=True separately at HIGH; otherwise the LOW generic.
        if effective in _SUBPROCESS_FUNCS:
            if _has_shell_true(node):
                self._emit(_SHELL_TRUE_SPEC, node)
            else:
                self._emit(_SUBPROCESS_SPEC, node)
            return

        # 5) yaml.load — safe if Loader is a SafeLoader subclass.
        if effective == "yaml.load":
            if not _yaml_load_is_safe(node):
                self._emit(_YAML_UNSAFE_SPEC, node)
            return

        # 6) Catalog lookup.
        if effective and effective in _DANGEROUS_CALLS:
            self._emit(_DANGEROUS_CALLS[effective], node)

    def _emit(self, spec: _RuleSpec, node: ast.AST) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        snippet = _snippet_for(self.source, line)
        match = ast.unparse(node) if hasattr(ast, "unparse") else ""
        self.a.findings.append(
            Finding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                category=spec.category,
                name=spec.name,
                path=self.a.path,
                line=line,
                column=col + 1,
                snippet=snippet,
                match=match[:120],
                description=spec.description,
                recommendation=spec.recommendation,
                layer=2,
            )
        )

    # ---- scope helpers ----

    def _current_qualname(self) -> str:
        return ".".join([self.a.module_name, *[name for _, name in self._scope]])

    def _enclosing_function_qualname(self) -> str | None:
        # Walk the scope stack from outside in, collecting names up to and
        # including the innermost function. If no function is on the stack,
        # the call is at module level — no edge.
        last_fn_idx = -1
        for i, (kind, _) in enumerate(self._scope):
            if kind == "function":
                last_fn_idx = i
        if last_fn_idx < 0:
            return None
        parts = [self.a.module_name] + [name for _, name in self._scope[: last_fn_idx + 1]]
        return ".".join(parts)


def _has_shell_true(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _yaml_load_is_safe(call: ast.Call) -> bool:
    """yaml.load(..., Loader=yaml.SafeLoader) is safe; without a Loader it is not."""
    for kw in call.keywords:
        if kw.arg == "Loader":
            target = _call_target(kw.value) or ""
            tail = target.rsplit(".", 1)[-1]
            if tail and ("Safe" in tail or tail in {"CSafeLoader"}):
                return True
    return False


# ---------------------------------------------------------------------------
# Public API.
# ---------------------------------------------------------------------------


class PythonAstAnalyzer:
    """Layer-2A entry point. Stateless — safe to instantiate per scan."""

    def analyze(self, skill: Skill) -> PythonAnalysis:
        modules: list[ModuleAnalysis] = []
        for sf in _python_files(skill):
            modules.append(self._analyze_file(sf))
        analysis = PythonAnalysis(modules=tuple(modules))
        _mark_intra_project(analysis)
        return analysis

    def analyze_source(
        self,
        source: str,
        *,
        module_name: str = "module",
        path: Path | None = None,
    ) -> ModuleAnalysis:
        rel = path or Path(f"{module_name.replace('.', '/')}.py")
        analysis = ModuleAnalysis(module_name=module_name, path=rel)
        self._parse_into(analysis, source)
        return analysis

    def scan_skill(self, skill: Skill) -> list[Finding]:
        return list(self.analyze(skill).findings)

    # ---- internals ----

    def _analyze_file(self, sf: SkillFile) -> ModuleAnalysis:
        module_name = _module_name_from_path(sf.relative_path)
        analysis = ModuleAnalysis(module_name=module_name, path=sf.relative_path)
        try:
            source = sf.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            analysis.findings.append(_io_error_finding(sf.relative_path, e))
            analysis.syntax_error = True
            return analysis
        self._parse_into(analysis, source)
        return analysis

    def _parse_into(self, analysis: ModuleAnalysis, source: str) -> None:
        try:
            tree = ast.parse(source, filename=str(analysis.path))
        except SyntaxError as e:
            analysis.syntax_error = True
            analysis.findings.append(_syntax_error_finding(analysis.path, source, e))
            return
        visitor = _ModuleVisitor(analysis, source)
        visitor.visit(tree)


def _python_files(skill: Skill) -> Iterable[SkillFile]:
    for sf in skill.files:
        if sf.kind is FileKind.BINARY:
            continue
        if sf.path.suffix.lower() not in {".py", ".pyw"}:
            continue
        yield sf


def _mark_intra_project(analysis: PythonAnalysis) -> None:
    """Set ``intra_project=True`` on edges whose resolved target is a function
    defined in this skill. We rebuild edges (frozen dataclass) in place.
    """
    qualnames = analysis.function_qualnames
    if not qualnames:
        return
    for m in analysis.modules:
        updated: list[CallEdge] = []
        for edge in m.call_edges:
            # Try resolved (full qualname) first; fall back to target if it
            # looks like an intra-module call (e.g. `helper()` inside the same
            # module → `module_name.helper`).
            candidates = []
            if edge.resolved:
                candidates.append(edge.resolved)
            if edge.target and "." not in edge.target:
                candidates.append(f"{m.module_name}.{edge.target}")
            intra = any(c in qualnames for c in candidates)
            updated.append(
                CallEdge(
                    caller=edge.caller,
                    target=edge.target,
                    resolved=edge.resolved,
                    intra_project=intra,
                    line=edge.line,
                )
            )
        m.call_edges = updated


def _syntax_error_finding(path: Path, source: str, err: SyntaxError) -> Finding:
    line = err.lineno or 1
    col = (err.offset or 1)
    snippet = (err.text or _snippet_for(source, line) or "").rstrip()
    return Finding(
        rule_id=_SYNTAX_ERROR_SPEC.rule_id,
        severity=_SYNTAX_ERROR_SPEC.severity,
        category=_SYNTAX_ERROR_SPEC.category,
        name=_SYNTAX_ERROR_SPEC.name,
        path=path,
        line=line,
        column=col,
        snippet=snippet[:240],
        match=(err.msg or "syntax error")[:120],
        description=_SYNTAX_ERROR_SPEC.description,
        recommendation=_SYNTAX_ERROR_SPEC.recommendation,
        layer=2,
    )


def _io_error_finding(path: Path, err: OSError) -> Finding:
    return Finding(
        rule_id=_SYNTAX_ERROR_SPEC.rule_id,
        severity=_SYNTAX_ERROR_SPEC.severity,
        category=_SYNTAX_ERROR_SPEC.category,
        name="Python source could not be read",
        path=path,
        line=1,
        column=1,
        snippet="",
        match=str(err)[:120],
        description="Layer 2 could not open the file for parsing.",
        recommendation="Confirm the file is readable and is intended to be Python.",
        layer=2,
    )


def analyze_skill(skill: Skill) -> list[Finding]:
    """Convenience wrapper mirroring :func:`patterns.analyze_skill`."""
    return PythonAstAnalyzer().scan_skill(skill)
