"""Layer 2B — taint analysis on top of the Python AST.

Tracks values that originate from *sources* (sensitive files, environment
variables, network responses, user input) and emits a HIGH finding whenever
one of them reaches a *sink* (outbound network call, eval/exec, command
execution, file deletion).

Two passes:

* **Intra-procedural** — for each function, walk the body and propagate
  ``TaintInfo`` through assignments, attribute / subscript access, string
  building, and call expressions. Whenever a tainted expression flows into
  a sink, emit a flow finding *immediately*.
* **Inter-procedural** — for each intra-project call, look up the callee's
  per-parameter "fate" summary (does tainting this parameter reach a sink?
  does it taint the return?) and propagate accordingly. Iterates to a
  fixpoint so two-hop chains (``a → b → c``) are caught.

Designed for realistic exfiltration patterns (read a key, send it over
the network), not for theoretical completeness. False positives on
deliberately convoluted code are acceptable; missed *obvious* exfil is not.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from skillscan.analyzers.ast_python import (
    _call_target,
    _module_name_from_path,
    _resolve_through_aliases,
)
from skillscan.core.finding import Finding, Severity
from skillscan.loader import FileKind, Skill

# ---------------------------------------------------------------------------
# Source / sink categories.
# ---------------------------------------------------------------------------

SRC_ENV = "env"
SRC_FILE = "file"
SRC_NET_IN = "net_in"
SRC_INPUT = "input"

SNK_NET_OUT = "net_out"
SNK_CODE = "code_exec"
SNK_CMD = "cmd_exec"
SNK_FILE_DELETE = "file_delete"


# Calls whose RETURN value should be considered tainted.
SOURCE_CALLS: dict[str, tuple[str, str]] = {
    # Environment
    "os.environ.get":       (SRC_ENV, "os.environ.get"),
    "os.environb.get":      (SRC_ENV, "os.environb.get"),
    "os.getenv":            (SRC_ENV, "os.getenv"),
    "os.getenvb":           (SRC_ENV, "os.getenvb"),
    # User input
    "input":                (SRC_INPUT, "input()"),
    "sys.stdin.read":       (SRC_INPUT, "sys.stdin.read"),
    "sys.stdin.readline":   (SRC_INPUT, "sys.stdin.readline"),
    "sys.stdin.readlines":  (SRC_INPUT, "sys.stdin.readlines"),
    # Network responses
    "requests.get":         (SRC_NET_IN, "requests.get"),
    "requests.post":        (SRC_NET_IN, "requests.post"),
    "requests.put":         (SRC_NET_IN, "requests.put"),
    "requests.delete":      (SRC_NET_IN, "requests.delete"),
    "requests.patch":       (SRC_NET_IN, "requests.patch"),
    "requests.request":     (SRC_NET_IN, "requests.request"),
    "urllib.request.urlopen": (SRC_NET_IN, "urllib.request.urlopen"),
    "httpx.get":            (SRC_NET_IN, "httpx.get"),
    "httpx.post":           (SRC_NET_IN, "httpx.post"),
    "socket.recv":          (SRC_NET_IN, "socket.recv"),
    "socket.recvfrom":      (SRC_NET_IN, "socket.recvfrom"),
}

# Bare attribute accesses (no Call) that act as sources.
SOURCE_ATTRS: dict[str, tuple[str, str]] = {
    "os.environ":    (SRC_ENV, "os.environ"),
    "os.environb":   (SRC_ENV, "os.environb"),
    "sys.argv":      (SRC_INPUT, "sys.argv"),
    "sys.stdin":     (SRC_INPUT, "sys.stdin"),
}


@dataclass(frozen=True)
class SinkSpec:
    category: str
    label: str


# Calls that act as sinks. Tainted data in ANY positional arg or keyword
# argument fires a finding. The sink itself returns no taint (it consumes).
SINK_CALLS: dict[str, SinkSpec] = {
    # Outbound network
    "requests.get":       SinkSpec(SNK_NET_OUT, "requests.get"),
    "requests.post":      SinkSpec(SNK_NET_OUT, "requests.post"),
    "requests.put":       SinkSpec(SNK_NET_OUT, "requests.put"),
    "requests.patch":     SinkSpec(SNK_NET_OUT, "requests.patch"),
    "requests.delete":    SinkSpec(SNK_NET_OUT, "requests.delete"),
    "requests.request":   SinkSpec(SNK_NET_OUT, "requests.request"),
    "urllib.request.urlopen": SinkSpec(SNK_NET_OUT, "urllib.request.urlopen"),
    "urllib.request.Request": SinkSpec(SNK_NET_OUT, "urllib.request.Request"),
    "httpx.get":          SinkSpec(SNK_NET_OUT, "httpx.get"),
    "httpx.post":         SinkSpec(SNK_NET_OUT, "httpx.post"),
    "socket.send":        SinkSpec(SNK_NET_OUT, "socket.send"),
    "socket.sendall":     SinkSpec(SNK_NET_OUT, "socket.sendall"),
    "socket.sendto":      SinkSpec(SNK_NET_OUT, "socket.sendto"),
    # Code execution
    "eval":               SinkSpec(SNK_CODE, "eval"),
    "exec":               SinkSpec(SNK_CODE, "exec"),
    "compile":            SinkSpec(SNK_CODE, "compile"),
    # Command execution
    "os.system":          SinkSpec(SNK_CMD, "os.system"),
    "os.popen":           SinkSpec(SNK_CMD, "os.popen"),
    "subprocess.run":     SinkSpec(SNK_CMD, "subprocess.run"),
    "subprocess.Popen":   SinkSpec(SNK_CMD, "subprocess.Popen"),
    "subprocess.call":    SinkSpec(SNK_CMD, "subprocess.call"),
    "subprocess.check_call":   SinkSpec(SNK_CMD, "subprocess.check_call"),
    "subprocess.check_output": SinkSpec(SNK_CMD, "subprocess.check_output"),
    "subprocess.getoutput":    SinkSpec(SNK_CMD, "subprocess.getoutput"),
    # File deletion / clobber
    "os.remove":          SinkSpec(SNK_FILE_DELETE, "os.remove"),
    "os.unlink":          SinkSpec(SNK_FILE_DELETE, "os.unlink"),
    "shutil.rmtree":      SinkSpec(SNK_FILE_DELETE, "shutil.rmtree"),
}


# Literal paths considered sensitive when used as the first arg of open().
SENSITIVE_PATH_RE = re.compile(
    r"""
       (\.ssh[\\/])         |  (^|/|\\)\.ssh($|/|\\)
     | (\.aws[\\/])         |  (^|/|\\)\.aws($|/|\\)
     | (\.gnupg[\\/])
     | (\.docker[\\/]config\.json)
     | (Library/Keychains)
     | (\.env(\.[a-z]+)?\b)
     | (\.netrc\b)
     | (\bid_(rsa|dsa|ecdsa|ed25519)\b)
     | (\bauthorized_keys\b)
     | (\bcookies\.sqlite\b)
     | (\bkey4\.db\b)
     | (\bLogin\ Data\b)
     | (/etc/(shadow|passwd))
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _is_sensitive_path(s: str) -> bool:
    return bool(SENSITIVE_PATH_RE.search(s))


# ---------------------------------------------------------------------------
# Taint datatypes.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FlowStep:
    """One step in the chain from source to sink."""

    label: str
    path: Path
    line: int


@dataclass(frozen=True)
class TaintTrace:
    source_kind: str
    source_label: str
    steps: tuple[FlowStep, ...]

    def extended(self, step: FlowStep) -> TaintTrace:
        return TaintTrace(self.source_kind, self.source_label, self.steps + (step,))


@dataclass(frozen=True)
class TaintInfo:
    """Taint state of an expression.

    ``sources`` are real source traces (from env / file / network / input).
    ``params`` is the set of *parameter names* of the enclosing function that
    contribute to this expression. The two are tracked separately so an
    intra-project caller can decide, per call site, whether passing a real
    source for that parameter actually creates a flow.
    """

    sources: tuple[TaintTrace, ...] = ()
    params: frozenset[str] = frozenset()

    def is_clean(self) -> bool:
        return not self.sources and not self.params

    def union(self, other: TaintInfo) -> TaintInfo:
        if other.is_clean():
            return self
        if self.is_clean():
            return other
        return TaintInfo(self.sources + other.sources, self.params | other.params)


_EMPTY = TaintInfo()


def _make_source(kind: str, label: str, path: Path, line: int) -> TaintInfo:
    return TaintInfo(
        sources=(
            TaintTrace(
                source_kind=kind,
                source_label=label,
                steps=(FlowStep(label=f"source: {label}", path=path, line=line),),
            ),
        ),
    )


@dataclass
class SinkHit:
    sink_target: str
    sink_category: str
    sink_label: str
    path: Path
    line: int
    col: int
    snippet: str


@dataclass
class ParamFate:
    """How tainting this parameter at entry affects the function."""

    param: str
    sink_hits: list[SinkHit] = field(default_factory=list)


@dataclass
class FunctionSummary:
    qualname: str
    module_name: str
    path: Path
    func_node: ast.AST
    params: tuple[str, ...]
    aliases: dict[str, str]

    # Populated each fixpoint iteration:
    intra_flows: list[tuple[TaintTrace, SinkHit]] = field(default_factory=list)
    return_traces: list[TaintTrace] = field(default_factory=list)
    return_taints_params: frozenset[str] = field(default_factory=frozenset)
    param_fates: dict[str, ParamFate] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Per-function visitor.
# ---------------------------------------------------------------------------


class _FunctionVisitor:
    """Walks one function body and updates its :class:`FunctionSummary`.

    Not a real :class:`ast.NodeVisitor` — taint flows depend on *order* and
    we need to evaluate sub-expressions before we react to a call, so we
    drive the walk manually.
    """

    def __init__(
        self,
        summary: FunctionSummary,
        source: str,
        all_summaries: dict[str, FunctionSummary],
    ) -> None:
        self.s = summary
        self.source = source
        self.all_summaries = all_summaries
        self.locals: dict[str, TaintInfo] = {}
        # Parameters enter with their own "param" taint. If a caller passes a
        # real source as this parameter, the analyzer will turn that param
        # contribution into a flow finding at the call site.
        for p in summary.params:
            self.locals[p] = TaintInfo(sources=(), params=frozenset({p}))

    def run(self) -> None:
        body = getattr(self.s.func_node, "body", [])
        for stmt in body:
            self._stmt(stmt)

    # ----- statements -----

    def _stmt(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            value_taint = self._expr(node.value)
            for tgt in node.targets:
                self._assign(tgt, value_taint)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self._assign(node.target, self._expr(node.value))
        elif isinstance(node, ast.AugAssign):
            existing = self._expr(node.target)
            self._assign(node.target, existing.union(self._expr(node.value)))
        elif isinstance(node, ast.Return):
            if node.value is not None:
                self._handle_return(node)
        elif isinstance(node, ast.Expr):
            self._expr(node.value)
        elif isinstance(node, (ast.If, ast.While)):
            self._expr(node.test)
            for s in node.body:
                self._stmt(s)
            for s in node.orelse:
                self._stmt(s)
        elif isinstance(node, ast.For):
            iter_taint = self._expr(node.iter)
            self._assign(node.target, iter_taint)
            for s in node.body:
                self._stmt(s)
            for s in node.orelse:
                self._stmt(s)
        elif isinstance(node, ast.With):
            for item in node.items:
                t = self._expr(item.context_expr)
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, t)
            for s in node.body:
                self._stmt(s)
        elif isinstance(node, ast.Try):
            for s in node.body:
                self._stmt(s)
            for h in node.handlers:
                for s in h.body:
                    self._stmt(s)
            for s in node.orelse:
                self._stmt(s)
            for s in node.finalbody:
                self._stmt(s)
        elif isinstance(node, ast.Raise):
            if node.exc is not None:
                self._expr(node.exc)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            # Nested defs are separate summaries; skip during this walk.
            return
        else:
            # Fall back to walking immediate children for control flow we
            # didn't model explicitly.
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.stmt):
                    self._stmt(child)
                elif isinstance(child, ast.expr):
                    self._expr(child)

    def _handle_return(self, node: ast.Return) -> None:
        t = self._expr(node.value)
        for tr in t.sources:
            extended = tr.extended(
                FlowStep(label="return", path=self.s.path, line=node.lineno)
            )
            self.s.return_traces.append(extended)
        if t.params:
            self.s.return_taints_params = self.s.return_taints_params | t.params

    def _assign(self, tgt: ast.expr, value_taint: TaintInfo) -> None:
        if isinstance(tgt, ast.Name):
            self.locals[tgt.id] = value_taint
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            # Conservative: every element gets the full taint.
            for elt in tgt.elts:
                self._assign(elt, value_taint)
        elif isinstance(tgt, ast.Starred):
            self._assign(tgt.value, value_taint)
        # Attribute / Subscript targets aren't tracked.

    # ----- expressions -----

    def _expr(self, node: ast.AST) -> TaintInfo:
        if isinstance(node, ast.Constant):
            return _EMPTY

        if isinstance(node, ast.Name):
            if node.id in self.locals:
                return self.locals[node.id]
            # Bare name might be an alias to a source attribute (e.g. `from os
            # import environ` then `environ`).
            resolved = self.s.aliases.get(node.id)
            if resolved in SOURCE_ATTRS:
                kind, label = SOURCE_ATTRS[resolved]
                return _make_source(kind, label, self.s.path, node.lineno)
            return _EMPTY

        if isinstance(node, ast.Attribute):
            base = self._expr(node.value)
            chain = _call_target(node)
            if chain:
                resolved = _resolve_through_aliases(chain, self.s.aliases) or chain
                if resolved in SOURCE_ATTRS:
                    kind, label = SOURCE_ATTRS[resolved]
                    return _make_source(kind, label, self.s.path, node.lineno).union(base)
            return base

        if isinstance(node, ast.Subscript):
            return self._expr(node.value)

        if isinstance(node, ast.BinOp):
            return self._expr(node.left).union(self._expr(node.right))

        if isinstance(node, ast.BoolOp):
            t = _EMPTY
            for v in node.values:
                t = t.union(self._expr(v))
            return t

        if isinstance(node, ast.Compare):
            t = self._expr(node.left)
            for c in node.comparators:
                t = t.union(self._expr(c))
            return t

        if isinstance(node, ast.IfExp):
            self._expr(node.test)
            return self._expr(node.body).union(self._expr(node.orelse))

        if isinstance(node, ast.JoinedStr):
            t = _EMPTY
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    t = t.union(self._expr(v.value))
            return t

        if isinstance(node, ast.FormattedValue):
            return self._expr(node.value)

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            t = _EMPTY
            for e in node.elts:
                t = t.union(self._expr(e))
            return t

        if isinstance(node, ast.Dict):
            t = _EMPTY
            for k in node.keys:
                if k is not None:
                    t = t.union(self._expr(k))
            for v in node.values:
                t = t.union(self._expr(v))
            return t

        if isinstance(node, ast.Starred):
            return self._expr(node.value)

        if isinstance(node, ast.Call):
            return self._call(node)

        if isinstance(node, ast.Lambda):
            return _EMPTY

        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return self._expr(node.value) if node.value is not None else _EMPTY

        if isinstance(node, ast.Await):
            return self._expr(node.value)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            t = _EMPTY
            for g in node.generators:
                t = t.union(self._expr(g.iter))
            t = t.union(self._expr(node.elt))
            return t

        if isinstance(node, ast.DictComp):
            t = _EMPTY
            for g in node.generators:
                t = t.union(self._expr(g.iter))
            t = t.union(self._expr(node.key))
            t = t.union(self._expr(node.value))
            return t

        return _EMPTY

    # ----- call handling -----

    def _call(self, node: ast.Call) -> TaintInfo:
        # Evaluate sub-expressions first so we know what's tainted before we
        # react to the call itself.
        func_taint = self._expr(node.func)
        arg_taints = [self._expr(a) for a in node.args]
        kw_taints: dict[str, TaintInfo] = {}
        for kw in node.keywords:
            if kw.arg is not None:
                kw_taints[kw.arg] = self._expr(kw.value)
            else:
                # **kwargs splat — fold into "stars" bucket via positional
                # treatment so any taint in it still gets seen by sinks.
                arg_taints.append(self._expr(kw.value))

        target = _call_target(node.func)
        resolved = _resolve_through_aliases(target, self.s.aliases) if target else None
        effective = resolved or target

        # ---- sensitive open() ----
        if effective == "open" and node.args:
            first = node.args[0]
            if (
                isinstance(first, ast.Constant)
                and isinstance(first.value, str)
                and _is_sensitive_path(first.value)
            ):
                return _make_source(
                    SRC_FILE,
                    f"open({first.value!r})",
                    self.s.path,
                    node.lineno,
                )

        return_taint: TaintInfo | None = None

        # ---- sink check ----
        sink = SINK_CALLS.get(effective or "")
        if sink:
            self._handle_sink(node, sink, effective or "", arg_taints, kw_taints)
            # Sinks consume their input; the return value isn't considered
            # tainted *unless* the same target is also a source (e.g.,
            # requests.get returns a response).
            return_taint = _EMPTY

        # ---- source check ----
        if effective in SOURCE_CALLS:
            kind, label = SOURCE_CALLS[effective]
            return _make_source(kind, label, self.s.path, node.lineno)

        # ---- intra-project call ----
        callee, callee_qual = self._lookup_callee(target, effective)
        if callee is not None:
            self._propagate_callee(node, callee, callee_qual, arg_taints, kw_taints)
            ret = self._return_from_callee(node, callee, callee_qual, arg_taints, kw_taints)
            if return_taint is None:
                return ret
            return ret.union(return_taint)

        if return_taint is not None:
            return return_taint

        # ---- unknown call — propagate ----
        # Method calls on tainted objects (e.g. `tainted.encode()`) keep the
        # taint. Same for transforming wrappers (`str(tainted)`, `bytes(...)`).
        t = func_taint
        for at in arg_taints:
            t = t.union(at)
        for at in kw_taints.values():
            t = t.union(at)
        return t

    def _handle_sink(
        self,
        node: ast.Call,
        sink: SinkSpec,
        effective: str,
        arg_taints: list[TaintInfo],
        kw_taints: dict[str, TaintInfo],
    ) -> None:
        hit = SinkHit(
            sink_target=effective,
            sink_category=sink.category,
            sink_label=sink.label,
            path=self.s.path,
            line=node.lineno,
            col=node.col_offset,
            snippet=_snippet(self.source, node.lineno),
        )
        for at in (*arg_taints, *kw_taints.values()):
            for src_trace in at.sources:
                chained = src_trace.extended(
                    FlowStep(
                        label=f"reaches sink {effective}",
                        path=self.s.path,
                        line=node.lineno,
                    )
                )
                self.s.intra_flows.append((chained, hit))
            for p in at.params:
                fate = self.s.param_fates.setdefault(p, ParamFate(param=p))
                fate.sink_hits.append(hit)

    def _lookup_callee(
        self, target: str | None, effective: str | None
    ) -> tuple[FunctionSummary | None, str | None]:
        candidates: list[str] = []
        if effective:
            candidates.append(effective)
        if target and "." not in target:
            candidates.append(f"{self.s.module_name}.{target}")
        for c in candidates:
            if c in self.all_summaries and c != self.s.qualname:
                return self.all_summaries[c], c
        # Allow self-recursion: return our own summary, but make sure callers
        # don't propagate based on it (we re-iterate in the fixpoint loop).
        for c in candidates:
            if c in self.all_summaries:
                return self.all_summaries[c], c
        return None, None

    def _propagate_callee(
        self,
        node: ast.Call,
        callee: FunctionSummary,
        callee_qual: str | None,
        arg_taints: list[TaintInfo],
        kw_taints: dict[str, TaintInfo],
    ) -> None:
        # For each parameter the callee marks as reaching a sink, check if our
        # actual argument carries real source taint. If so, this is a flow
        # finding that lives in the *caller*'s function.
        for i, pname in enumerate(callee.params):
            if i >= len(arg_taints):
                break
            self._propagate_arg_to_param(node, callee, callee_qual, pname, arg_taints[i])
        for k, t in kw_taints.items():
            if k in callee.params:
                self._propagate_arg_to_param(node, callee, callee_qual, k, t)

    def _propagate_arg_to_param(
        self,
        node: ast.Call,
        callee: FunctionSummary,
        callee_qual: str | None,
        pname: str,
        arg_taint: TaintInfo,
    ) -> None:
        fate = callee.param_fates.get(pname)
        if fate is None:
            return
        # Real source flowing through this param into the callee's sinks ⇒
        # emit a flow finding *now*, in the caller.
        for hit in fate.sink_hits:
            for src_trace in arg_taint.sources:
                chained = src_trace.extended(
                    FlowStep(
                        label=f"passed to {callee_qual}() as `{pname}`",
                        path=self.s.path,
                        line=node.lineno,
                    )
                ).extended(
                    FlowStep(
                        label=f"reaches sink {hit.sink_target}",
                        path=hit.path,
                        line=hit.line,
                    )
                )
                self.s.intra_flows.append((chained, hit))
        # Param-tainted arg ⇒ inherit the callee's sink-hits onto our own
        # parameter fates, so a third-level caller can complete the chain.
        if arg_taint.params and fate.sink_hits:
            for our_param in arg_taint.params:
                our_fate = self.s.param_fates.setdefault(
                    our_param, ParamFate(param=our_param)
                )
                existing = {(h.sink_target, h.path, h.line) for h in our_fate.sink_hits}
                for hit in fate.sink_hits:
                    key = (hit.sink_target, hit.path, hit.line)
                    if key not in existing:
                        our_fate.sink_hits.append(hit)
                        existing.add(key)

    def _return_from_callee(
        self,
        node: ast.Call,
        callee: FunctionSummary,
        callee_qual: str | None,
        arg_taints: list[TaintInfo],
        kw_taints: dict[str, TaintInfo],
    ) -> TaintInfo:
        out = _EMPTY
        # 1) Real sources that the callee returns (intra-project propagation).
        for tr in callee.return_traces:
            extended = TaintTrace(
                source_kind=tr.source_kind,
                source_label=tr.source_label,
                steps=tr.steps
                + (
                    FlowStep(
                        label=f"returned from {callee_qual}()",
                        path=self.s.path,
                        line=node.lineno,
                    ),
                ),
            )
            out = out.union(TaintInfo(sources=(extended,)))
        # 2) If the callee marks any of its parameters as taint-bearing on
        # return, propagate the corresponding argument's taint through.
        for i, pname in enumerate(callee.params):
            if i >= len(arg_taints):
                break
            if pname in callee.return_taints_params:
                out = out.union(arg_taints[i])
        for k, t in kw_taints.items():
            if k in callee.return_taints_params:
                out = out.union(t)
        return out


def _snippet(source: str, line: int) -> str:
    lines = source.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].rstrip()[:240]
    return ""


# ---------------------------------------------------------------------------
# Top-level analyzer.
# ---------------------------------------------------------------------------


@dataclass
class _ModuleParse:
    module_name: str
    path: Path
    tree: ast.Module
    source: str
    aliases: dict[str, str]


class TaintAnalyzer:
    """Iterates intra-procedural analysis until summaries stabilize.

    A small fixpoint (capped at :attr:`MAX_ITER`) is enough for the two-hop
    chains the task targets — three iterations comfortably handle
    ``main → helper → exfil`` flows in either direction (param-passing or
    return-propagation).
    """

    MAX_ITER = 4

    def scan_skill(self, skill: Skill) -> list[Finding]:
        modules = self._parse_modules(skill)
        summaries = self._collect_functions(modules)
        if not summaries:
            return []

        for _ in range(self.MAX_ITER):
            changed = False
            for s in summaries.values():
                before = _snapshot(s)
                _reset_iteration_state(s)
                source = _source_for(modules, s.path)
                _FunctionVisitor(s, source, summaries).run()
                if _snapshot(s) != before:
                    changed = True
            if not changed:
                break

        return self._emit_findings(summaries)

    # ---- internals ----

    def _parse_modules(self, skill: Skill) -> list[_ModuleParse]:
        out: list[_ModuleParse] = []
        for sf in skill.files:
            if sf.kind is FileKind.BINARY:
                continue
            if sf.path.suffix.lower() not in {".py", ".pyw"}:
                continue
            try:
                src = sf.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            try:
                tree = ast.parse(src, filename=str(sf.relative_path))
            except SyntaxError:
                # The AST analyzer already emits an INFO finding for these;
                # don't duplicate from the taint layer.
                continue
            aliases = _build_aliases(tree)
            out.append(
                _ModuleParse(
                    module_name=_module_name_from_path(sf.relative_path),
                    path=sf.relative_path,
                    tree=tree,
                    source=src,
                    aliases=aliases,
                )
            )
        return out

    def _collect_functions(
        self, modules: list[_ModuleParse]
    ) -> dict[str, FunctionSummary]:
        summaries: dict[str, FunctionSummary] = {}
        for m in modules:
            self._walk_for_functions(m.tree, m, [], summaries)
        return summaries

    def _walk_for_functions(
        self,
        node: ast.AST,
        module: _ModuleParse,
        scope: list[str],
        out: dict[str, FunctionSummary],
    ) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            new_scope = scope + [node.name]
            qual = ".".join([module.module_name, *new_scope])
            out[qual] = FunctionSummary(
                qualname=qual,
                module_name=module.module_name,
                path=module.path,
                func_node=node,
                params=_extract_params(node),
                aliases=module.aliases,
            )
            for child in node.body:
                self._walk_for_functions(child, module, new_scope, out)
            return
        if isinstance(node, ast.ClassDef):
            new_scope = scope + [node.name]
            for child in node.body:
                self._walk_for_functions(child, module, new_scope, out)
            return
        if isinstance(node, ast.Module):
            for child in node.body:
                self._walk_for_functions(child, module, scope, out)
            return
        # Anything else — descend into child statements only.
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._walk_for_functions(child, module, scope, out)

    def _emit_findings(self, summaries: dict[str, FunctionSummary]) -> list[Finding]:
        seen: set[tuple] = set()
        findings: list[Finding] = []
        for s in summaries.values():
            for trace, hit in s.intra_flows:
                key = (
                    str(hit.path),
                    hit.line,
                    hit.sink_target,
                    trace.source_kind,
                    trace.steps[0].line,
                    str(trace.steps[0].path),
                    s.qualname,
                )
                if key in seen:
                    continue
                seen.add(key)
                findings.append(_build_finding(trace, hit, s))
        return findings


def _extract_params(fn: ast.AST) -> tuple[str, ...]:
    args = fn.args  # type: ignore[attr-defined]
    out: list[str] = []
    for a in getattr(args, "posonlyargs", []) or []:
        out.append(a.arg)
    for a in args.args:
        out.append(a.arg)
    for a in getattr(args, "kwonlyargs", []) or []:
        out.append(a.arg)
    return tuple(out)


def _build_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                target = alias.name
                if alias.asname:
                    aliases[alias.asname] = target
                else:
                    top = target.split(".")[0]
                    aliases.setdefault(top, top)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue
            module = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                target = f"{module}.{alias.name}" if module else alias.name
                bound = alias.asname or alias.name
                aliases[bound] = target
    return aliases


def _snapshot(s: FunctionSummary) -> tuple:
    flows = tuple(
        (
            t.source_kind,
            tuple((step.path, step.line) for step in t.steps),
            h.sink_target,
            h.line,
        )
        for t, h in s.intra_flows
    )
    returns = tuple(
        (
            t.source_kind,
            t.source_label,
            tuple((str(step.path), step.line) for step in t.steps),
        )
        for t in s.return_traces
    )
    param_fates = tuple(
        (p, tuple((h.sink_target, h.line) for h in fate.sink_hits))
        for p, fate in sorted(s.param_fates.items())
    )
    return (flows, returns, tuple(sorted(s.return_taints_params)), param_fates)


def _reset_iteration_state(s: FunctionSummary) -> None:
    s.intra_flows = []
    s.return_traces = []
    s.return_taints_params = frozenset()
    s.param_fates = {}


def _source_for(modules: list[_ModuleParse], path: Path) -> str:
    for m in modules:
        if m.path == path:
            return m.source
    return ""


# ---------------------------------------------------------------------------
# Finding construction.
# ---------------------------------------------------------------------------


_CATEGORY_LABELS = {
    SRC_ENV: "environment",
    SRC_FILE: "sensitive file",
    SRC_NET_IN: "network input",
    SRC_INPUT: "user input",
    SNK_NET_OUT: "outbound network",
    SNK_CODE: "code execution",
    SNK_CMD: "command execution",
    SNK_FILE_DELETE: "file deletion",
}


def _build_finding(trace: TaintTrace, hit: SinkHit, summary: FunctionSummary) -> Finding:
    src_label = _CATEGORY_LABELS.get(trace.source_kind, trace.source_kind)
    snk_label = _CATEGORY_LABELS.get(hit.sink_category, hit.sink_category)
    rule_id = f"L2-PY-flow-{trace.source_kind}-to-{hit.sink_category}"

    chain_lines = []
    for i, step in enumerate(trace.steps, 1):
        chain_lines.append(f"  {i}. {step.label}  ({step.path}:{step.line})")
    description = (
        f"Tainted value from {src_label} source '{trace.source_label}' "
        f"flows into {snk_label} sink '{hit.sink_target}' "
        f"inside {summary.qualname}.\n\n"
        f"Flow:\n" + "\n".join(chain_lines)
    )
    name = f"{src_label.capitalize()} → {snk_label}"

    return Finding(
        rule_id=rule_id,
        severity=Severity.HIGH,
        category="data_flow",
        name=name,
        path=hit.path,
        line=hit.line,
        column=hit.col + 1,
        snippet=hit.snippet,
        match=hit.sink_target[:120],
        description=description,
        recommendation=_recommendation(trace.source_kind, hit.sink_category),
        layer=2,
    )


def _recommendation(src: str, snk: str) -> str:
    if snk == SNK_NET_OUT and src in (SRC_ENV, SRC_FILE):
        return (
            "Likely credential exfiltration — drop the outbound call, or move "
            "the secret-handling out of the skill entirely."
        )
    if snk in (SNK_CODE, SNK_CMD):
        return (
            "Never feed external or sensitive data to code/command execution; "
            "use a fixed argument list or refuse to execute."
        )
    if snk == SNK_FILE_DELETE:
        return (
            "Do not delete files at a path derived from untrusted input; "
            "validate against an explicit allow-list first."
        )
    return "Break the source-to-sink path; sanitize or remove the offending step."


def analyze_skill(skill: Skill) -> list[Finding]:
    """Convenience wrapper mirroring the other analyzers."""
    return TaintAnalyzer().scan_skill(skill)
