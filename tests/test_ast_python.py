from __future__ import annotations

from pathlib import Path
from textwrap import dedent

import pytest

from skillscan.analyzers.ast_python import (
    PythonAstAnalyzer,
    _module_name_from_path,
)
from skillscan.core.finding import Severity
from skillscan.loader import Skill

# ---------- helpers ----------


def _analyze(src: str, *, module_name: str = "mod"):
    return PythonAstAnalyzer().analyze_source(dedent(src), module_name=module_name)


def _ids(analysis) -> set[str]:
    return {f.rule_id for f in analysis.findings}


def _findings_at(analysis, rule_id: str):
    return [f for f in analysis.findings if f.rule_id == rule_id]


# ---------- module-name derivation ----------


def test_module_name_from_path_simple():
    assert _module_name_from_path(Path("helper.py")) == "helper"


def test_module_name_from_path_nested():
    assert _module_name_from_path(Path("pkg/sub/mod.py")) == "pkg.sub.mod"


def test_module_name_from_path_init():
    assert _module_name_from_path(Path("pkg/__init__.py")) == "pkg"


# ---------- import inventory + alias table ----------


def test_import_simple_records_alias_and_inventory():
    a = _analyze("import os\nprint(os.getcwd())\n")
    assert a.aliases["os"] == "os"
    assert any(imp.bound_name == "os" and imp.target == "os" for imp in a.imports)


def test_import_with_asname():
    a = _analyze("import os as o\no.getcwd()\n")
    assert a.aliases["o"] == "os"


def test_import_dotted_with_asname():
    a = _analyze("import os.path as p\np.join('a','b')\n")
    assert a.aliases["p"] == "os.path"


def test_from_import_records_full_path():
    a = _analyze("from os import system\nsystem('x')\n")
    assert a.aliases["system"] == "os.system"


def test_from_import_with_asname():
    a = _analyze("from os import system as sysc\nsysc('x')\n")
    assert a.aliases["sysc"] == "os.system"


def test_relative_import_is_ignored_for_resolution():
    a = _analyze("from . import helper\n")
    # No alias entry → relative imports aren't tracked for security resolution.
    assert "helper" not in a.aliases


# ---------- dangerous calls (catalog) ----------


def test_eval_with_literal_fires_medium():
    a = _analyze("eval('1+1')\n")
    fs = _findings_at(a, "L2-PY-eval")
    assert fs and fs[0].severity is Severity.MEDIUM


def test_eval_with_variable_upgrades_to_high():
    a = _analyze("x = '1+1'\neval(x)\n")
    assert "L2-PY-eval-dynamic" in _ids(a)
    # The plain L2-PY-eval should NOT also fire (we return after the upgrade).
    assert "L2-PY-eval" not in _ids(a)


def test_exec_dynamic_upgrades():
    a = _analyze("payload = b'...'\nexec(payload)\n")
    assert "L2-PY-eval-dynamic" in _ids(a)


def test_compile_fires_low():
    a = _analyze("compile('x', '<s>', 'eval')\n")
    fs = _findings_at(a, "L2-PY-compile")
    assert fs and fs[0].severity is Severity.LOW


def test_os_system_resolves_through_plain_import():
    a = _analyze("import os\nos.system('ls')\n")
    fs = _findings_at(a, "L2-PY-os-system")
    assert fs and fs[0].severity is Severity.MEDIUM


def test_os_system_resolves_through_aliased_import():
    a = _analyze("import os as o\no.system('ls')\n")
    assert "L2-PY-os-system" in _ids(a)


def test_os_system_resolves_through_from_import_alias():
    a = _analyze("from os import system as run\nrun('ls')\n")
    assert "L2-PY-os-system" in _ids(a)


def test_subprocess_generic_is_low():
    a = _analyze(
        """
        import subprocess
        subprocess.run(['ls', '-la'])
        """
    )
    fs = _findings_at(a, "L2-PY-subprocess")
    assert fs and fs[0].severity is Severity.LOW
    # shell-true must NOT fire when kwarg is absent.
    assert "L2-PY-shell-true" not in _ids(a)


def test_subprocess_shell_true_upgrades_to_high():
    a = _analyze(
        """
        import subprocess
        subprocess.run('ls -la', shell=True)
        """
    )
    fs = _findings_at(a, "L2-PY-shell-true")
    assert fs and fs[0].severity is Severity.HIGH
    # And the generic LOW finding should not also fire (we returned).
    assert "L2-PY-subprocess" not in _ids(a)


def test_subprocess_popen_with_alias():
    a = _analyze(
        """
        from subprocess import Popen as P
        P(['ls'])
        """
    )
    assert "L2-PY-subprocess" in _ids(a)


def test_pickle_loads_fires_high():
    a = _analyze("import pickle\npickle.loads(b'x')\n")
    fs = _findings_at(a, "L2-PY-pickle-load")
    assert fs and fs[0].severity is Severity.HIGH


def test_marshal_loads_fires_high():
    a = _analyze("import marshal\nmarshal.loads(b'x')\n")
    assert "L2-PY-marshal-load" in _ids(a)


def test_ctypes_cdll_fires():
    a = _analyze("import ctypes\nctypes.CDLL('/tmp/lib.so')\n")
    assert "L2-PY-ctypes-load" in _ids(a)


# ---------- yaml.load (special-cased) ----------


def test_yaml_load_without_loader_is_unsafe():
    a = _analyze("import yaml\nyaml.load(stream)\n")
    assert "L2-PY-yaml-unsafe" in _ids(a)


def test_yaml_load_with_safe_loader_does_not_fire():
    a = _analyze(
        "import yaml\nyaml.load(stream, Loader=yaml.SafeLoader)\n"
    )
    assert "L2-PY-yaml-unsafe" not in _ids(a)


# ---------- dynamic getattr / __import__ ----------


def test_getattr_with_string_literal_does_not_fire():
    a = _analyze("import os\ngetattr(os, 'system')\n")
    assert "L2-PY-dynamic-getattr" not in _ids(a)


def test_getattr_with_string_concat_fires():
    a = _analyze("import os\ngetattr(os, 'sys' + 'tem')\n")
    fs = _findings_at(a, "L2-PY-dynamic-getattr")
    assert fs and fs[0].severity is Severity.HIGH


def test_getattr_with_variable_name_fires():
    a = _analyze("import os\nname = 'system'\ngetattr(os, name)\n")
    assert "L2-PY-dynamic-getattr" in _ids(a)


def test_dunder_import_static_is_medium():
    a = _analyze("__import__('os')\n")
    fs = _findings_at(a, "L2-PY-dunder-import")
    assert fs and fs[0].severity is Severity.MEDIUM


def test_dunder_import_dynamic_is_high():
    a = _analyze("name = 'os'\n__import__(name)\n")
    fs = _findings_at(a, "L2-PY-dynamic-import")
    assert fs and fs[0].severity is Severity.HIGH


def test_importlib_static_is_low():
    a = _analyze("import importlib\nimportlib.import_module('os')\n")
    fs = _findings_at(a, "L2-PY-importlib")
    assert fs and fs[0].severity is Severity.LOW


def test_importlib_dynamic_is_high():
    a = _analyze(
        "import importlib\nname = 'os'\nimportlib.import_module(name)\n"
    )
    assert "L2-PY-dynamic-import" in _ids(a)


# ---------- call inventory ----------


def test_call_inventory_captures_resolved_target():
    a = _analyze("import os as o\no.system('ls')\n")
    resolved_targets = {c.resolved for c in a.calls}
    assert "os.system" in resolved_targets


def test_attribute_inventory_records_accesses():
    a = _analyze("import os\nx = os.path.sep\n")
    chains = {at.target for at in a.attributes}
    assert "os.path.sep" in chains or "os.path" in chains


# ---------- syntax-error tolerance ----------


def test_syntax_error_yields_info_finding_not_exception():
    a = _analyze("def broken(:\n    pass\n")
    assert a.syntax_error is True
    assert "L2-PY-syntax-error" in _ids(a)
    se = _findings_at(a, "L2-PY-syntax-error")[0]
    assert se.severity is Severity.INFO
    # Other findings should not be emitted for an unparseable file.
    assert len(_ids(a)) == 1


def test_syntax_error_does_not_stop_other_files(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: t\ndescription: t\n---\nbody\n", encoding="utf-8"
    )
    (tmp_path / "ok.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text("def f(:\n    pass\n", encoding="utf-8")
    with Skill.load(tmp_path) as skill:
        analysis = PythonAstAnalyzer().analyze(skill)
    ids = {f.rule_id for f in analysis.findings}
    assert "L2-PY-syntax-error" in ids
    assert "L2-PY-os-system" in ids


# ---------- call graph ----------


def test_call_graph_intra_module_edge():
    a = _analyze(
        """
        def b():
            return 1
        def a():
            return b()
        """,
        module_name="mod",
    )
    # The edge a -> b must be present. intra_project is filled in by analyze()
    # over a full Skill, so for source-level analysis we just check existence.
    edge_targets = {e.target for e in a.call_edges}
    assert "b" in edge_targets


def test_call_graph_records_resolved_external_target():
    a = _analyze(
        """
        import os as o
        def f():
            o.system('ls')
        """
    )
    f_edges = [e for e in a.call_edges if e.caller.endswith(".f")]
    assert f_edges
    assert any(e.resolved == "os.system" for e in f_edges)


def test_call_graph_marks_intra_project_for_local_call(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: t\ndescription: t\n---\n", encoding="utf-8"
    )
    (tmp_path / "mod.py").write_text(
        dedent(
            """
            def helper():
                return 1
            def main():
                return helper()
            """
        ).lstrip(),
        encoding="utf-8",
    )
    with Skill.load(tmp_path) as skill:
        analysis = PythonAstAnalyzer().analyze(skill)

    # Find the edge from main → helper.
    main_edges = [e for e in analysis.call_graph if e.caller.endswith(".main")]
    assert main_edges
    assert any(e.target == "helper" and e.intra_project for e in main_edges)


def test_module_level_call_has_no_caller():
    a = _analyze("print('hi')\n")
    assert a.call_edges == []  # no enclosing function → no edge


def test_method_call_uses_class_qualname():
    a = _analyze(
        """
        class C:
            def m(self):
                helper()
        def helper():
            pass
        """,
        module_name="mod",
    )
    callers = {e.caller for e in a.call_edges}
    assert "mod.C.m" in callers


# ---------- end-to-end: analyzer over a Skill ----------


def test_analyze_full_skill_aggregates_findings(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: t\ndescription: t\n---\n", encoding="utf-8"
    )
    (tmp_path / "a.py").write_text(
        "import os as o\no.system('ls')\n", encoding="utf-8"
    )
    (tmp_path / "b.py").write_text(
        "import pickle\npickle.loads(b'x')\n", encoding="utf-8"
    )
    with Skill.load(tmp_path) as skill:
        findings = PythonAstAnalyzer().scan_skill(skill)
    ids = {f.rule_id for f in findings}
    assert {"L2-PY-os-system", "L2-PY-pickle-load"} <= ids
    # Every Layer-2 finding must be tagged with layer=2.
    assert all(f.layer == 2 for f in findings)


def test_analyzer_ignores_non_python_files(tmp_path):
    (tmp_path / "SKILL.md").write_text(
        "---\nname: t\ndescription: t\n---\neval(1)\n", encoding="utf-8"
    )
    (tmp_path / "notes.md").write_text("eval(1)\n", encoding="utf-8")
    with Skill.load(tmp_path) as skill:
        analysis = PythonAstAnalyzer().analyze(skill)
    # No .py files → no modules analyzed.
    assert analysis.modules == ()


# ---------- rule-id stability ----------


@pytest.mark.parametrize(
    "rule_id",
    [
        "L2-PY-eval",
        "L2-PY-eval-dynamic",
        "L2-PY-exec",
        "L2-PY-compile",
        "L2-PY-dunder-import",
        "L2-PY-dynamic-import",
        "L2-PY-dynamic-getattr",
        "L2-PY-os-system",
        "L2-PY-os-popen",
        "L2-PY-subprocess",
        "L2-PY-shell-true",
        "L2-PY-pickle-load",
        "L2-PY-marshal-load",
        "L2-PY-yaml-unsafe",
        "L2-PY-ctypes-load",
        "L2-PY-importlib",
        "L2-PY-syntax-error",
    ],
)
def test_rule_id_format(rule_id: str):
    # IDs must be stable and follow the L<n>-<slug> convention.
    assert rule_id.startswith("L2-PY-")
    assert len(rule_id) <= 40
