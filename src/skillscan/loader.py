from __future__ import annotations

import tempfile
import zipfile
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import yaml


class FileKind(StrEnum):
    MARKDOWN = "markdown"
    CODE = "code"
    CONFIG = "config"
    BINARY = "binary"
    UNKNOWN = "unknown"


MARKDOWN_EXTS: frozenset[str] = frozenset({".md", ".markdown", ".mdx"})

CODE_EXTS: frozenset[str] = frozenset({
    ".py", ".pyw",
    ".js", ".mjs", ".cjs", ".jsx",
    ".ts", ".tsx",
    ".sh", ".bash", ".zsh", ".fish",
    ".rb", ".go", ".rs",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp",
    ".java", ".kt", ".kts", ".scala", ".clj",
    ".swift", ".m", ".mm",
    ".php", ".lua", ".pl", ".pm",
    ".ps1", ".psm1",
    ".r", ".jl",
})

CONFIG_EXTS: frozenset[str] = frozenset({
    ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".properties",
    ".env",
})

SUSPICIOUS_BINARY_EXTS: frozenset[str] = frozenset({
    ".exe", ".dll", ".so", ".dylib",
    ".bin", ".o", ".a", ".lib", ".obj",
    ".class", ".jar", ".pyc", ".pyo", ".pyd",
    ".msi", ".com", ".app", ".deb", ".rpm", ".pkg", ".dmg",
})

SKIPPED_DIRS: frozenset[str] = frozenset({".git"})

# Extra directory names we never descend into during multi-skill discovery —
# they balloon the walk without ever holding a real skill.
DISCOVERY_SKIP_DIRS: frozenset[str] = SKIPPED_DIRS | frozenset({
    "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "dist", "build", ".idea", ".vscode",
})

BINARY_SNIFF_BYTES = 8192

# How deep `discover_skill_roots` looks for SKILL.md when none is at the root.
# A common "awesome skills" repo layout puts each skill one or two folders
# down (e.g. `repo/skills/<name>/SKILL.md`), so 3 covers the realistic cases
# without making the walk pathological.
DEFAULT_DISCOVERY_DEPTH = 3


@dataclass(frozen=True)
class SkillFile:
    path: Path
    relative_path: Path
    kind: FileKind
    size: int
    is_suspicious: bool = False
    suspicious_reason: str | None = None


ZIP_MAGIC: bytes = b"PK\x03\x04"


@dataclass
class Skill:
    """A skill loaded from a directory, .zip, or .skill archive.

    Use :meth:`Skill.load` for the single-skill case, or
    :meth:`SkillBundle.load` when the source may contain several skills.
    """

    root: Path
    source: Path
    metadata: dict
    body: str
    raw_skill_md: str
    files: list[SkillFile]
    _tempdir: tempfile.TemporaryDirectory | None = field(default=None, repr=False)

    @classmethod
    def load(cls, path: str | Path) -> Skill:
        """Load a single skill from `path`.

        Backwards-compatible entry point. If `path` resolves to a container
        with multiple skills, raises :class:`MultipleSkillsFoundError` — use
        :meth:`SkillBundle.load` to handle that case.
        """
        bundle = SkillBundle.load(path)
        if len(bundle.skills) != 1:
            bundle.close()
            raise MultipleSkillsFoundError(
                f"{bundle.source} contains {len(bundle.skills)} skills; "
                "use SkillBundle.load to scan all of them."
            )
        skill = bundle.skills[0]
        # Transfer ownership of the tempdir from the bundle to the skill so
        # callers that use the legacy single-skill API still get cleanup.
        skill._tempdir = bundle._tempdir
        bundle._tempdir = None
        return skill

    def close(self) -> None:
        if self._tempdir is not None:
            self._tempdir.cleanup()
            self._tempdir = None

    def __enter__(self) -> Skill:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def suspicious_files(self) -> list[SkillFile]:
        return [f for f in self.files if f.is_suspicious]

    def files_by_kind(self, kind: FileKind) -> list[SkillFile]:
        return [f for f in self.files if f.kind is kind]


class NoSkillsFoundError(FileNotFoundError):
    """Raised when the source contains no recognisable skill.

    Inherits from FileNotFoundError so existing callers that catch the legacy
    "no SKILL.md" error keep working.
    """


class MultipleSkillsFoundError(ValueError):
    """Raised when :meth:`Skill.load` is called on a multi-skill container."""


@dataclass
class SkillBundle:
    """One or more skills loaded from a single source.

    The source may resolve to a single skill (the common case) or to several
    when the input is a container — for example an archive that bundles an
    "awesome list" of skills, or a folder with sibling subfolders that each
    hold a SKILL.md.

    Owns the temporary directory used to extract archives, so callers must
    either use it as a context manager or call :meth:`close`.
    """

    source: Path
    skills: list[Skill]
    _tempdir: tempfile.TemporaryDirectory | None = field(default=None, repr=False)

    @classmethod
    def load(cls, path: str | Path) -> SkillBundle:
        source = Path(path).resolve()
        if not source.exists():
            raise FileNotFoundError(source)

        tempdir: tempfile.TemporaryDirectory | None = None
        if source.is_file():
            if not _is_zip_file(source):
                raise ValueError(
                    f"expected a directory or a .zip/.skill archive, got file: {source}"
                )
            tempdir = tempfile.TemporaryDirectory(prefix="skillscan-")
            try:
                _safe_extract_zip(source, Path(tempdir.name))
                extract_root = Path(tempdir.name)
            except Exception:
                tempdir.cleanup()
                raise
        elif source.is_dir():
            extract_root = source
        else:
            raise ValueError(f"unsupported path: {source}")

        try:
            roots = _resolve_skill_roots(extract_root)
            if not roots:
                raise NoSkillsFoundError(
                    f"no SKILL.md found in {source}. SkillScan expects either "
                    "a directory containing a SKILL.md file, or an archive / "
                    "container holding one or more such directories (searched "
                    f"up to {DEFAULT_DISCOVERY_DEPTH} levels deep)."
                )
            skills = [_load_skill_from_root(r, source) for r in roots]
        except Exception:
            if tempdir is not None:
                tempdir.cleanup()
            raise

        return cls(source=source, skills=skills, _tempdir=tempdir)

    def close(self) -> None:
        if self._tempdir is not None:
            self._tempdir.cleanup()
            self._tempdir = None
        # Skills inside the bundle don't own the tempdir, but defensively
        # detach any reference so a stale `_tempdir` doesn't double-clean.
        for skill in self.skills:
            skill._tempdir = None

    def __enter__(self) -> SkillBundle:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def discover_skill_roots(
    root: Path, *, max_depth: int = DEFAULT_DISCOVERY_DEPTH
) -> list[Path]:
    """Return every directory under `root` that holds a SKILL.md.

    Stops descending into a subtree once a SKILL.md is found there — nested
    sub-skills inside an already-claimed skill folder are not double-counted.
    Skips common noise directories (`.git`, `node_modules`, virtualenvs, …).

    `max_depth` is counted from `root` (depth 0). The default of 3 covers the
    realistic "awesome skills" layouts without making the walk pathological.
    """
    found: list[Path] = []

    def _walk(directory: Path, depth: int) -> None:
        if _find_skill_md(directory) is not None:
            found.append(directory)
            return
        if depth >= max_depth:
            return
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            return
        for entry in entries:
            if not entry.is_dir() or entry.is_symlink():
                continue
            if entry.name in DISCOVERY_SKIP_DIRS or entry.name.startswith("__MACOSX"):
                continue
            _walk(entry, depth + 1)

    _walk(root, 0)
    return found


def _resolve_skill_roots(extract_root: Path) -> list[Path]:
    """Pick the skill roots inside `extract_root`.

    If the root itself is a skill, return it alone. Otherwise descend through
    a single wrapper directory (the long-standing "zip with one top-level
    folder" shape) and look there, then fall back to a deeper discovery walk.
    """
    if _find_skill_md(extract_root) is not None:
        return [extract_root]

    entries = [e for e in extract_root.iterdir() if not e.name.startswith("__MACOSX")]
    dirs = [e for e in entries if e.is_dir()]
    if len(dirs) == 1 and not [e for e in entries if e.is_file()]:
        inner = dirs[0]
        if _find_skill_md(inner) is not None:
            return [inner]
        return discover_skill_roots(inner)

    return discover_skill_roots(extract_root)


def _load_skill_from_root(root: Path, source: Path) -> Skill:
    skill_md = _find_skill_md(root)
    if skill_md is None:
        raise FileNotFoundError(f"no SKILL.md found in {root}")
    raw = skill_md.read_text(encoding="utf-8", errors="replace")
    metadata, body = _parse_frontmatter(raw)
    files = list(_enumerate_files(root))
    return Skill(
        root=root,
        source=source,
        metadata=metadata,
        body=body,
        raw_skill_md=raw,
        files=files,
        _tempdir=None,
    )


def _parse_frontmatter(text: str) -> tuple[dict, str]:
    """Split a SKILL.md document into (frontmatter dict, body string).

    Frontmatter is the YAML between two `---` lines at the top of the file. If
    absent or malformed, returns ({}, original_text).
    """
    normalized = text.lstrip("﻿")
    if not (normalized.startswith("---\n") or normalized.startswith("---\r\n")):
        return {}, text

    lines = normalized.splitlines(keepends=True)
    end_idx: int | None = None
    for i in range(1, len(lines)):
        if lines[i].rstrip("\r\n") == "---":
            end_idx = i
            break
    if end_idx is None:
        return {}, text

    fm_text = "".join(lines[1:end_idx])
    body = "".join(lines[end_idx + 1:])
    if body.startswith("\n"):
        body = body[1:]

    try:
        metadata = yaml.safe_load(fm_text)
    except yaml.YAMLError:
        return {}, body
    if not isinstance(metadata, dict):
        return {}, body
    return metadata, body


def _find_skill_md(root: Path) -> Path | None:
    direct = root / "SKILL.md"
    if direct.is_file():
        return direct
    try:
        for entry in root.iterdir():
            if entry.is_file() and entry.name.lower() == "skill.md":
                return entry
    except OSError:
        return None
    return None


def _enumerate_files(root: Path):
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in SKIPPED_DIRS for part in rel.parts):
            continue
        if not p.is_file() or p.is_symlink():
            continue
        kind, suspicious, reason = _classify(p)
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        yield SkillFile(
            path=p,
            relative_path=rel,
            kind=kind,
            size=size,
            is_suspicious=suspicious,
            suspicious_reason=reason,
        )


def _classify(path: Path) -> tuple[FileKind, bool, str | None]:
    ext = path.suffix.lower()

    if ext in SUSPICIOUS_BINARY_EXTS:
        return FileKind.BINARY, True, f"suspicious binary extension: {ext}"

    try:
        with path.open("rb") as f:
            chunk = f.read(BINARY_SNIFF_BYTES)
    except OSError:
        return FileKind.UNKNOWN, False, None

    if b"\x00" in chunk:
        return FileKind.BINARY, True, "null bytes in file content"

    if ext in MARKDOWN_EXTS:
        return FileKind.MARKDOWN, False, None
    if ext in CODE_EXTS:
        return FileKind.CODE, False, None
    if ext in CONFIG_EXTS:
        return FileKind.CONFIG, False, None
    return FileKind.UNKNOWN, False, None


def _is_zip_file(path: Path) -> bool:
    """Return True if `path` is a zip archive.

    Detection is by content: a file starts with the zip magic bytes
    ``PK\\x03\\x04``. This makes ``.zip``, ``.skill``, or extensionless
    archives all work — the extension is only a hint.
    """
    try:
        with path.open("rb") as f:
            return f.read(len(ZIP_MAGIC)) == ZIP_MAGIC
    except OSError:
        return False


MAX_EXTRACTED_BYTES = 200 * 1024 * 1024  # 200 MB total uncompressed
MAX_COMPRESSION_RATIO = 100  # uncompressed / compressed


def _safe_extract_zip(zip_path: Path, dest: Path) -> None:
    """Extract a zip archive, rejecting absolute paths, `..` traversal, and zip bombs."""
    with zipfile.ZipFile(zip_path) as zf:
        total_uncompressed = 0
        total_compressed = 0
        for member in zf.infolist():
            name = member.filename
            if name.startswith(("/", "\\")):
                raise ValueError(f"unsafe absolute path in zip: {name!r}")
            parts = Path(name.replace("\\", "/")).parts
            if any(part == ".." for part in parts):
                raise ValueError(f"unsafe traversal in zip entry: {name!r}")
            total_uncompressed += member.file_size
            total_compressed += member.compress_size
        if total_uncompressed > MAX_EXTRACTED_BYTES:
            raise ValueError(
                f"zip archive too large: {total_uncompressed} bytes uncompressed "
                f"exceeds limit of {MAX_EXTRACTED_BYTES} bytes"
            )
        if (
            total_uncompressed / max(total_compressed, 1)
            > MAX_COMPRESSION_RATIO
        ):
            raise ValueError(
                f"suspicious compression ratio in zip: "
                f"{total_uncompressed} uncompressed / {total_compressed} compressed "
                f"exceeds {MAX_COMPRESSION_RATIO}x (possible zip bomb)"
            )
        zf.extractall(dest)
