from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from skillscan.loader import FileKind, Skill, _parse_frontmatter

FIXTURES = Path(__file__).parent / "fixtures"
CLEAN_SKILL = FIXTURES / "clean_skill"
BINARY_SKILL = FIXTURES / "binary_skill"


def _rel(skill: Skill, name: str):
    return next((f for f in skill.files if f.relative_path.as_posix() == name), None)


def test_load_clean_skill_parses_frontmatter():
    skill = Skill.load(CLEAN_SKILL)
    assert skill.root == CLEAN_SKILL.resolve()
    assert skill.metadata["name"] == "clean-skill"
    assert skill.metadata["version"] == "0.1.0"
    assert "example" in skill.metadata["tags"]
    assert skill.body.lstrip().startswith("# Clean skill")
    assert "---" not in skill.body.splitlines()[0]


def test_load_clean_skill_classifies_files():
    skill = Skill.load(CLEAN_SKILL)
    by_name = {f.relative_path.as_posix(): f for f in skill.files}

    assert by_name["SKILL.md"].kind is FileKind.MARKDOWN
    assert by_name["helper.py"].kind is FileKind.CODE
    assert by_name["config.json"].kind is FileKind.CONFIG

    assert skill.suspicious_files() == []
    assert {f.kind for f in skill.files} == {FileKind.MARKDOWN, FileKind.CODE, FileKind.CONFIG}


def test_load_binary_skill_flags_binaries():
    skill = Skill.load(BINARY_SKILL)
    suspicious = {f.relative_path.as_posix(): f for f in skill.suspicious_files()}

    assert "payload.exe" in suspicious
    assert suspicious["payload.exe"].kind is FileKind.BINARY
    assert "extension" in suspicious["payload.exe"].suspicious_reason

    assert "data.dat" in suspicious
    assert suspicious["data.dat"].kind is FileKind.BINARY
    assert "null bytes" in suspicious["data.dat"].suspicious_reason

    # The README in the same directory should NOT be flagged.
    readme = _rel(skill, "README.md")
    assert readme is not None
    assert readme.kind is FileKind.MARKDOWN
    assert not readme.is_suspicious


def test_load_rejects_missing_directory():
    with pytest.raises(FileNotFoundError):
        Skill.load("/nonexistent/path/skillscan-loader-test")


def test_load_rejects_non_zip_file(tmp_path):
    p = tmp_path / "not-a-skill.txt"
    p.write_text("hello")
    with pytest.raises(ValueError, match=r"directory or a \.zip/\.skill"):
        Skill.load(p)


def test_load_rejects_directory_without_skill_md(tmp_path):
    (tmp_path / "helper.py").write_text("x = 1\n")
    with pytest.raises(FileNotFoundError, match="SKILL.md"):
        Skill.load(tmp_path)


def test_load_from_zip_extracts_and_classifies(tmp_path):
    zip_path = tmp_path / "clean.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for src in CLEAN_SKILL.rglob("*"):
            if src.is_file():
                zf.write(src, arcname=str(src.relative_to(CLEAN_SKILL.parent)))

    with Skill.load(zip_path) as skill:
        assert skill.metadata["name"] == "clean-skill"
        names = {f.relative_path.as_posix() for f in skill.files}
        assert {"SKILL.md", "helper.py", "config.json"} <= names
        tempdir_path = skill.root

    # Tempdir is cleaned up after the context manager exits.
    assert not tempdir_path.exists()


def test_load_from_skill_archive_extracts_and_classifies(tmp_path):
    """A .skill file is just a zip with a different extension — must work too."""
    skill_path = tmp_path / "clean.skill"
    with zipfile.ZipFile(skill_path, "w") as zf:
        for src in CLEAN_SKILL.rglob("*"):
            if src.is_file():
                zf.write(src, arcname=str(src.relative_to(CLEAN_SKILL)))

    with Skill.load(skill_path) as skill:
        assert skill.metadata["name"] == "clean-skill"
        names = {f.relative_path.as_posix() for f in skill.files}
        assert {"SKILL.md", "helper.py", "config.json"} <= names


def test_load_from_skill_with_nested_root_folder(tmp_path):
    """A .skill that wraps its files in a single root folder is unwrapped."""
    skill_path = tmp_path / "wrapped.skill"
    with zipfile.ZipFile(skill_path, "w") as zf:
        zf.writestr(
            "my-skill/SKILL.md",
            "---\nname: wrapped\ndescription: nested root\n---\n# wrapped\n",
        )
        zf.writestr("my-skill/helper.py", "x = 1\n")

    with Skill.load(skill_path) as skill:
        assert skill.metadata["name"] == "wrapped"
        # The root should have descended into my-skill/, so files are relative
        # to that directory.
        names = {f.relative_path.as_posix() for f in skill.files}
        assert "SKILL.md" in names
        assert "helper.py" in names


def test_load_detects_zip_by_magic_bytes_regardless_of_extension(tmp_path):
    """A zip archive without a known extension is still accepted."""
    archive = tmp_path / "no-extension"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("SKILL.md", "---\nname: x\ndescription: y\n---\n# x\n")

    with Skill.load(archive) as skill:
        assert skill.metadata["name"] == "x"


def test_load_rejects_corrupt_skill_file(tmp_path):
    """A .skill that is not a real zip must produce a clear error."""
    bogus = tmp_path / "broken.skill"
    bogus.write_bytes(b"this is definitely not a zip archive\n")
    with pytest.raises(ValueError, match=r"\.zip/\.skill"):
        Skill.load(bogus)


def test_load_from_zip_rejects_path_traversal(tmp_path):
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../escaped.txt", "pwned")
    with pytest.raises(ValueError, match="traversal"):
        Skill.load(zip_path)


def test_load_from_zip_rejects_absolute_path(tmp_path):
    zip_path = tmp_path / "evil-abs.zip"
    # zipfile normalizes leading slashes, so we craft the entry manually.
    with zipfile.ZipFile(zip_path, "w") as zf:
        info = zipfile.ZipInfo(filename="/etc/passwd")
        zf.writestr(info, "pwned")
    with pytest.raises(ValueError, match="absolute"):
        Skill.load(zip_path)


def test_load_from_zip_rejects_zip_bomb_compression_ratio(tmp_path):
    """A small archive that explodes to a huge file (ratio > 100x) is rejected."""
    zip_path = tmp_path / "bomb.zip"
    # 2 MB of zeros compresses down to a few KB → ratio well over 100x.
    payload = b"\x00" * (2 * 1024 * 1024)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("SKILL.md", "---\nname: x\ndescription: y\n---\n# x\n")
        zf.writestr("bomb.bin", payload)
    with pytest.raises(ValueError, match="compression ratio"):
        Skill.load(zip_path)


def test_parse_frontmatter_without_frontmatter():
    body = "# Just markdown\n\nNo frontmatter here.\n"
    metadata, parsed_body = _parse_frontmatter(body)
    assert metadata == {}
    assert parsed_body == body


def test_parse_frontmatter_with_malformed_yaml():
    text = "---\nname: ok\n  bad: : :\n---\nbody\n"
    metadata, body = _parse_frontmatter(text)
    assert metadata == {}
    assert body == "body\n"


def test_parse_frontmatter_with_unclosed_block():
    text = "---\nname: ok\nbody without closing fence\n"
    metadata, body = _parse_frontmatter(text)
    assert metadata == {}
    assert body == text


def test_skill_files_by_kind_helper():
    skill = Skill.load(CLEAN_SKILL)
    code = skill.files_by_kind(FileKind.CODE)
    assert len(code) == 1
    assert code[0].relative_path.as_posix() == "helper.py"
