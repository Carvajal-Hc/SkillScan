"""FastAPI application that orchestrates uploads → unified scan → JSON report.

This module never executes uploaded code. It only:
  1. Copies the upload into a temporary directory.
  2. Calls :func:`skillscan.scan.scan_skill`, which loads the skill and runs
     the analyzer pipeline (no execution).
  3. Returns the report as JSON.
  4. Cleans the temporary directory.

Path-traversal in user-supplied filenames is rejected before any write.
"""

from __future__ import annotations

import contextlib
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response

from skillscan import __version__
from skillscan.presenter import build_human_report, human_report_to_dict
from skillscan.report import Report
from skillscan.scan import scan_skills

INDEX_PATH = Path(__file__).parent / "index.html"

MAX_FILES = 2000
MAX_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB
CHUNK = 64 * 1024


def create_app() -> FastAPI:
    app = FastAPI(
        title="SkillScan",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse(INDEX_PATH.read_text(encoding="utf-8"))

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/favicon.ico")
    async def favicon() -> Response:
        return Response(status_code=204)

    @app.post("/api/scan")
    async def scan(files: list[UploadFile] = File(...)) -> JSONResponse:
        if not files:
            raise HTTPException(status_code=400, detail="no files uploaded")
        if len(files) > MAX_FILES:
            raise HTTPException(
                status_code=400,
                detail=f"too many files (max {MAX_FILES})",
            )

        with tempfile.TemporaryDirectory(prefix="skillscan-web-") as td:
            tmp = Path(td)
            try:
                target = _materialize(files, tmp)
            except HTTPException:
                raise
            except OSError as e:
                raise HTTPException(status_code=400, detail=f"upload failed: {e}") from e

            try:
                report = scan_skills(target)
            except FileNotFoundError as e:
                raise HTTPException(status_code=400, detail=str(e)) from e
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e)) from e

            # Preserve the single-skill JSON shape when only one skill was
            # found — keeps existing API consumers working — and only switch
            # to the multi-report envelope when there's actually more than
            # one report to deliver. A `human` key with the v0.2
            # presentation-layer payload is added alongside the legacy
            # fields; existing consumers can ignore it.
            if not report.is_multi and report.reports:
                payload = report.reports[0].to_dict()
                payload["human"] = _human_payload(report.reports[0])
                return JSONResponse(payload)
            envelope = report.to_dict()
            for sub_payload, sub_report in zip(
                envelope["reports"], report.reports, strict=True
            ):
                sub_payload["human"] = _human_payload(sub_report)
            return JSONResponse(envelope)

    return app


def _human_payload(report: Report) -> dict:
    return human_report_to_dict(build_human_report(report))


def _materialize(files: list[UploadFile], dest_root: Path) -> Path:
    """Write uploads into `dest_root` and return the path to scan.

    A single archive upload (.zip or .skill) is written as-is and its path
    returned (the loader handles safe extraction and detects the format by
    magic bytes). Otherwise, files are written under `dest_root/skill/`
    preserving their relative paths, and the scan root is that directory
    (or its single top-level subdirectory, to match how browsers send
    `webkitdirectory` uploads).
    """
    if len(files) == 1 and _looks_like_archive(files[0].filename or ""):
        archive_path = dest_root / "upload.archive"
        _stream_to_disk(files[0], archive_path)
        return archive_path

    skill_dir = dest_root / "skill"
    skill_dir.mkdir()

    total = 0
    for upload in files:
        rel = _safe_relative_path(upload.filename or "")
        target = skill_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        total = _stream_to_disk(upload, target, running_total=total)

    return _descend_single_subdir(skill_dir)


def _looks_like_archive(filename: str) -> bool:
    """Whether a filename hints at a single-file archive upload.

    Only used to choose between the archive and folder code paths; the
    loader still validates the bytes (zip magic) before extracting.
    """
    lower = filename.lower()
    return lower.endswith(".zip") or lower.endswith(".skill")


def _safe_relative_path(name: str) -> Path:
    if not name:
        raise HTTPException(status_code=400, detail="empty filename in upload")
    normalized = name.replace("\\", "/").lstrip("/")
    if not normalized:
        raise HTTPException(status_code=400, detail=f"unsafe filename: {name!r}")
    rel = Path(normalized)
    if rel.is_absolute() or any(part in ("..", "") for part in rel.parts):
        raise HTTPException(status_code=400, detail=f"unsafe filename: {name!r}")
    return rel


def _stream_to_disk(
    upload: UploadFile,
    target: Path,
    running_total: int = 0,
) -> int:
    written = running_total
    with target.open("wb") as out:
        while True:
            chunk = upload.file.read(CHUNK)
            if not chunk:
                break
            written += len(chunk)
            if written > MAX_TOTAL_BYTES:
                raise HTTPException(
                    status_code=400,
                    detail=f"upload exceeds {MAX_TOTAL_BYTES} bytes",
                )
            out.write(chunk)
    # Reset for any future reads (defensive — UploadFile is one-shot here).
    with contextlib.suppress(OSError, ValueError):
        upload.file.seek(0)
    return written


def _descend_single_subdir(root: Path) -> Path:
    entries = [e for e in root.iterdir() if not e.name.startswith("__MACOSX")]
    dirs = [e for e in entries if e.is_dir()]
    files = [e for e in entries if e.is_file()]
    if len(dirs) == 1 and not files:
        return dirs[0]
    return root


app = create_app()
