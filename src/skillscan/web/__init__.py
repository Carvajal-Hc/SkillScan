"""Local-only web UI for SkillScan.

Exposes a FastAPI app that serves a single HTML page and an upload endpoint
that calls :func:`skillscan.scan.scan_skill` — the same entry point the CLI
uses. The app is intended to bind to 127.0.0.1 only; nothing in this module
makes the server publicly reachable.
"""

from skillscan.web.app import create_app

__all__ = ["create_app"]
