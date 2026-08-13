from __future__ import annotations

import os
from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console

from skillscan.presenter import render_human
from skillscan.report import Verdict, render_json, render_text
from skillscan.scan import LayerNotImplementedError, scan_skills

app = typer.Typer(
    name="skillscan",
    help="Security analyzer for AI assistant skills.",
    no_args_is_help=True,
    add_completion=False,
)


class OutputFormat(StrEnum):
    HUMAN = "human"
    TECHNICAL = "technical"
    JSON = "json"
    # Legacy alias kept for back-compat with v0.1 callers / scripts. Routes
    # to the technical view, which is the old default.
    TEXT = "text"


_EXIT_FOR_VERDICT: dict[Verdict, int] = {
    Verdict.CLEAN: 0,
    Verdict.REVIEW: 0,
    Verdict.HIGH_RISK: 1,
}


@app.command()
def scan(
    path: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=True,
        readable=True,
        resolve_path=True,
        help="Path to the skill directory or .zip/.skill archive to analyze.",
    ),
    fmt: OutputFormat = typer.Option(
        OutputFormat.HUMAN,
        "--format",
        "-f",
        help=(
            "Output format. 'human' (default) shows a plain-language breakdown "
            "of what the skill does; 'technical' shows the engine output with "
            "rule IDs and severities; 'json' is the machine-readable schema."
        ),
        case_sensitive=False,
    ),
    no_llm: bool = typer.Option(
        False,
        "--no-llm",
        help="Skip Layer 5 (LLM semantic review) even if ANTHROPIC_API_KEY is set.",
    ),
    no_osv: bool = typer.Option(
        False,
        "--no-osv",
        help="Skip the OSV.dev CVE lookup in Layer 3. Typosquat checks still run.",
    ),
    enable_sandbox: bool = typer.Option(
        False,
        "--enable-sandbox",
        help="Enable Layer 4 dynamic sandbox (not yet implemented; will exit).",
    ),
) -> None:
    """Analyze a skill (or a container of skills) across every available layer.

    Accepts a single skill directory, a `.zip` / `.skill` archive, or a folder
    / archive containing several sibling skills — each detected skill is
    reported separately.

    Example: skillscan scan ./my-skill/
    """
    try:
        report = scan_skills(
            path,
            enable_llm=not no_llm,
            enable_osv=not no_osv,
            enable_sandbox=enable_sandbox,
        )
    except LayerNotImplementedError as e:
        typer.secho(f"error: {e}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=2) from e
    except FileNotFoundError as e:
        typer.secho(f"error: {e}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=2) from e
    except ValueError as e:
        typer.secho(f"error: {e}", err=True, fg=typer.colors.RED)
        raise typer.Exit(code=2) from e

    if fmt is OutputFormat.JSON:
        typer.echo(render_json(report))
    elif fmt in (OutputFormat.TECHNICAL, OutputFormat.TEXT):
        render_text(report, console=Console())
    else:
        render_human(report, console=Console())

    # Layer 5 (LLM semantic review) is opt-in via env var; surface a
    # one-line tip on stderr when it would have run but couldn't.
    if not no_llm and not os.environ.get("ANTHROPIC_API_KEY"):
        typer.secho(
            "note: ANTHROPIC_API_KEY not set — Layer 5 (LLM semantic review) skipped.",
            err=True,
            fg=typer.colors.YELLOW,
        )

    raise typer.Exit(code=_EXIT_FOR_VERDICT[report.overall_verdict()])


@app.command()
def serve(
    port: int = typer.Option(8765, "--port", "-p", help="Port to listen on."),
    no_browser: bool = typer.Option(
        False,
        "--no-browser",
        help="Don't open the browser automatically.",
    ),
) -> None:
    """Start a local web UI for SkillScan (binds 127.0.0.1 only)."""
    try:
        import uvicorn
    except ImportError as e:
        typer.secho(
            "error: web UI dependencies missing. Install with: pip install 'skillscan[web]'",
            err=True,
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=2) from e

    from skillscan.web.app import create_app

    host = "127.0.0.1"
    url = f"http://{host}:{port}/"
    typer.secho(
        f"SkillScan UI: {url}  (local only — press Ctrl-C to stop)",
        fg=typer.colors.GREEN,
    )

    if not no_browser:
        import threading
        import webbrowser

        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


@app.command()
def version() -> None:
    """Print the SkillScan version."""
    from skillscan import __version__

    typer.echo(__version__)


if __name__ == "__main__":
    app()
