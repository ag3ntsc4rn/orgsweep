"""Command-line interface."""

from __future__ import annotations

import json
import re
import sys
from contextlib import nullcontext
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, TextIO

import typer

from . import __version__
from .activity import workflow_pushes
from .auditlog import run_hunts
from .checks import campaigns, run_checks
from .diff import diff
from .github import Api, Client, GitHubError, resolve_token
from .inventory import Options, collect
from .models import Finding, Severity, Snapshot, now_utc, parse_time
from .report import Report, render

app = typer.Typer(
    help="Check a GitHub organization for what an attacker left behind. Read-only: orgsweep never changes anything.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)

FORMATS = ("table", "markdown", "json", "jsonl")


def make_client(token: str | None, api_url: str) -> Api:
    """Overridden in tests."""
    return Client(resolve_token(token), api_url)


def _since(value: str) -> datetime:
    m = re.fullmatch(r"(\d+)([hdwy])", value.strip())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        hours = {"h": 1, "d": 24, "w": 24 * 7, "y": 24 * 365}[unit] * n
        return now_utc() - timedelta(hours=hours)
    parsed = parse_time(value if "T" in value else f"{value}T00:00:00+00:00")
    if parsed is None:
        raise typer.BadParameter(
            "use a duration like 30d, 12h, 2w or 1y, or a date like 2026-11-01"
        )
    return parsed


def _severity(value: str) -> Severity:
    if value == "none":
        return Severity.CRITICAL + 1  # type: ignore[return-value]
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None


def _check_format(value: str) -> str:
    if value not in FORMATS:
        raise typer.BadParameter(f"choose from {', '.join(FORMATS)}")
    return value


def _out(path: Path | None) -> Any:
    return path.open("w", encoding="utf-8") if path else nullcontext(sys.stdout)


def _load(path: Path) -> Snapshot:
    try:
        return Snapshot.from_json(json.loads(path.read_text("utf-8")))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise typer.BadParameter(f"{path}: {exc}") from None


def _finish(report: Report, fmt: str, output: Path | None, fail_on: Severity) -> None:
    with _out(output) as out:
        render(report, fmt, out, color=None if output is None else False)
    if any(f.severity >= fail_on for f in report.findings):
        raise typer.Exit(1)


Org = Annotated[str, typer.Argument(help="Organization login, e.g. my-company.")]
Token = Annotated[
    str | None,
    typer.Option(
        help="GitHub token. Default: GITHUB_TOKEN, GH_TOKEN, then `gh auth token`.",
        show_default=False,
    ),
]
ApiUrl = Annotated[str, typer.Option(help="API base URL, for GitHub Enterprise Server.")]
Repos = Annotated[
    list[str] | None,
    typer.Option("--repo", help="Only these repositories (repeatable). Default: all."),
]
Archived = Annotated[bool, typer.Option(help="Include archived repositories.")]
Forks = Annotated[bool, typer.Option(help="Include forks.")]
Workers = Annotated[int, typer.Option(min=1, max=32, help="Repositories read in parallel.")]
Format = Annotated[
    str,
    typer.Option("--format", "-f", callback=_check_format, help=f"One of {', '.join(FORMATS)}."),
]
Output = Annotated[Path | None, typer.Option("--output", "-o", help="Write the report to a file.")]
FailOn = Annotated[
    str,
    typer.Option(
        help="Exit 1 if a finding is at least this severe (critical, high, medium, low, info, none)."
    ),
]


@app.command()
def sweep(
    org: Org,
    since: Annotated[
        str, typer.Option(help="Review window: 30d, 12h, 2w, 1y, or a date (2026-11-01).")
    ] = "30d",
    baseline: Annotated[
        Path | None,
        typer.Option(help="Snapshot from a known-good time; report everything that changed."),
    ] = None,
    save: Annotated[
        Path | None, typer.Option(help="Also save this sweep's inventory as a snapshot.")
    ] = None,
    repo: Repos = None,
    include_archived: Archived = False,
    include_forks: Forks = False,
    audit_log: Annotated[
        bool, typer.Option(help="Search the org audit log (Enterprise Cloud only).")
    ] = True,
    activity: Annotated[
        bool, typer.Option(help="Find workflow changes by push time (one API call per push).")
    ] = True,
    fmt: Format = "table",
    output: Output = None,
    fail_on: FailOn = "high",
    token: Token = None,
    api_url: ApiUrl = "https://api.github.com",
    workers: Workers = 8,
) -> None:
    """Inventory an org, run the checks and audit-log hunts, and report what looks wrong."""
    window = _since(since)
    threshold = _severity(fail_on)
    base = _load(baseline) if baseline else None
    try:
        api = make_client(token, api_url)
        snap = collect(api, org, Options(repo or [], include_archived, include_forks, workers))
        findings: list[Finding] = run_checks(snap, window)
        gaps = list(snap.gaps)
        if audit_log:
            found, missing = run_hunts(api, org, window)
            findings += found
            gaps += missing
        if activity:
            found, missing = workflow_pushes(api, snap.by_kind("repo"), window)
            findings += found
            gaps += missing
    except GitHubError as exc:
        typer.echo(f"orgsweep: {exc}", err=True)
        raise typer.Exit(2) from None
    if base:
        try:
            findings += diff(base, snap)
        except ValueError as exc:
            raise typer.BadParameter(str(exc)) from None
    if save:
        save.write_text(json.dumps(snap.to_json(), indent=2) + "\n", encoding="utf-8")
    report = Report(
        org=org,
        since=window.isoformat(timespec="seconds"),
        generated_at=now_utc().isoformat(timespec="seconds"),
        findings=findings,
        gaps=gaps,
        baseline=base.taken_at if base else None,
    )
    _finish(report, fmt, output, threshold)


@app.command()
def snapshot(
    org: Org,
    output: Annotated[Path, typer.Option("--output", "-o", help="Snapshot file to write.")],
    repo: Repos = None,
    include_archived: Archived = False,
    include_forks: Forks = False,
    token: Token = None,
    api_url: ApiUrl = "https://api.github.com",
    workers: Workers = 8,
) -> None:
    """Save the org's current inventory as a known-good baseline for later sweeps."""
    try:
        snap = collect(
            make_client(token, api_url),
            org,
            Options(repo or [], include_archived, include_forks, workers),
        )
    except GitHubError as exc:
        typer.echo(f"orgsweep: {exc}", err=True)
        raise typer.Exit(2) from None
    output.write_text(json.dumps(snap.to_json(), indent=2) + "\n", encoding="utf-8")
    typer.echo(f"Saved {len(snap.items)} items to {output}", err=True)
    if snap.gaps:
        typer.echo(
            f"{len(snap.gaps)} endpoints couldn't be read; `orgsweep sweep` lists them.", err=True
        )


@app.command("diff")
def diff_cmd(
    baseline: Annotated[Path, typer.Argument(help="Older, known-good snapshot.")],
    current: Annotated[Path, typer.Argument(help="Newer snapshot.")],
    fmt: Format = "table",
    output: Output = None,
    fail_on: FailOn = "high",
) -> None:
    """Compare two snapshots offline."""
    base, cur = _load(baseline), _load(current)
    try:
        findings = diff(base, cur)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    report = Report(
        org=cur.org,
        since=None,
        generated_at=now_utc().isoformat(timespec="seconds"),
        findings=findings,
        gaps=cur.gaps,
        baseline=base.taken_at,
    )
    _finish(report, fmt, output, _severity(fail_on))


@app.command()
def iocs() -> None:
    """List the campaign indicators orgsweep checks for, with sources."""
    out: TextIO = sys.stdout
    for c in campaigns():
        out.write(f"{c.name}  [{c.id}]\n")
        for label, pats in (
            ("repo names", c.repo_names),
            ("repo descriptions", c.repo_descriptions),
            ("workflow files", c.workflow_files),
            ("runner names", c.runner_names),
        ):
            if pats:
                out.write(f"  {label}: {', '.join(p.pattern for p in pats)}\n")
        for ref in c.references:
            out.write(f"  source: {ref}\n")
        out.write("\n")


def _version(value: bool) -> None:
    if value:
        typer.echo(f"orgsweep {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option("--version", callback=_version, is_eager=True, help="Show the version."),
    ] = None,
) -> None:
    pass
