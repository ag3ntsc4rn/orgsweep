"""Render findings as a terminal table, Markdown, JSON or JSON Lines."""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, TextIO

from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__
from .models import Finding, Gap, Severity

# Strings in findings come from the organization being swept: repository descriptions, runner
# names, webhook URLs. An attacker controls some of them, so strip control characters (terminal
# escape sequences) before display and never interpret them as Rich markup.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")

STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def clean(value: Any) -> str:
    return _CONTROL.sub("�", str(value))


@dataclass
class Report:
    org: str
    since: str | None
    generated_at: str
    findings: list[Finding]
    gaps: list[Gap] = field(default_factory=list)
    baseline: str | None = None

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.rule, f.target))

    def counts(self) -> dict[str, int]:
        c = Counter(f.severity.label for f in self.findings)
        return {s.label: c.get(s.label, 0) for s in sorted(Severity, reverse=True)}

    def to_json(self) -> dict[str, Any]:
        return {
            "tool": "orgsweep",
            "tool_version": __version__,
            "org": self.org,
            "since": self.since,
            "baseline": self.baseline,
            "generated_at": self.generated_at,
            "summary": self.counts(),
            "findings": [f.to_json() for f in self.sorted_findings()],
            "gaps": [
                {"what": g.what, "scope": g.scope, "status": g.status, "hint": g.hint}
                for g in self.gaps
            ],
        }


def render(report: Report, fmt: str, out: TextIO, *, color: bool | None = None) -> None:
    if fmt == "json":
        json.dump(report.to_json(), out, indent=2, default=str)
        out.write("\n")
    elif fmt == "jsonl":
        for f in report.sorted_findings():
            line = {"org": report.org, "generated_at": report.generated_at, **f.to_json()}
            out.write(json.dumps(line, default=str) + "\n")
    elif fmt == "markdown":
        out.write(markdown(report))
    else:
        _table(report, out, color)


def _table(report: Report, out: TextIO, color: bool | None) -> None:
    console = Console(file=out, highlight=False, force_terminal=color, no_color=color is False)
    window = f" · since {report.since}" if report.since else ""
    base = f" · baseline {report.baseline}" if report.baseline else ""
    console.print(Text(f"orgsweep {__version__} · {clean(report.org)}{window}{base}", style="bold"))
    findings = report.sorted_findings()
    if findings:
        table = Table(show_lines=False, expand=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Where", overflow="fold", ratio=2)
        table.add_column("Finding", overflow="fold", ratio=5)
        for f in findings:
            body = Text()
            body.append(clean(f.title), style="bold")
            body.append(f"  [{f.rule}]", style="dim")
            if f.detail:
                body.append("\n" + clean(f.detail))
            table.add_row(
                Text(f.severity.label, style=STYLES[f.severity]),
                Text(clean(f.target)),
                body,
            )
        console.print(table)
    else:
        console.print(Text("No findings.", style="green"))
    summary = ", ".join(f"{n} {s}" for s, n in report.counts().items() if n)
    console.print(Text(f"Summary: {summary or 'nothing found'}"))
    if report.gaps:
        console.print(
            Text(
                f"\nNot checked ({len(report.gaps)}): orgsweep couldn't read these, so the result above doesn't cover them.",
                style="bold yellow",
            )
        )
        for (what, hint), scopes in _group_gaps(report.gaps).items():
            where = scopes[0] if len(scopes) == 1 else f"{len(scopes)} repos"
            console.print(Text(f"  • {what} ({clean(where)}): {clean(hint)}"))


def _group_gaps(gaps: list[Gap]) -> dict[tuple[str, str], list[str]]:
    grouped: dict[tuple[str, str], list[str]] = {}
    for g in gaps:
        grouped.setdefault((g.what, g.hint), []).append(g.scope)
    return grouped


def _md(value: Any) -> str:
    return clean(value).replace("|", "\\|").replace("\n", " ")


def markdown(report: Report) -> str:
    lines = [f"# orgsweep report: {_md(report.org)}", ""]
    meta = [f"Generated {report.generated_at} by orgsweep {__version__}"]
    if report.since:
        meta.append(f"review window since {report.since}")
    if report.baseline:
        meta.append(f"compared with baseline {report.baseline}")
    lines += ["; ".join(meta) + ".", ""]
    summary = ", ".join(f"{n} {s}" for s, n in report.counts().items() if n)
    lines += [f"**Summary:** {summary or 'no findings'}", ""]
    if report.findings:
        lines += ["| Severity | Where | Finding | Rule |", "|---|---|---|---|"]
        for f in report.sorted_findings():
            finding = f"**{_md(f.title)}**"
            if f.detail:
                finding += f"<br>{_md(f.detail)}"
            if f.reference:
                finding += f" ([ref]({_md(f.reference)}))"
            lines.append(f"| {f.severity.label} | {_md(f.target)} | {finding} | `{f.rule}` |")
        lines.append("")
    if report.gaps:
        lines += [
            "## Not checked",
            "",
            "orgsweep couldn't read these, so the findings above don't cover them.",
            "",
        ]
        for (what, hint), scopes in _group_gaps(report.gaps).items():
            where = scopes[0] if len(scopes) == 1 else f"{len(scopes)} repos"
            lines.append(f"- **{_md(what)}** ({_md(where)}): {_md(hint)}")
        lines.append("")
    return "\n".join(lines)
