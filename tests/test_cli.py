import io
import json
from pathlib import Path

import pytest
from conftest import FakeApi, compromised_routes
from typer.testing import CliRunner

from orgsweep import cli
from orgsweep.models import Finding, Severity
from orgsweep.report import Report, markdown, render

runner = CliRunner()


@pytest.fixture(autouse=True)
def fake_client(monkeypatch: pytest.MonkeyPatch) -> FakeApi:
    api = FakeApi(compromised_routes())
    monkeypatch.setattr(cli, "make_client", lambda token, url: api)
    return api


def test_sweep_json_and_exit_code() -> None:
    result = runner.invoke(cli.app, ["sweep", "acme", "-f", "json", "--no-activity"])
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["org"] == "acme"
    assert data["summary"]["critical"] >= 3
    assert data["findings"][0]["severity"] == "critical"
    assert any(g["what"] == "audit log" for g in data["gaps"])


def test_sweep_fail_on_none_exits_zero() -> None:
    result = runner.invoke(
        cli.app, ["sweep", "acme", "--fail-on", "none", "--no-audit-log", "--no-activity"]
    )
    assert result.exit_code == 0, result.output
    assert "SHA1HULUD" in result.stdout
    assert "Not checked" in result.stdout


def test_snapshot_then_diff_and_baseline(tmp_path: Path, fake_client: FakeApi) -> None:
    base = tmp_path / "base.json"
    assert runner.invoke(cli.app, ["snapshot", "acme", "-o", str(base)]).exit_code == 0
    # Something new appears: a deploy key on acme/site.
    fake_client.routes["/repos/acme/site/keys"] = [
        {"id": 99, "title": "x", "read_only": True, "created_at": "2020-01-01T00:00:00Z"}
    ]
    cur = tmp_path / "cur.json"
    assert runner.invoke(cli.app, ["snapshot", "acme", "-o", str(cur)]).exit_code == 0

    result = runner.invoke(cli.app, ["diff", str(base), str(cur), "-f", "jsonl"])
    assert result.exit_code == 1
    lines = [json.loads(line) for line in result.stdout.splitlines()]
    assert [line["rule"] for line in lines] == ["diff.added.deploy_key"]

    result = runner.invoke(
        cli.app,
        [
            "sweep",
            "acme",
            "--baseline",
            str(base),
            "--no-audit-log",
            "--no-activity",
            "-f",
            "json",
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0
    assert "diff.added.deploy_key" in {f["rule"] for f in json.loads(result.stdout)["findings"]}


def test_bad_since() -> None:
    result = runner.invoke(cli.app, ["sweep", "acme", "--since", "yesterday-ish"])
    assert result.exit_code == 2


@pytest.mark.parametrize("value", ["30d", "12h", "2w", "1y", "2026-11-01", "2026-11-01T10:00:00Z"])
def test_since_formats(value: str) -> None:
    assert cli._since(value).tzinfo is not None


def test_iocs_lists_sources() -> None:
    result = runner.invoke(cli.app, ["iocs"])
    assert result.exit_code == 0
    assert "source: https://" in result.stdout


def test_hostile_strings_are_neutralised() -> None:
    evil = Finding(
        "ioc.repo",
        Severity.HIGH,
        "Repo \x1b]8;;https://evil.invalid\x07click\x1b]8;;\x07 [bold]x[/bold]",
        "acme/a|b",
        "line1\nline2",
    )
    report = Report("acme", None, "now", [evil])
    out = io.StringIO()
    render(report, "table", out, color=False)
    text = out.getvalue()
    assert "\x1b" not in text and "\x07" not in text
    assert "[bold]x[/bold]" in text  # shown literally, not interpreted as markup
    md = markdown(report)
    assert "acme/a\\|b" in md and "\x1b" not in md
