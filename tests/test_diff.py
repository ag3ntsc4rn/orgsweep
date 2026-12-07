import pytest

from orgsweep.diff import diff
from orgsweep.models import Gap, Item, Severity, Snapshot


def snap(items: list[Item], gaps: list[Gap] | None = None, org: str = "acme") -> Snapshot:
    return Snapshot(
        org=org,
        taken_at="2026-11-01T00:00:00+00:00",
        tool_version="t",
        items=items,
        gaps=gaps or [],
    )


BASE = [
    Item("repo", "acme/app", "org", {"name": "acme/app", "visibility": "private"}),
    Item("ruleset", "30", "org", {"name": "protect-main", "enforcement": "active"}),
    Item("runner", "1", "acme/app", {"name": "build-01"}),
    Item("webhook", "10", "org", {"url": "https://ci.example.invalid/hook"}),
]


def test_no_changes() -> None:
    assert diff(snap(BASE), snap(list(BASE))) == []


def test_added_removed_changed() -> None:
    current = [
        Item("repo", "acme/app", "org", {"name": "acme/app", "visibility": "public"}),
        Item("runner", "1", "acme/app", {"name": "build-01"}),
        Item("runner", "2", "acme/app", {"name": "SHA1HULUD"}),
        Item("webhook", "10", "org", {"url": "https://webhook.site/x"}),
    ]
    found = {f.rule: f for f in diff(snap(BASE), snap(current))}
    assert found["diff.added.runner"].severity is Severity.HIGH
    assert "SHA1HULUD" in found["diff.added.runner"].title
    assert found["diff.removed.ruleset"].severity is Severity.HIGH
    assert found["diff.changed.repo.visibility"].severity is Severity.HIGH
    assert found["diff.changed.webhook.url"].evidence["after"] == "https://webhook.site/x"


def test_made_private_is_low() -> None:
    base = [Item("repo", "acme/app", "org", {"visibility": "public"})]
    cur = [Item("repo", "acme/app", "org", {"visibility": "private"})]
    (f,) = diff(snap(base), snap(cur))
    assert f.severity is Severity.LOW


def test_unreadable_is_not_removed() -> None:
    current = [i for i in BASE if i.kind != "runner"]
    gaps = [Gap("repo runners", "acme/app", 403, "needs repo admin")]
    assert [f.rule for f in diff(snap(BASE), snap(current, gaps))] == []


def test_org_mismatch() -> None:
    with pytest.raises(ValueError, match="baseline is for"):
        diff(snap(BASE), snap(BASE, org="other"))
