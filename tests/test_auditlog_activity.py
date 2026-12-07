from datetime import timedelta

from conftest import FakeApi

from orgsweep.activity import workflow_pushes
from orgsweep.auditlog import HUNTS, run_hunts
from orgsweep.github import Denied
from orgsweep.models import Item, Severity, now_utc

SINCE = now_utc() - timedelta(days=30)
RECENT_MS = int((now_utc() - timedelta(days=1)).timestamp() * 1000)
OLD_MS = int((now_utc() - timedelta(days=90)).timestamp() * 1000)


def test_hunts_turn_events_into_findings() -> None:
    api = FakeApi(
        {
            "/orgs/acme/audit-log?action:repo.register_self_hosted_runner": [
                {
                    "action": "repo.register_self_hosted_runner",
                    "actor": "mallory",
                    "repo": "acme/app",
                    "@timestamp": RECENT_MS,
                },
                {
                    "action": "repo.register_self_hosted_runner",
                    "actor": "old",
                    "repo": "acme/app",
                    "@timestamp": OLD_MS,
                },
            ],
            "/orgs/acme/audit-log?action:repo.access": [
                {
                    "action": "repo.access",
                    "actor": "mallory",
                    "repo": "acme/secret-sauce",
                    "visibility": "public",
                    "@timestamp": RECENT_MS,
                },
            ],
        }
    )
    # Routes not listed return 404; for the audit log that means "unavailable", so give every
    # other hunt an empty result.
    for hunt in HUNTS:
        api.routes.setdefault(f"/orgs/acme/audit-log?action:{hunt.action}", [])
    findings, gaps = run_hunts(api, "acme", SINCE)
    assert gaps == []
    rules = sorted(f.rule for f in findings)
    assert rules == ["audit.repo.access", "audit.repo.register_self_hosted_runner"]
    vis = next(f for f in findings if f.rule == "audit.repo.access")
    assert vis.severity is Severity.HIGH
    assert vis.evidence["visibility"] == "public"
    assert vis.target == "acme/secret-sauce"
    phrases = [p["phrase"] for _, p in api.calls if p]
    assert all(f"created:>={SINCE.date().isoformat()}" in p for p in phrases)


def test_audit_log_unavailable_is_one_gap() -> None:
    api = FakeApi({})
    findings, gaps = run_hunts(api, "acme", SINCE)
    assert findings == []
    assert len(gaps) == 1 and "Enterprise Cloud" in gaps[0].hint
    assert len(api.calls) == 1


REPO = Item("repo", "acme/app", "org", {"default_branch": "main"})


def test_workflow_push_found_by_push_time() -> None:
    recent = (now_utc() - timedelta(days=1)).isoformat()
    old = (now_utc() - timedelta(days=60)).isoformat()
    api = FakeApi(
        {
            "/repos/acme/app/activity": [
                {
                    "activity_type": "force_push",
                    "before": "a" * 40,
                    "after": "b" * 40,
                    "timestamp": recent,
                    "actor": {"login": "mallory"},
                },
                {
                    "activity_type": "push",
                    "before": "c" * 40,
                    "after": "d" * 40,
                    "timestamp": recent,
                    "actor": {"login": "dev"},
                },
                {
                    "activity_type": "push",
                    "before": "e" * 40,
                    "after": "f" * 40,
                    "timestamp": old,
                    "actor": {"login": "old"},
                },
                {
                    "activity_type": "branch_creation",
                    "before": "0" * 40,
                    "after": "g" * 40,
                    "timestamp": recent,
                },
            ],
            f"/repos/acme/app/compare/{'a' * 40}...{'b' * 40}": {
                "files": [{"filename": ".github/workflows/x.yml"}]
            },
            f"/repos/acme/app/compare/{'c' * 40}...{'d' * 40}": {
                "files": [{"filename": "README.md"}]
            },
        }
    )
    findings, gaps = workflow_pushes(api, [REPO], SINCE)
    assert gaps == []
    (f,) = findings
    assert f.severity is Severity.HIGH
    assert f.evidence["actor"] == "mallory"
    assert f.evidence["files"] == [".github/workflows/x.yml"]
    compared = [p for p, _ in api.calls if "/compare/" in p]
    assert len(compared) == 2  # old push and branch creation skipped


def test_activity_denied_is_gap_but_empty_repo_is_not() -> None:
    findings, gaps = workflow_pushes(
        FakeApi({"/repos/acme/app/activity": Denied(403, "x")}), [REPO], SINCE
    )
    assert findings == [] and len(gaps) == 1
    findings, gaps = workflow_pushes(
        FakeApi({"/repos/acme/app/activity": Denied(409, "empty")}), [REPO], SINCE
    )
    assert findings == [] and gaps == []
