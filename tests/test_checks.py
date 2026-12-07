from datetime import timedelta

from conftest import FakeApi, compromised_routes, repo

from orgsweep.checks import _catcher, campaigns, run_checks
from orgsweep.inventory import Options, collect
from orgsweep.models import Severity, now_utc

SINCE = now_utc() - timedelta(days=30)


def findings_by_rule(api: FakeApi) -> dict[str, list]:
    snap = collect(api, "acme", Options(workers=1))
    out: dict[str, list] = {}
    for f in run_checks(snap, SINCE):
        out.setdefault(f.rule, []).append(f)
    return out


def test_compromised_org_findings(api: FakeApi) -> None:
    rules = findings_by_rule(api)

    (runner,) = rules["ioc.runner-name"]
    assert runner.severity is Severity.CRITICAL
    assert runner.evidence["name"] == "SHA1HULUD"

    (public_runner,) = rules["runner.public-repo"]
    assert public_runner.target == "acme/site"

    (ioc_repo,) = rules["ioc.repo"]
    assert ioc_repo.target == "acme/s1ngularity-repository-0"
    assert "repo.new-public" not in rules  # the IOC finding replaces the generic one

    (backdoor,) = rules["workflow.discussion-runner-backdoor"]
    assert backdoor.severity is Severity.CRITICAL
    assert backdoor.evidence["self_hosted_jobs"] == ["process"]

    (formatter,) = rules["ioc.workflow-file"]
    assert formatter.evidence["path"].endswith("formatter_123.yml")
    assert formatter.severity is Severity.CRITICAL  # name match plus toJSON(secrets)

    (dump,) = rules["workflow.secrets-dump"]
    assert dump.target == "acme/site"

    (key,) = rules["deploy-key.write"]
    assert key.severity is Severity.HIGH
    assert key.evidence["added_by"] == "mallory"

    hosts = sorted(f.title for f in rules["webhook.exfil-host"])
    assert hosts == [
        "Webhook sends events to a bare IP address",
        "Webhook sends events to webhook.site",
    ]
    assert len(rules["webhook.insecure-ssl"]) == 1

    (app,) = rules["app.recent"]
    assert app.evidence["app"] == "new-helper"

    (collab,) = rules["collaborator.outside-admin"]
    assert collab.evidence["login"] == "contractor"

    (secret,) = rules["secret.changed-recently"]
    assert secret.severity is Severity.LOW


def test_clean_workflow_has_no_findings(api: FakeApi) -> None:
    rules = findings_by_rule(api)
    paths = [f.evidence.get("path", "") for fs in rules.values() for f in fs]
    assert not any(p.endswith("ci.yml") for p in paths)


def test_clean_org_has_no_findings() -> None:
    routes = {
        "/orgs/acme/repos": [repo("app")],
        "/repos/acme/app/keys": [
            {"id": 1, "title": "ro", "read_only": True, "created_at": "2020-01-01T00:00:00Z"}
        ],
    }
    snap = collect(FakeApi(routes), "acme", Options(workers=1))
    assert run_checks(snap, SINCE) == []


def test_no_window_means_no_recency_findings() -> None:
    snap = collect(FakeApi(compromised_routes()), "acme", Options(workers=1))
    rules = {f.rule for f in run_checks(snap, None)}
    assert "app.recent" not in rules
    assert "secret.changed-recently" not in rules
    assert "deploy-key.write" in rules  # not time-based


def test_shai_hulud_description_matches() -> None:
    routes = {
        "/orgs/acme/repos": [
            repo("random123", visibility="public", description="Sha1-Hulud: The Second Coming.")
        ]
    }
    snap = collect(FakeApi(routes), "acme", Options(workers=1))
    assert [f.rule for f in run_checks(snap, SINCE)] == ["ioc.repo"]


def test_runner_group_counts_as_self_hosted() -> None:
    wf = "on:\n  discussion:\njobs:\n  a:\n    runs-on:\n      group: mine\n    steps: []\n"
    routes = {
        "/orgs/acme/repos": [repo("app")],
        "/repos/acme/app/contents/.github/workflows": [
            {"type": "file", "path": ".github/workflows/d.yml", "sha": "x"}
        ],
        "/repos/acme/app/git/blobs/x": __import__("conftest").b64(wf),
    }
    snap = collect(FakeApi(routes), "acme", Options(workers=1))
    assert [f.rule for f in run_checks(snap, SINCE)] == ["workflow.discussion-runner-backdoor"]


def test_malformed_workflow_does_not_crash() -> None:
    routes = {
        "/orgs/acme/repos": [repo("app")],
        "/repos/acme/app/contents/.github/workflows": [
            {"type": "file", "path": ".github/workflows/bad.yml", "sha": "x"}
        ],
        "/repos/acme/app/git/blobs/x": __import__("conftest").b64("on: [unclosed\n\t- :"),
    }
    snap = collect(FakeApi(routes), "acme", Options(workers=1))
    assert run_checks(snap, SINCE) == []


def test_catcher_hosts() -> None:
    assert _catcher("https://x.oast.fun/a") == "oast.fun"
    assert _catcher("https://abc.ngrok-free.app/") == "ngrok-free.app"
    assert _catcher("https://[2001:db8::1]/") == "a bare IP address"
    assert _catcher("https://hooks.example.invalid/") is None
    assert _catcher("https://notwebhook.site.example.invalid/") is None


def test_every_campaign_has_sources() -> None:
    for c in campaigns():
        assert c.references and all(r.startswith("https://") for r in c.references)
