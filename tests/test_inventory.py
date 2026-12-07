from conftest import FakeApi, compromised_routes

from orgsweep.inventory import Options, collect
from orgsweep.models import Snapshot


def test_inventory_kinds(api: FakeApi) -> None:
    snap = collect(api, "acme", Options(workers=1))
    kinds = {i.kind for i in snap.items}
    assert kinds >= {
        "runner",
        "webhook",
        "app",
        "org_admin",
        "outside_collaborator",
        "secret",
        "ruleset",
        "repo",
        "deploy_key",
        "repo_collaborator",
        "workflow",
    }
    assert "acme/app:.github/workflows/discussion.yaml" in snap.workflow_text


def test_archived_repos_skipped_by_default(api: FakeApi) -> None:
    snap = collect(api, "acme", Options(workers=1))
    names = {i.key for i in snap.by_kind("repo")}
    assert "acme/archived-thing" not in names
    snap = collect(api, "acme", Options(include_archived=True, workers=1))
    assert "acme/archived-thing" in {i.key for i in snap.by_kind("repo")}


def test_repo_filter_and_missing_repo(api: FakeApi) -> None:
    snap = collect(api, "acme", Options(repos=["acme/app", "ghost"], workers=1))
    assert {i.key for i in snap.by_kind("repo")} == {"acme/app"}
    assert any(g.scope == "acme/ghost" for g in snap.gaps)


def test_denied_endpoints_become_gaps(api: FakeApi) -> None:
    snap = collect(api, "acme", Options(workers=1))
    gaps = {(g.what, g.scope): g for g in snap.gaps}
    assert gaps[("repo webhooks", "acme/site")].status == 403
    assert "admin" in gaps[("repo webhooks", "acme/site")].hint
    # The fake API has no custom-roles route, so that's a gap too.
    assert ("custom repository roles", "org") in gaps


def test_missing_workflows_dir_is_not_a_gap() -> None:
    routes = compromised_routes()
    del routes["/repos/acme/site/contents/.github/workflows"]
    snap = collect(FakeApi(routes), "acme", Options(workers=1))
    assert not any(g.what == "workflows" for g in snap.gaps)


def test_parallel_matches_serial() -> None:
    serial = collect(FakeApi(compromised_routes()), "acme", Options(workers=1))
    parallel = collect(FakeApi(compromised_routes()), "acme", Options(workers=4))
    assert sorted(i.ident for i in serial.items) == sorted(i.ident for i in parallel.items)


def test_snapshot_round_trip_drops_workflow_text(api: FakeApi) -> None:
    snap = collect(api, "acme", Options(workers=1))
    data = snap.to_json()
    assert "workflow_text" not in data
    back = Snapshot.from_json(data)
    assert sorted(i.ident for i in back.items) == sorted(i.ident for i in snap.items)
    assert back.gaps == snap.gaps


def test_owners_only_listed_for_members() -> None:
    routes = compromised_routes()
    del routes["/user/memberships/orgs/acme"]
    snap = collect(FakeApi(routes), "acme", Options(workers=1))
    assert snap.by_kind("org_admin") == []
    whats = {g.what for g in snap.gaps}
    assert {"org owner access", "org admins"} <= whats


def test_member_but_not_owner_warns() -> None:
    routes = compromised_routes()
    routes["/user/memberships/orgs/acme"] = {"state": "active", "role": "member"}
    snap = collect(FakeApi(routes), "acme", Options(workers=1))
    assert [i.key for i in snap.by_kind("org_admin")] == ["owner1"]
    assert "org owner access" in {g.what for g in snap.gaps}
