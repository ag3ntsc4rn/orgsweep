"""Collect an inventory of an organization's persistence points and access grants."""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .github import Api, Denied
from .models import Gap, Item, Snapshot, now_utc

# What a token needs to read each endpoint. Shown when an endpoint is denied.
HINTS = {
    "repos": "token needs read access to the org's repositories",
    "org runners": "needs org owner, or a fine-grained token with 'Self-hosted runners: read'",
    "org webhooks": "needs org owner and the admin:org_hook scope",
    "app installations": "needs org owner (read:org scope)",
    "org admins": "needs read:org scope",
    "outside collaborators": "needs org owner (read:org scope)",
    "org secrets": "needs org owner, or a fine-grained token with 'Secrets: read' on the org",
    "org rulesets": "needs org owner (admin:org scope)",
    "custom repository roles": "needs org owner (admin:org scope); custom roles need Enterprise Cloud",
    "repo runners": "needs repo admin",
    "deploy keys": "needs repo admin",
    "repo webhooks": "needs repo admin (admin:repo_hook scope)",
    "repo collaborators": "needs push access to the repo",
    "repo secrets": "needs repo admin, or a fine-grained token with 'Secrets: read'",
    "repo rulesets": "needs read access to the repo",
    "workflows": "needs read access to the repo's contents",
}


@dataclass
class Options:
    repos: list[str] = field(default_factory=list)  # empty means every repo in the org
    include_archived: bool = False
    include_forks: bool = False
    workers: int = 8


class _Collector:
    def __init__(self, api: Api, org: str) -> None:
        self.api = api
        self.org = org
        self.items: list[Item] = []
        self.gaps: list[Gap] = []
        self.workflow_text: dict[str, str] = {}

    def gap(self, what: str, scope: str, denied: Denied) -> None:
        self.gaps.append(Gap(what, scope, denied.status, HINTS.get(what, denied.message)))

    def list(
        self, what: str, scope: str, path: str, *, key: str | None = None, **params: Any
    ) -> list[Any]:
        result = self.api.paginate(path, params or None, key=key)
        if isinstance(result, Denied):
            self.gap(what, scope, result)
            return []
        return result

    def add(self, kind: str, key: Any, scope: str, **attrs: Any) -> None:
        self.items.append(Item(kind, str(key), scope, attrs))


def collect(api: Api, org: str, options: Options | None = None) -> Snapshot:
    options = options or Options()
    c = _Collector(api, org)
    _collect_org(c)
    repos = _select_repos(c, options)
    for repo in repos:
        c.add(
            "repo",
            repo["full_name"],
            "org",
            name=repo["full_name"],
            visibility=repo.get("visibility") or ("private" if repo.get("private") else "public"),
            description=repo.get("description") or "",
            created_at=repo.get("created_at"),
            archived=bool(repo.get("archived")),
            fork=bool(repo.get("fork")),
            default_branch=repo.get("default_branch"),
        )

    # Per-repo collectors run in parallel; each writes into its own collector, merged after.
    def one(repo: dict[str, Any]) -> _Collector:
        rc = _Collector(api, org)
        _collect_repo(rc, repo)
        return rc

    for rc in _map(one, repos, options.workers):
        c.items.extend(rc.items)
        c.gaps.extend(rc.gaps)
        c.workflow_text.update(rc.workflow_text)

    return Snapshot(
        org=org,
        taken_at=now_utc().isoformat(timespec="seconds"),
        tool_version=__version__,
        items=c.items,
        gaps=c.gaps,
        workflow_text=c.workflow_text,
    )


def _map(
    fn: Callable[[dict[str, Any]], _Collector], repos: list[dict[str, Any]], workers: int
) -> Iterable[_Collector]:
    if workers <= 1 or len(repos) <= 1:
        return [fn(r) for r in repos]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fn, repos))


def _collect_org(c: _Collector) -> None:
    org = c.org
    for r in c.list("org runners", "org", f"/orgs/{org}/actions/runners", key="runners"):
        c.add("runner", r["id"], "org", **_runner(r))
    for h in c.list("org webhooks", "org", f"/orgs/{org}/hooks"):
        c.add("webhook", h["id"], "org", **_hook(h))
    for inst in c.list(
        "app installations", "org", f"/orgs/{org}/installations", key="installations"
    ):
        c.add(
            "app",
            inst["id"],
            "org",
            name=inst.get("app_slug"),
            created_at=inst.get("created_at"),
            repository_selection=inst.get("repository_selection"),
            permissions=inst.get("permissions") or {},
            suspended=inst.get("suspended_at") is not None,
        )
    # For non-members GitHub ignores role=admin and returns every public member, so owners are
    # only listed when the token's own account belongs to the org.
    membership = c.api.get(f"/user/memberships/orgs/{org}")
    member = membership if isinstance(membership, dict) else {}
    active = member.get("state") == "active"
    if not active or member.get("role") != "admin":
        c.gaps.append(
            Gap(
                "org owner access",
                "org",
                0,
                "the token's account is not an owner of this org, so most persistence points can't be read and results are partial",
            )
        )
    if active:
        for u in c.list("org admins", "org", f"/orgs/{org}/members", role="admin"):
            c.add("org_admin", u["login"], "org", login=u["login"])
    else:
        c.gaps.append(Gap("org admins", "org", 0, "only org members can list the org's owners"))
    for u in c.list("outside collaborators", "org", f"/orgs/{org}/outside_collaborators"):
        c.add("outside_collaborator", u["login"], "org", login=u["login"])
    for s in c.list("org secrets", "org", f"/orgs/{org}/actions/secrets", key="secrets"):
        c.add("secret", s["name"], "org", **_secret(s))
    for rs in c.list("org rulesets", "org", f"/orgs/{org}/rulesets"):
        c.add("ruleset", rs["id"], "org", **_ruleset(rs))
    for role in c.list(
        "custom repository roles",
        "org",
        f"/orgs/{org}/custom-repository-roles",
        key="custom_roles",
    ):
        c.add(
            "custom_role",
            role["id"],
            "org",
            name=role.get("name"),
            base_role=role.get("base_role"),
            permissions=sorted(role.get("permissions") or []),
        )


def _select_repos(c: _Collector, options: Options) -> list[dict[str, Any]]:
    repos = c.list("repos", "org", f"/orgs/{c.org}/repos", type="all")
    if options.repos:
        wanted = {r.lower().split("/")[-1] for r in options.repos}
        repos = [r for r in repos if r["name"].lower() in wanted]
        found = {r["name"].lower() for r in repos}
        for missing in sorted(wanted - found):
            c.gaps.append(
                Gap("repo", f"{c.org}/{missing}", 404, "repository not found or not visible")
            )
        return repos
    return [
        r
        for r in repos
        if (options.include_archived or not r.get("archived"))
        and (options.include_forks or not r.get("fork"))
    ]


def _collect_repo(c: _Collector, repo: dict[str, Any]) -> None:
    full = repo["full_name"]
    for r in c.list("repo runners", full, f"/repos/{full}/actions/runners", key="runners"):
        c.add("runner", r["id"], full, **_runner(r))
    for k in c.list("deploy keys", full, f"/repos/{full}/keys"):
        c.add(
            "deploy_key",
            k["id"],
            full,
            name=k.get("title"),
            read_only=bool(k.get("read_only", True)),
            created_at=k.get("created_at"),
            added_by=k.get("added_by"),
            last_used=k.get("last_used"),
        )
    for h in c.list("repo webhooks", full, f"/repos/{full}/hooks"):
        c.add("webhook", h["id"], full, **_hook(h))
    for u in c.list(
        "repo collaborators", full, f"/repos/{full}/collaborators", affiliation="outside"
    ):
        c.add(
            "repo_collaborator",
            u["login"],
            full,
            login=u["login"],
            role=u.get("role_name") or _role_from_permissions(u.get("permissions") or {}),
        )
    for s in c.list("repo secrets", full, f"/repos/{full}/actions/secrets", key="secrets"):
        c.add("secret", s["name"], full, **_secret(s))
    for rs in c.list("repo rulesets", full, f"/repos/{full}/rulesets", includes_parents="false"):
        c.add("ruleset", rs["id"], full, **_ruleset(rs))
    _collect_workflows(c, repo)


def _collect_workflows(c: _Collector, repo: dict[str, Any]) -> None:
    full = repo["full_name"]
    params = {"ref": repo["default_branch"]} if repo.get("default_branch") else None
    listing = c.api.get(f"/repos/{full}/contents/.github/workflows", params)
    if isinstance(listing, Denied):
        if listing.status != 404:  # 404 just means the repo has no workflows
            c.gap("workflows", full, listing)
        return
    if not isinstance(listing, list):
        return
    for entry in listing:
        if entry.get("type") != "file":
            continue
        path = entry["path"]
        c.add("workflow", path, full, path=path, sha=entry.get("sha"))
        if not path.endswith((".yml", ".yaml")):
            continue
        blob = c.api.get(f"/repos/{full}/git/blobs/{entry['sha']}")
        if isinstance(blob, Denied) or not isinstance(blob, dict):
            continue
        if blob.get("encoding") == "base64":
            text = base64.b64decode(blob.get("content", "")).decode("utf-8", "replace")
            c.workflow_text[f"{full}:{path}"] = text


def _runner(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": r.get("name"),
        "os": r.get("os"),
        "status": r.get("status"),
        "labels": sorted(lbl.get("name", "") for lbl in r.get("labels") or []),
    }


def _hook(h: dict[str, Any]) -> dict[str, Any]:
    config = h.get("config") or {}
    return {
        "name": h.get("name"),
        "url": config.get("url"),
        "insecure_ssl": str(config.get("insecure_ssl", "0")) == "1",
        "active": bool(h.get("active", True)),
        "events": sorted(h.get("events") or []),
        "created_at": h.get("created_at"),
        "updated_at": h.get("updated_at"),
    }


def _secret(s: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": s.get("name"),
        "created_at": s.get("created_at"),
        "updated_at": s.get("updated_at"),
        "visibility": s.get("visibility"),
    }


def _ruleset(rs: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": rs.get("name"),
        "target": rs.get("target"),
        "enforcement": rs.get("enforcement"),
    }


def _role_from_permissions(perms: dict[str, Any]) -> str:
    for role in ("admin", "maintain", "push", "triage", "pull"):
        if perms.get(role):
            return {"push": "write", "pull": "read"}.get(role, role)
    return "unknown"
