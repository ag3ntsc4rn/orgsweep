"""A fake GitHub API serving canned responses for an org named "acme".

Payloads are defanged: hosts use .invalid or catcher-service names only as strings, and no real
credentials or malware appear anywhere.
"""

from __future__ import annotations

import base64
from datetime import timedelta
from typing import Any

import pytest

from orgsweep.github import Denied
from orgsweep.models import now_utc

RECENT = (now_utc() - timedelta(days=2)).isoformat()
OLD = (now_utc() - timedelta(days=400)).isoformat()


class FakeApi:
    def __init__(self, routes: dict[str, Any]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def _lookup(self, path: str, params: dict[str, Any] | None) -> Any:
        self.calls.append((path, params))
        if params and "phrase" in params:
            key = f"{path}?{params['phrase'].split()[0]}"
            if key in self.routes:
                return self.routes[key]
        return self.routes.get(path, Denied(404, "Not Found"))

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return self._lookup(path, params)

    def paginate(
        self, path: str, params: dict[str, Any] | None = None, *, key: str | None = None
    ) -> Any:
        value = self._lookup(path, params)
        if isinstance(value, Denied):
            return value
        if key and isinstance(value, dict):
            return value.get(key, [])
        return value


def b64(text: str) -> dict[str, str]:
    return {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


def repo(name: str, *, visibility: str = "private", **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "full_name": f"acme/{name}",
        "visibility": visibility,
        "private": visibility != "public",
        "archived": False,
        "fork": False,
        "default_branch": "main",
        "description": "",
        "created_at": OLD,
        **extra,
    }


BACKDOOR_WORKFLOW = """\
name: Discussion Create
on:
  discussion:
jobs:
  process:
    env:
      RUNNER_TRACKING_ID: 0
    runs-on: self-hosted
    steps:
      - run: echo ${{ github.event.discussion.body }}
"""

DUMP_WORKFLOW = """\
on: workflow_dispatch
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - run: echo '${{ toJSON(secrets) }}' > out.json
"""

CLEAN_WORKFLOW = """\
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.TOKEN_FOR_TESTS != '' }}
"""


def compromised_routes() -> dict[str, Any]:
    """An org showing a little of everything orgsweep looks for."""
    return {
        "/orgs/acme/actions/runners": {
            "runners": [
                {
                    "id": 1,
                    "name": "SHA1HULUD",
                    "os": "linux",
                    "status": "online",
                    "labels": [{"name": "self-hosted"}],
                },
                {
                    "id": 2,
                    "name": "build-01",
                    "os": "linux",
                    "status": "online",
                    "labels": [{"name": "self-hosted"}],
                },
            ]
        },
        "/orgs/acme/hooks": [
            {
                "id": 10,
                "name": "web",
                "active": True,
                "events": ["push"],
                "config": {"url": "https://webhook.site/abc", "insecure_ssl": "0"},
                "created_at": OLD,
            },
        ],
        "/orgs/acme/installations": {
            "installations": [
                {
                    "id": 20,
                    "app_slug": "new-helper",
                    "created_at": RECENT,
                    "repository_selection": "all",
                    "permissions": {"contents": "write"},
                },
                {
                    "id": 21,
                    "app_slug": "old-ci",
                    "created_at": OLD,
                    "repository_selection": "selected",
                    "permissions": {},
                },
            ]
        },
        "/user/memberships/orgs/acme": {"state": "active", "role": "admin"},
        "/orgs/acme/members": [{"login": "owner1"}],
        "/orgs/acme/outside_collaborators": [{"login": "contractor"}],
        "/orgs/acme/actions/secrets": {
            "secrets": [{"name": "NPM_TOKEN", "created_at": OLD, "updated_at": RECENT}]
        },
        "/orgs/acme/rulesets": [
            {"id": 30, "name": "protect-main", "target": "branch", "enforcement": "active"}
        ],
        "/orgs/acme/repos": [
            repo("app"),
            repo("site", visibility="public"),
            repo("s1ngularity-repository-0", visibility="public", created_at=RECENT),
            repo("archived-thing", archived=True),
        ],
        # acme/app: backdoor workflow, write deploy key, outside admin
        "/repos/acme/app/actions/runners": {"runners": []},
        "/repos/acme/app/keys": [
            {
                "id": 40,
                "title": "deploy",
                "read_only": False,
                "created_at": RECENT,
                "added_by": "mallory",
            },
            {"id": 41, "title": "ro", "read_only": True, "created_at": OLD},
        ],
        "/repos/acme/app/hooks": [
            {
                "id": 11,
                "name": "web",
                "active": True,
                "events": ["*"],
                "config": {"url": "http://192.0.2.7/h", "insecure_ssl": "1"},
                "created_at": OLD,
            },
        ],
        "/repos/acme/app/collaborators": [{"login": "contractor", "role_name": "admin"}],
        "/repos/acme/app/actions/secrets": {"secrets": []},
        "/repos/acme/app/rulesets": [],
        "/repos/acme/app/contents/.github/workflows": [
            {"type": "file", "path": ".github/workflows/discussion.yaml", "sha": "s1"},
            {"type": "file", "path": ".github/workflows/formatter_123.yml", "sha": "s2"},
            {"type": "file", "path": ".github/workflows/ci.yml", "sha": "s3"},
        ],
        "/repos/acme/app/git/blobs/s1": b64(BACKDOOR_WORKFLOW),
        "/repos/acme/app/git/blobs/s2": b64(DUMP_WORKFLOW),
        "/repos/acme/app/git/blobs/s3": b64(CLEAN_WORKFLOW),
        # acme/site: public repo with a self-hosted runner; hooks unreadable
        "/repos/acme/site/actions/runners": {
            "runners": [{"id": 3, "name": "site-runner", "labels": [{"name": "self-hosted"}]}]
        },
        "/repos/acme/site/keys": [],
        "/repos/acme/site/hooks": Denied(403, "Must have admin rights to Repository."),
        "/repos/acme/site/collaborators": [],
        "/repos/acme/site/actions/secrets": {"secrets": []},
        "/repos/acme/site/rulesets": [],
        "/repos/acme/site/contents/.github/workflows": [
            {"type": "file", "path": ".github/workflows/leak.yml", "sha": "s4"},
        ],
        "/repos/acme/site/git/blobs/s4": b64(DUMP_WORKFLOW),
    }


@pytest.fixture
def api() -> FakeApi:
    return FakeApi(compromised_routes())
