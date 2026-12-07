import httpx
import pytest

from orgsweep import github
from orgsweep.github import Client, Denied, GitHubError, resolve_token


def client(handler, sleeps: list[float] | None = None) -> Client:
    record = sleeps if sleeps is not None else []
    return Client(
        "t0ken",
        "https://api.example.invalid",
        transport=httpx.MockTransport(handler),
        sleep=record.append,
    )


def test_paginate_follows_link_header() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET"
        assert req.headers["authorization"] == "Bearer t0ken"
        if req.url.params.get("page") == "2":
            return httpx.Response(200, json={"runners": [{"id": 2}]})
        assert req.url.params["per_page"] == "100"
        nxt = '<https://api.example.invalid/orgs/a/actions/runners?per_page=100&page=2>; rel="next"'
        return httpx.Response(200, json={"runners": [{"id": 1}]}, headers={"link": nxt})

    assert client(handler).paginate("/orgs/a/actions/runners", key="runners") == [
        {"id": 1},
        {"id": 2},
    ]


@pytest.mark.parametrize("status", [401, 403, 404, 410])
def test_denied(status: int) -> None:
    c = client(lambda req: httpx.Response(status, json={"message": "nope"}))
    assert c.get("/x") == Denied(status, "nope")
    assert c.paginate("/x") == Denied(status, "nope")


def test_rate_limit_waits_then_succeeds() -> None:
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "7"}, json={"message": "slow down"})
        return httpx.Response(200, json={"ok": True})

    sleeps: list[float] = []
    assert client(handler, sleeps).get("/x") == {"ok": True}
    assert sleeps == [7.0]


def test_long_rate_limit_fails_fast() -> None:
    c = client(lambda req: httpx.Response(429, headers={"retry-after": "3600"}))
    with pytest.raises(GitHubError, match="rate limited"):
        c.get("/x")


def test_server_error_retries() -> None:
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(502) if len(calls) < 3 else httpx.Response(200, json=[1])

    assert client(handler).get("/x") == [1]


def test_resolve_token_order(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "env1")
    monkeypatch.setenv("GH_TOKEN", "env2")
    assert resolve_token("flag") == "flag"
    assert resolve_token() == "env1"
    monkeypatch.delenv("GITHUB_TOKEN")
    assert resolve_token() == "env2"
    monkeypatch.delenv("GH_TOKEN")
    monkeypatch.setattr(github.shutil, "which", lambda name: None)
    with pytest.raises(GitHubError, match="no GitHub token"):
        resolve_token()
