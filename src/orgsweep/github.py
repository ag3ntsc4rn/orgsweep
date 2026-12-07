"""A small, read-only GitHub REST client.

orgsweep only ever sends GET requests. Responses that mean "you can't see this" (401, 403,
404, 410) come back as :class:`Denied` so the sweep can record a coverage gap and keep going.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from . import __version__

DEFAULT_API = "https://api.github.com"
DENIED_STATUSES = {401, 403, 404, 410, 422}
MAX_RATE_LIMIT_WAIT = 900  # seconds; longer waits fail instead of hanging a sweep


class GitHubError(RuntimeError):
    pass


@dataclass(frozen=True)
class Denied:
    status: int
    message: str


class Api(Protocol):
    """The two calls the sweep needs. Tests substitute a fake."""

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any | Denied: ...

    def paginate(
        self, path: str, params: dict[str, Any] | None = None, *, key: str | None = None
    ) -> list[Any] | Denied: ...


def resolve_token(explicit: str | None = None) -> str:
    """Token from --token, GITHUB_TOKEN, GH_TOKEN, or the gh CLI, in that order."""
    for value in (explicit, os.environ.get("GITHUB_TOKEN"), os.environ.get("GH_TOKEN")):
        if value:
            return value.strip()
    gh = shutil.which("gh")
    if gh:
        try:
            out = subprocess.run(
                [gh, "auth", "token"], capture_output=True, text=True, timeout=10, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            out = None
        if out and out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    raise GitHubError(
        "no GitHub token: pass --token, set GITHUB_TOKEN, or log in with `gh auth login`"
    )


class Client:
    def __init__(
        self,
        token: str,
        api_url: str = DEFAULT_API,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Any = time.sleep,
    ) -> None:
        self._http = httpx.Client(
            base_url=api_url.rstrip("/"),
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": f"orgsweep/{__version__}",
            },
            timeout=30.0,
            transport=transport,
            follow_redirects=True,
        )
        self._sleep = sleep

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _request(self, url: str, params: dict[str, Any] | None) -> httpx.Response:
        for attempt in range(4):
            try:
                resp = self._http.get(url, params=params)
            except httpx.TransportError as exc:
                if attempt == 3:
                    raise GitHubError(f"GET {url}: {exc}") from exc
                self._sleep(2**attempt)
                continue
            wait = self._rate_limit_wait(resp)
            if wait is None:
                if resp.status_code >= 500 and attempt < 3:
                    self._sleep(2**attempt)
                    continue
                return resp
            if wait > MAX_RATE_LIMIT_WAIT:
                raise GitHubError(
                    f"rate limited for {int(wait)}s; try again later or narrow with --repo"
                )
            self._sleep(wait)
        return resp

    @staticmethod
    def _rate_limit_wait(resp: httpx.Response) -> float | None:
        if resp.status_code not in (403, 429):
            return None
        retry_after = resp.headers.get("retry-after")
        if retry_after and retry_after.isdigit():
            return float(retry_after)
        if resp.headers.get("x-ratelimit-remaining") == "0":
            reset = resp.headers.get("x-ratelimit-reset", "")
            if reset.isdigit():
                return max(1.0, float(reset) - time.time() + 1)
        return None

    @staticmethod
    def _denied(resp: httpx.Response) -> Denied:
        try:
            message = str(resp.json().get("message", ""))
        except ValueError:
            message = resp.text[:200]
        return Denied(resp.status_code, message)

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any | Denied:
        resp = self._request(path, params)
        if resp.status_code in DENIED_STATUSES:
            return self._denied(resp)
        if resp.status_code >= 400:
            raise GitHubError(f"GET {path}: HTTP {resp.status_code}")
        return resp.json()

    def paginate(
        self, path: str, params: dict[str, Any] | None = None, *, key: str | None = None
    ) -> list[Any] | Denied:
        """All pages of a list endpoint. ``key`` names the list in wrapped responses."""
        items: list[Any] = []
        url: str | None = path
        query: dict[str, Any] | None = {"per_page": 100, **(params or {})}
        while url:
            resp = self._request(url, query)
            if resp.status_code in DENIED_STATUSES:
                return self._denied(resp)
            if resp.status_code >= 400:
                raise GitHubError(f"GET {path}: HTTP {resp.status_code}")
            body = resp.json()
            page = body.get(key, []) if key and isinstance(body, dict) else body
            if not isinstance(page, list):
                raise GitHubError(f"GET {path}: expected a list")
            items.extend(page)
            url = _next_link(resp)
            query = None  # the next link already carries the query string
        return items


def _next_link(resp: httpx.Response) -> str | None:
    nxt = resp.links.get("next")
    return nxt.get("url") if nxt else None


def iter_ok(value: list[Any] | Denied) -> Iterator[Any]:
    if not isinstance(value, Denied):
        yield from value
