"""Workflow changes by push time.

Commit dates are set by whoever made the commit, and attackers backdate them so changes hide in
history. The repository activity API records when GitHub received each push, so it is used here
to find workflow files changed during the review window.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .github import Api, Denied
from .models import Finding, Gap, Item, Severity, now_utc, parse_time

ZERO_SHA = "0" * 40
MAX_COMPARES_PER_REPO = 50
ACTIVITY_DOC = "https://docs.github.com/en/repositories/viewing-activity-and-data-for-your-repository/using-the-activity-view-to-see-changes-to-a-repository"


def _period(since: datetime) -> str:
    days = (now_utc() - since).days
    for limit, name in ((1, "day"), (7, "week"), (30, "month"), (90, "quarter")):
        if days < limit:
            return name
    return "year"


def workflow_pushes(
    api: Api, repos: list[Item], since: datetime
) -> tuple[list[Finding], list[Gap]]:
    findings: list[Finding] = []
    gaps: list[Gap] = []
    for repo in repos:
        full = repo.key
        branch = repo.attrs.get("default_branch")
        params: dict[str, Any] = {"time_period": _period(since)}
        if branch:
            params["ref"] = f"refs/heads/{branch}"
        events = api.paginate(f"/repos/{full}/activity", params)
        if isinstance(events, Denied):
            if events.status not in (404, 409):  # 409: empty repository
                gaps.append(Gap("activity", full, events.status, "needs read access to the repo"))
            continue
        compares = 0
        for ev in events:
            when = parse_time(ev.get("timestamp"))
            if when is None or when < since:
                continue
            kind = ev.get("activity_type")
            if kind not in ("push", "force_push"):
                continue
            before, after = ev.get("before"), ev.get("after")
            if not before or not after or before == ZERO_SHA or after == ZERO_SHA:
                continue
            if compares >= MAX_COMPARES_PER_REPO:
                gaps.append(
                    Gap(
                        "activity",
                        full,
                        0,
                        f"more than {MAX_COMPARES_PER_REPO} pushes in the window; narrow --since",
                    )
                )
                break
            compares += 1
            diff = api.get(f"/repos/{full}/compare/{before}...{after}")
            if isinstance(diff, Denied) or not isinstance(diff, dict):
                continue
            changed = [
                f.get("filename", "")
                for f in diff.get("files") or []
                if str(f.get("filename", "")).startswith(".github/workflows/")
            ]
            if not changed:
                continue
            actor = (ev.get("actor") or {}).get("login", "unknown")
            forced = kind == "force_push"
            findings.append(
                Finding(
                    "activity.workflow-push",
                    Severity.HIGH if forced else Severity.MEDIUM,
                    f"Workflow files changed by a {'force ' if forced else ''}push to {branch or 'the default branch'}",
                    full,
                    f"{actor} pushed at {when.isoformat()} (push time, which can't be backdated). Review the change and confirm it went through review.",
                    {
                        "files": changed,
                        "actor": actor,
                        "pushed_at": when.isoformat(),
                        "before": before,
                        "after": after,
                        "activity_type": kind,
                    },
                    ACTIVITY_DOC,
                )
            )
    return findings, gaps
