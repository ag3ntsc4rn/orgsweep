"""Checks that run over an inventory snapshot. They read data only; nothing is changed."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from functools import cache
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

import yaml

from .models import Finding, Item, Severity, Snapshot, parse_time

GITHUB_IR = "https://docs.github.com/en/code-security/reference/security-incident-response/investigation-areas"

# Services commonly used to catch exfiltrated webhook payloads or tunnel to an attacker's machine.
CATCHER_HOSTS = (
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "beeceptor.com",
    "hookbin.com",
    "ngrok.io",
    "ngrok.app",
    "ngrok-free.app",
    "ngrok-free.dev",
    "trycloudflare.com",
    "loca.lt",
    "serveo.net",
    "interact.sh",
    "oast.fun",
    "oast.live",
    "oast.me",
    "oast.online",
    "oast.pro",
    "oast.site",
    "oastify.com",
    "burpcollaborator.net",
    "api.telegram.org",
    "discord.com",
    "discordapp.com",
)

SECRETS_DUMP = re.compile(r"to[jJ][sS][oO][nN]\(\s*secrets\s*\)")


@dataclass(frozen=True)
class Campaign:
    id: str
    name: str
    references: tuple[str, ...]
    repo_names: tuple[re.Pattern[str], ...]
    repo_descriptions: tuple[re.Pattern[str], ...]
    workflow_files: tuple[re.Pattern[str], ...]
    runner_names: tuple[re.Pattern[str], ...]


@cache
def campaigns() -> tuple[Campaign, ...]:
    raw = json.loads(resources.files("orgsweep").joinpath("data/iocs.json").read_text("utf-8"))

    def pats(values: list[str]) -> tuple[re.Pattern[str], ...]:
        return tuple(re.compile(v, re.IGNORECASE) for v in values)

    return tuple(
        Campaign(
            id=c["id"],
            name=c["name"],
            references=tuple(c["references"]),
            repo_names=pats(c["repo_names"]),
            repo_descriptions=pats(c["repo_descriptions"]),
            workflow_files=pats(c["workflow_files"]),
            runner_names=pats(c["runner_names"]),
        )
        for c in raw["campaigns"]
    )


def _ioc_match(value: str, field: str) -> Campaign | None:
    for campaign in campaigns():
        for pattern in getattr(campaign, field):
            if pattern.fullmatch(value):
                return campaign
    return None


def _target(item: Item) -> str:
    return item.scope if item.scope != "org" else "organization"


def _recent(item: Item, since: datetime | None, field: str = "created_at") -> bool:
    when = parse_time(item.attrs.get(field))
    return since is not None and when is not None and when >= since


# --- individual checks -------------------------------------------------------------------


def check_runners(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    public = {i.key for i in snap.by_kind("repo") if i.attrs.get("visibility") == "public"}
    for r in snap.by_kind("runner"):
        name = str(r.attrs.get("name") or "")
        campaign = _ioc_match(name, "runner_names")
        if campaign:
            yield Finding(
                "ioc.runner-name",
                Severity.CRITICAL,
                f"Self-hosted runner named like the {campaign.name} backdoor",
                _target(r),
                f"Runner '{name}' matches a name the campaign registers so it can run commands on the infected machine. Remove the runner, then treat the machine it runs on as compromised.",
                {"runner_id": r.key, "name": name, "labels": r.attrs.get("labels")},
                campaign.references[0],
            )
        elif r.scope in public:
            yield Finding(
                "runner.public-repo",
                Severity.HIGH,
                "Self-hosted runner attached to a public repository",
                r.scope,
                f"Runner '{name}' serves a public repo. Anyone who can trigger a workflow there may run code on that machine; attackers also add runners like this to keep access.",
                {"runner_id": r.key, "name": name, "labels": r.attrs.get("labels")},
                "https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/about-self-hosted-runners#self-hosted-runner-security",
            )


def check_repos(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    for repo in snap.by_kind("repo"):
        short = repo.key.split("/")[-1]
        desc = str(repo.attrs.get("description") or "")
        campaign = _ioc_match(short, "repo_names") or (
            _ioc_match(desc, "repo_descriptions") if desc else None
        )
        if campaign:
            yield Finding(
                "ioc.repo",
                Severity.CRITICAL,
                f"Repository matches {campaign.name}",
                repo.key,
                "The campaign creates repositories like this to publish stolen credentials. Download its contents for analysis, make it private or delete it, and rotate every credential of the account that created it.",
                {"name": short, "description": desc, "visibility": repo.attrs.get("visibility")},
                campaign.references[0],
            )
        elif repo.attrs.get("visibility") == "public" and _recent(repo, since):
            yield Finding(
                "repo.new-public",
                Severity.MEDIUM,
                "Public repository created during the review window",
                repo.key,
                "Attackers publish stolen data in new public repositories. Confirm someone in the org meant to create it.",
                {"created_at": repo.attrs.get("created_at")},
                GITHUB_IR,
            )


def check_deploy_keys(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    for k in snap.by_kind("deploy_key"):
        writable = not k.attrs.get("read_only", True)
        recent = _recent(k, since)
        if not (writable or recent):
            continue
        severity = Severity.HIGH if (writable and recent) else Severity.MEDIUM
        what = "write-enabled deploy key" if writable else "deploy key"
        when = " added during the review window" if recent else ""
        yield Finding(
            "deploy-key.write" if writable else "deploy-key.recent",
            severity,
            f"{what[0].upper()}{what[1:]}{when}",
            k.scope,
            "A deploy key works without a user account and survives password resets and member removal. Confirm who added it and that it is still needed.",
            {
                "key_id": k.key,
                "title": k.attrs.get("name"),
                "created_at": k.attrs.get("created_at"),
                "added_by": k.attrs.get("added_by"),
                "last_used": k.attrs.get("last_used"),
            },
            GITHUB_IR,
        )


def _catcher(url: str) -> str | None:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    for c in CATCHER_HOSTS:
        if host == c or host.endswith("." + c):
            return c
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return "a bare IP address"


def check_webhooks(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    for h in snap.by_kind("webhook"):
        url = str(h.attrs.get("url") or "")
        evidence = {
            "hook_id": h.key,
            "url": url,
            "events": h.attrs.get("events"),
            "created_at": h.attrs.get("created_at"),
            "active": h.attrs.get("active"),
        }
        catcher = _catcher(url) if url else None
        if catcher:
            yield Finding(
                "webhook.exfil-host",
                Severity.HIGH,
                f"Webhook sends events to {catcher}",
                _target(h),
                "Request-catcher, tunnel and chat-bot endpoints are common ways to exfiltrate event payloads. Confirm the hook is legitimate.",
                evidence,
                GITHUB_IR,
            )
        elif _recent(h, since):
            yield Finding(
                "webhook.recent",
                Severity.MEDIUM,
                "Webhook created during the review window",
                _target(h),
                "New webhooks are an outbound channel for repository events. Check that the destination domain is one you recognise.",
                evidence,
                GITHUB_IR,
            )
        if h.attrs.get("insecure_ssl"):
            yield Finding(
                "webhook.insecure-ssl",
                Severity.LOW,
                "Webhook skips TLS certificate verification",
                _target(h),
                "Payloads (which can include repository data) may be intercepted in transit.",
                evidence,
            )


def check_apps(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    for app in snap.by_kind("app"):
        if not _recent(app, since):
            continue
        yield Finding(
            "app.recent",
            Severity.MEDIUM,
            f"GitHub App '{app.attrs.get('name')}' installed during the review window",
            "organization",
            "App installations keep access after the installing user is removed. Confirm the install and review its permissions.",
            {
                "installation_id": app.key,
                "app": app.attrs.get("name"),
                "created_at": app.attrs.get("created_at"),
                "repository_selection": app.attrs.get("repository_selection"),
                "permissions": app.attrs.get("permissions"),
            },
            GITHUB_IR,
        )


def check_collaborators(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    for c in snap.by_kind("repo_collaborator"):
        if c.attrs.get("role") not in ("admin", "maintain"):
            continue
        yield Finding(
            "collaborator.outside-admin",
            Severity.MEDIUM,
            f"Outside collaborator '{c.attrs.get('login')}' has {c.attrs.get('role')} access",
            c.scope,
            "Outside collaborators aren't bound by org membership policies such as SSO. Admin or maintain lets them add deploy keys, webhooks and runners.",
            {"login": c.attrs.get("login"), "role": c.attrs.get("role")},
            GITHUB_IR,
        )


def check_secrets(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    for s in snap.by_kind("secret"):
        if not _recent(s, since, "updated_at"):
            continue
        yield Finding(
            "secret.changed-recently",
            Severity.LOW,
            f"Actions secret '{s.attrs.get('name')}' created or changed during the review window",
            _target(s),
            "For your timeline: confirm the change was a planned rotation.",
            {"name": s.attrs.get("name"), "updated_at": s.attrs.get("updated_at")},
        )


def _triggers(doc: dict[Any, Any]) -> set[str]:
    # YAML 1.1 reads a bare `on:` key as boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(t) for t in on}
    if isinstance(on, dict):
        return {str(t) for t in on}
    return set()


def _self_hosted_jobs(doc: dict[Any, Any]) -> list[str]:
    jobs = doc.get("jobs") or {}
    found: list[str] = []
    if not isinstance(jobs, dict):
        return found
    for name, job in jobs.items():
        runs_on = job.get("runs-on") if isinstance(job, dict) else None
        if isinstance(runs_on, dict):
            labels: list[Any] = [*(runs_on.get("labels") or [])]
            if "group" in runs_on:
                labels.append("self-hosted")
        elif isinstance(runs_on, list):
            labels = runs_on
        else:
            labels = [runs_on]
        if any(str(lbl).lower() == "self-hosted" for lbl in labels if lbl is not None):
            found.append(str(name))
    return found


def check_workflows(snap: Snapshot, since: datetime | None) -> Iterable[Finding]:
    for wf in snap.by_kind("workflow"):
        path = str(wf.attrs.get("path") or wf.key)
        filename = path.rsplit("/", 1)[-1]
        text = snap.workflow_text.get(f"{wf.scope}:{path}", "")
        campaign = _ioc_match(filename, "workflow_files")
        dumps = bool(SECRETS_DUMP.search(text))
        evidence: dict[str, Any] = {"path": path, "sha": wf.attrs.get("sha")}
        if campaign:
            yield Finding(
                "ioc.workflow-file",
                Severity.CRITICAL if dumps or "hulud" in filename.lower() else Severity.HIGH,
                f"Workflow file named like {campaign.name}",
                wf.scope,
                "The campaign drops workflows with this name to steal secrets or keep access. Check who pushed it (`git log --format='%H %an' -- PATH`, then the repo's activity view for the real push time).",
                evidence,
                campaign.references[0],
            )
        if not text:
            continue
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            doc = None
        doc = doc if isinstance(doc, dict) else {}
        triggers = _triggers(doc)
        self_hosted = _self_hosted_jobs(doc)
        if "discussion" in triggers and self_hosted:
            yield Finding(
                "workflow.discussion-runner-backdoor",
                Severity.CRITICAL,
                "Workflow runs discussion text on a self-hosted runner",
                wf.scope,
                "This is the Sha1-Hulud persistence pattern (discussion.yaml): anyone who opens a discussion can run commands on the runner machine. Remove the workflow and the runner.",
                {**evidence, "triggers": sorted(triggers), "self_hosted_jobs": self_hosted},
                "https://www.microsoft.com/en-us/security/blog/2025/12/09/shai-hulud-2-0-guidance-for-detecting-investigating-and-defending-against-the-supply-chain-attack/",
            )
        if dumps and not campaign:
            yield Finding(
                "workflow.secrets-dump",
                Severity.HIGH,
                "Workflow serialises every secret with toJSON(secrets)",
                wf.scope,
                "Dumping all secrets at once is how secret-stealing workflows work; legitimate workflows reference the secrets they need by name.",
                {**evidence, "triggers": sorted(triggers)},
                "https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions",
            )


CHECKS: tuple[Callable[[Snapshot, datetime | None], Iterable[Finding]], ...] = (
    check_runners,
    check_repos,
    check_workflows,
    check_deploy_keys,
    check_webhooks,
    check_apps,
    check_collaborators,
    check_secrets,
)


def run_checks(snap: Snapshot, since: datetime | None) -> list[Finding]:
    return [f for check in CHECKS for f in check(snap, since)]
