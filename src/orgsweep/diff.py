"""Compare two snapshots: what appeared, disappeared or changed since the known-good one."""

from __future__ import annotations

from .models import Finding, Item, Severity, Snapshot

ADDED_SEVERITY = {
    "runner": Severity.HIGH,
    "deploy_key": Severity.HIGH,
    "webhook": Severity.HIGH,
    "app": Severity.HIGH,
    "org_admin": Severity.HIGH,
    "outside_collaborator": Severity.MEDIUM,
    "repo_collaborator": Severity.MEDIUM,
    "custom_role": Severity.MEDIUM,
    "workflow": Severity.MEDIUM,
    "repo": Severity.LOW,
    "secret": Severity.LOW,
    "ruleset": Severity.INFO,
}

REMOVED_SEVERITY = {
    "ruleset": Severity.HIGH,  # protection taken away
    "runner": Severity.INFO,
    "deploy_key": Severity.INFO,
    "webhook": Severity.INFO,
}

# Attribute changes worth reporting, with their severity. Others are ignored as noise.
CHANGED = {
    ("repo", "visibility"): Severity.HIGH,
    ("webhook", "url"): Severity.HIGH,
    ("webhook", "events"): Severity.LOW,
    ("deploy_key", "read_only"): Severity.HIGH,
    ("repo_collaborator", "role"): Severity.MEDIUM,
    ("ruleset", "enforcement"): Severity.HIGH,
    ("workflow", "sha"): Severity.LOW,
    ("app", "permissions"): Severity.MEDIUM,
    ("app", "repository_selection"): Severity.MEDIUM,
    ("custom_role", "permissions"): Severity.MEDIUM,
    ("secret", "updated_at"): Severity.LOW,
}

NOUNS = {
    "runner": "self-hosted runner",
    "deploy_key": "deploy key",
    "webhook": "webhook",
    "app": "GitHub App installation",
    "org_admin": "org owner",
    "outside_collaborator": "outside collaborator",
    "repo_collaborator": "outside collaborator on a repo",
    "custom_role": "custom repository role",
    "workflow": "workflow file",
    "repo": "repository",
    "secret": "Actions secret",
    "ruleset": "ruleset",
}


def _target(item: Item) -> str:
    return item.scope if item.scope != "org" else "organization"


def diff(baseline: Snapshot, current: Snapshot) -> list[Finding]:
    if baseline.org.lower() != current.org.lower():
        raise ValueError(f"baseline is for '{baseline.org}', not '{current.org}'")
    old = {i.ident: i for i in baseline.items}
    new = {i.ident: i for i in current.items}
    # Something orgsweep couldn't read this time isn't "removed".
    unreadable = {(g.what, g.scope) for g in current.gaps}
    findings: list[Finding] = []
    since = f"since the baseline of {baseline.taken_at}"

    for ident in sorted(new.keys() - old.keys()):
        item = new[ident]
        findings.append(
            Finding(
                f"diff.added.{item.kind}",
                ADDED_SEVERITY.get(item.kind, Severity.LOW),
                f"New {NOUNS.get(item.kind, item.kind)}: {item.label}",
                _target(item),
                f"Added {since}. Confirm it was expected.",
                {"key": item.key, **item.attrs},
            )
        )
    for ident in sorted(old.keys() - new.keys()):
        item = old[ident]
        if item.kind not in REMOVED_SEVERITY or _was_unreadable(item, unreadable):
            continue
        findings.append(
            Finding(
                f"diff.removed.{item.kind}",
                REMOVED_SEVERITY[item.kind],
                f"Removed {NOUNS.get(item.kind, item.kind)}: {item.label}",
                _target(item),
                f"Removed {since}.",
                {"key": item.key, **item.attrs},
            )
        )
    for ident in sorted(old.keys() & new.keys()):
        before, after = old[ident], new[ident]
        for (kind, attr), severity in CHANGED.items():
            if kind != after.kind or before.attrs.get(attr) == after.attrs.get(attr):
                continue
            if (kind, attr) == ("repo", "visibility") and after.attrs.get(attr) != "public":
                severity = Severity.LOW
            findings.append(
                Finding(
                    f"diff.changed.{kind}.{attr}",
                    severity,
                    f"{NOUNS.get(kind, kind).capitalize()} {after.label}: {attr} changed",
                    _target(after),
                    f"{before.attrs.get(attr)!r} → {after.attrs.get(attr)!r} {since}.",
                    {
                        "key": after.key,
                        "before": before.attrs.get(attr),
                        "after": after.attrs.get(attr),
                    },
                )
            )
    return findings


_GAP_FOR_KIND = {
    "runner": ("repo runners", "org runners"),
    "deploy_key": ("deploy keys",),
    "webhook": ("repo webhooks", "org webhooks"),
    "ruleset": ("repo rulesets", "org rulesets"),
}


def _was_unreadable(item: Item, unreadable: set[tuple[str, str]]) -> bool:
    return any((what, item.scope) in unreadable for what in _GAP_FOR_KIND.get(item.kind, ()))
