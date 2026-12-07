"""Audit-log hunts mapped to GitHub's incident-response checklist.

The organization audit-log REST API is only available on GitHub Enterprise Cloud and needs the
``read:audit_log`` scope. Event names come from GitHub's audit-log event reference.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .github import Api, Denied
from .models import Finding, Gap, Severity, parse_time

IR_DOC = "https://docs.github.com/en/code-security/reference/security-incident-response/investigation-areas"
MAX_EVENTS_PER_HUNT = 200


@dataclass(frozen=True)
class Hunt:
    action: str
    severity: Severity
    why: str


HUNTS: tuple[Hunt, ...] = (
    # Persistence
    Hunt("org.register_self_hosted_runner", Severity.HIGH, "self-hosted runner added to the org"),
    Hunt("repo.register_self_hosted_runner", Severity.HIGH, "self-hosted runner added to a repo"),
    Hunt("public_key.create", Severity.MEDIUM, "deploy key added"),
    Hunt("hook.create", Severity.MEDIUM, "webhook created"),
    Hunt("hook.config_changed", Severity.MEDIUM, "webhook destination or secret changed"),
    Hunt("integration_installation.create", Severity.MEDIUM, "GitHub App installed"),
    Hunt("org.oauth_app_access_approved", Severity.MEDIUM, "OAuth app granted org access"),
    Hunt(
        "personal_access_token.access_granted",
        Severity.MEDIUM,
        "fine-grained token granted org access",
    ),
    # Access and roles
    Hunt("org.add_member", Severity.LOW, "member added"),
    Hunt("org.add_outside_collaborator", Severity.MEDIUM, "outside collaborator added"),
    Hunt("org.update_member", Severity.MEDIUM, "member role changed"),
    Hunt("repo.add_member", Severity.LOW, "collaborator added to a repo"),
    Hunt("role.create", Severity.MEDIUM, "custom role created"),
    Hunt("role.update", Severity.MEDIUM, "custom role changed"),
    # Exposure
    Hunt("repo.access", Severity.HIGH, "repository visibility changed"),
    Hunt("repo.create", Severity.LOW, "repository created"),
    Hunt("repo.transfer", Severity.HIGH, "repository transferred"),
    Hunt("repo.transfer_outgoing", Severity.HIGH, "repository transferred out of the org"),
    Hunt("repo.rename", Severity.LOW, "repository renamed"),
    # Defences turned off
    Hunt("repository_ruleset.destroy", Severity.HIGH, "ruleset deleted"),
    Hunt("protected_branch.destroy", Severity.HIGH, "branch protection removed"),
    Hunt("protected_branch.policy_override", Severity.MEDIUM, "branch protection bypassed"),
    Hunt(
        "repository_secret_scanning_push_protection.disable",
        Severity.HIGH,
        "push protection disabled on a repo",
    ),
    Hunt(
        "org.secret_scanning_push_protection_disable",
        Severity.HIGH,
        "push protection disabled for the org",
    ),
    Hunt("repository_secret_scanning.disable", Severity.HIGH, "secret scanning disabled"),
    Hunt("org.disable_two_factor_requirement", Severity.HIGH, "2FA requirement turned off"),
    Hunt("org.disable_saml", Severity.HIGH, "SAML SSO turned off"),
    Hunt(
        "org.set_default_workflow_permissions",
        Severity.MEDIUM,
        "default GITHUB_TOKEN permissions changed",
    ),
    # Covering tracks
    Hunt("workflows.delete_workflow_run", Severity.MEDIUM, "workflow run (and its logs) deleted"),
)


def run_hunts(api: Api, org: str, since: datetime) -> tuple[list[Finding], list[Gap]]:
    findings: list[Finding] = []
    day = since.date().isoformat()
    for hunt in HUNTS:
        result = api.paginate(
            f"/orgs/{org}/audit-log",
            {"phrase": f"action:{hunt.action} created:>={day}", "include": "all", "order": "desc"},
        )
        if isinstance(result, Denied):
            # One denial means the audit log as a whole is unavailable; don't repeat it 29 times.
            return [], [
                Gap(
                    "audit log",
                    "org",
                    result.status,
                    "the audit-log API needs GitHub Enterprise Cloud, org owner and the read:audit_log scope",
                )
            ]
        for event in result[:MAX_EVENTS_PER_HUNT]:
            when = parse_time(event.get("@timestamp") or event.get("created_at"))
            if when is not None and when < since:
                continue
            findings.append(
                Finding(
                    f"audit.{hunt.action}",
                    hunt.severity,
                    f"Audit log: {hunt.why}",
                    str(event.get("repo") or "organization"),
                    f"{event.get('actor') or 'unknown actor'} at {when.isoformat() if when else '?'}. Confirm the actor and the change were expected.",
                    {
                        k: event.get(k)
                        for k in (
                            "action",
                            "actor",
                            "user",
                            "repo",
                            "actor_ip",
                            "visibility",
                            "previous_visibility",
                            "name",
                            "config",
                            "integration",
                            "programmatic_access_type",
                            "token_id",
                            "_document_id",
                        )
                        if event.get(k) is not None
                    }
                    | {"timestamp": when.isoformat() if when else None},
                    IR_DOC,
                )
            )
        if len(result) > MAX_EVENTS_PER_HUNT:
            findings.append(
                Finding(
                    f"audit.{hunt.action}",
                    Severity.INFO,
                    f"Audit log: {len(result) - MAX_EVENTS_PER_HUNT} more '{hunt.action}' events not shown",
                    "organization",
                    "Narrow --since to see them all.",
                )
            )
    return findings, []
