"""Data model: inventory items, snapshots and findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import IntEnum
from typing import Any

SNAPSHOT_SCHEMA = 1


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.upper()]
        except KeyError:
            choices = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from None


@dataclass(frozen=True)
class Item:
    """One persistence point or access grant found in the organization.

    ``key`` identifies the item across snapshots, so a diff can tell new items from old ones.
    ``scope`` is ``"org"`` or a repository's full name.
    """

    kind: str
    key: str
    scope: str
    attrs: dict[str, Any] = field(default_factory=dict)

    @property
    def ident(self) -> str:
        return f"{self.kind}|{self.scope}|{self.key}"

    @property
    def label(self) -> str:
        name = self.attrs.get("name") or self.attrs.get("login") or self.attrs.get("path")
        return str(name) if name else self.key


@dataclass(frozen=True)
class Gap:
    """Something orgsweep could not read, so the sweep did not cover it."""

    what: str
    scope: str
    status: int
    hint: str


@dataclass
class Snapshot:
    org: str
    taken_at: str
    tool_version: str
    items: list[Item] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    # Raw workflow text by "repo:path". Used for checks, never written to snapshot files.
    workflow_text: dict[str, str] = field(default_factory=dict, repr=False)

    def by_kind(self, kind: str) -> list[Item]:
        return [i for i in self.items if i.kind == kind]

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": SNAPSHOT_SCHEMA,
            "tool": "orgsweep",
            "tool_version": self.tool_version,
            "org": self.org,
            "taken_at": self.taken_at,
            "items": [asdict(i) for i in sorted(self.items, key=lambda i: i.ident)],
            "gaps": [asdict(g) for g in self.gaps],
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Snapshot:
        if data.get("tool") != "orgsweep" or data.get("schema") != SNAPSHOT_SCHEMA:
            raise ValueError("not an orgsweep snapshot (or written by an incompatible version)")
        return cls(
            org=data["org"],
            taken_at=data["taken_at"],
            tool_version=data.get("tool_version", "?"),
            items=[Item(**i) for i in data["items"]],
            gaps=[Gap(**g) for g in data.get("gaps", [])],
        )


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    title: str
    target: str
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    reference: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity.label,
            "title": self.title,
            "target": self.target,
            "detail": self.detail,
            "evidence": self.evidence,
            "reference": self.reference,
        }


def now_utc() -> datetime:
    return datetime.now(UTC)


def parse_time(value: Any) -> datetime | None:
    """Parse GitHub timestamps: ISO 8601 strings or audit-log epoch milliseconds."""
    if value is None or value == "":
        return None
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value / 1000, UTC)
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
