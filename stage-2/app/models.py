"""Domain models and exact arithmetic rules for Exposure Stage 2."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .versions import VersionKey, parse_version

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")

SEVERITY_BANDS: tuple[tuple[int, int], ...] = (
    (90, 7),
    (70, 30),
    (40, 90),
    (0, 180),
)

PkgKey = tuple[str, str]  # (ecosystem, package)
ParsedRange = tuple[VersionKey | None, VersionKey | None]


def parse_ranges(ecosystem: str, ranges: list[dict[str, str | None]]) -> tuple[ParsedRange, ...]:
    """Pre-parse a list of validated range dicts into VersionKey pairs for `ecosystem`."""
    return tuple(
        (
            parse_version(ecosystem, r["introduced"]) if r["introduced"] is not None else None,
            parse_version(ecosystem, r["fixed"]) if r["fixed"] is not None else None,
        )
        for r in ranges
    )


def version_in_ranges(ver_key: VersionKey, parsed_ranges: tuple[ParsedRange, ...]) -> bool:
    """Return True if parsed version key lies inside any of the parsed ranges."""
    for intro, fixed in parsed_ranges:
        if (intro is None or ver_key >= intro) and (fixed is None or ver_key < fixed):
            return True
    return False


def compute_fix_by(opened_day: int, severity: int) -> int:
    """Spec §9: fix_by day from opened_day and advisory severity."""
    for floor, days in SEVERITY_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def exposure_weight(
    criticality: int,
    severity: int,
    exploited_day: int | None,
    day: int,
    fix_by: int,
) -> int:
    """Spec §11: exact integer weight of an open exposure on `day`."""
    exploited_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    overdue_mult = 5 if day > fix_by else 1
    return criticality * severity * exploited_mult * overdue_mult


@dataclass
class Release:
    ecosystem: str
    package: str
    version: str
    version_key: VersionKey
    canonical_key: str
    day: int
    yanked_day: int | None = None

    @property
    def pkg_key(self) -> PkgKey:
        return (self.ecosystem, self.package)

    def to_dict(self) -> dict:
        return {
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "day": self.day,
        }


@dataclass
class Freeze:
    deployment_id: str
    from_day: int
    until_day: int
    day: int

    def to_dict(self) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "from": self.from_day,
            "until": self.until_day,
            "day": self.day,
        }


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[PkgKey, str]
    last_scan_day: int | None

    def to_dict(self) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"ecosystem": eco, "package": pkg, "version": ver}
                for (eco, pkg), ver in sorted(self.packages.items())
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass
class Advisory:
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list[dict[str, str | None]]
    parsed_ranges: tuple[ParsedRange, ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None

    @property
    def pkg_key(self) -> PkgKey:
        return (self.ecosystem, self.package)

    def to_dict(self) -> dict:
        return {
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "ranges": [dict(r) for r in self.ranges],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass
class Exposure:
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    opened_day: int
    fix_by: int

    @property
    def pkg_key(self) -> PkgKey:
        return (self.ecosystem, self.package)

    def to_dict(self, exploited: bool, highest_accepted_day: int) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "advisory_id": self.advisory_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "opened_day": self.opened_day,
            "fix_by": self.fix_by,
            "exploited": exploited,
            "overdue": highest_accepted_day > self.fix_by,
        }


@dataclass
class Plan:
    day: int
    slots: int
    upgrades: list[dict[str, str]]

    def to_dict(self) -> dict:
        return {
            "day": self.day,
            "slots": self.slots,
            "upgrades": [dict(u) for u in self.upgrades],
        }


@dataclass(frozen=True)
class IdempotencyRecord:
    caller_id: str
    key: str
    method: str
    path: str
    body_canonical: str
    status_code: int
    response_json: str
