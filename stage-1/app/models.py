"""Domain models and exact arithmetic rules for Exposure Stage 1."""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")

SEVERITY_BANDS: tuple[tuple[int, int], ...] = (
    (90, 7),
    (70, 30),
    (40, 90),
    (0, 180),
)

VersionTuple = tuple[int, int, int]
ParsedRange = tuple[VersionTuple | None, VersionTuple | None]


@functools.lru_cache(maxsize=None)
def parse_version(text: str) -> VersionTuple:
    """Parse a valid MAJOR.MINOR.PATCH version into a comparable integer tuple."""
    match = VERSION_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def parse_ranges(ranges: list[dict[str, str | None]]) -> tuple[ParsedRange, ...]:
    """Pre-parse a list of validated range dicts into tuple pairs."""
    return tuple(
        (
            parse_version(r["introduced"]) if r["introduced"] is not None else None,
            parse_version(r["fixed"]) if r["fixed"] is not None else None,
        )
        for r in ranges
    )


def version_in_ranges(ver: VersionTuple, parsed_ranges: tuple[ParsedRange, ...]) -> bool:
    """Return True if version tuple lies inside any of the parsed ranges."""
    for intro, fixed in parsed_ranges:
        if (intro is None or ver >= intro) and (fixed is None or ver < fixed):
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
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[str, str]
    last_scan_day: int | None

    def to_dict(self) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [
                {"package": pkg, "version": ver}
                for pkg, ver in sorted(self.packages.items())
            ],
            "last_scan_day": self.last_scan_day,
        }


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges: list[dict[str, str | None]]
    parsed_ranges: tuple[ParsedRange, ...]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None

    def to_dict(self) -> dict:
        return {
            "advisory_id": self.advisory_id,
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
    package: str
    version: str
    opened_day: int
    fix_by: int

    def to_dict(self, exploited: bool, highest_accepted_day: int) -> dict:
        return {
            "deployment_id": self.deployment_id,
            "advisory_id": self.advisory_id,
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
