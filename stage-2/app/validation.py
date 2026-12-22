"""Strict request and schema validation for Exposure Stage 2."""
from __future__ import annotations

import json
import re
from typing import Any

from fastapi import Request

from .models import ID_RE, PACKAGE_RE
from .versions import ECOSYSTEM_SET, parse_version

UNSIGNED_INT_RE = re.compile(r"0|[1-9][0-9]*")


class APIError(Exception):
    """Structured error mapped directly to the spec §4 error envelope."""

    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def validation_error(message: str) -> APIError:
    return APIError(422, "validation_failed", message)


def is_strict_int(value: Any) -> bool:
    return type(value) is int


def is_strict_str(value: Any) -> bool:
    return type(value) is str


def is_strict_bool(value: Any) -> bool:
    return type(value) is bool


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def parse_json_object(raw_body: bytes) -> dict[str, Any]:
    """Decode strict JSON and require a top-level JSON object."""
    if not raw_body:
        raise validation_error("request body is required")
    try:
        text = raw_body.decode("utf-8")
        data = json.loads(text, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise validation_error(f"malformed JSON body: {exc}") from None
    if type(data) is not dict:
        raise validation_error("request body must be a JSON object")
    return data


def canonical_json(data: Any) -> str:
    """Deterministic canonical JSON representation for idempotency & checksums."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def require_keys(
    obj: dict[str, Any],
    required: set[str],
    optional: set[str] | frozenset[str] = frozenset(),
    context: str = "body",
) -> None:
    keys = set(obj.keys())
    missing = required - keys
    if missing:
        raise validation_error(f"{context} missing required field(s): {sorted(missing)}")
    extra = keys - (required | optional)
    if extra:
        raise validation_error(f"{context} contains unknown field(s): {sorted(extra)}")


def validate_id(value: Any, field_name: str = "id") -> str:
    if not is_strict_str(value) or not ID_RE.fullmatch(value):
        raise validation_error(f"{field_name} must match id format")
    return value


def validate_package(value: Any, field_name: str = "package") -> str:
    if not is_strict_str(value) or not PACKAGE_RE.fullmatch(value):
        raise validation_error(f"{field_name} must match package name format")
    return value


def validate_ecosystem(value: Any, field_name: str = "ecosystem") -> str:
    if not is_strict_str(value) or value not in ECOSYSTEM_SET:
        raise validation_error(f"{field_name} must be one of plain, wren, heron, crane")
    return value


def extract_optional_ecosystem(obj: dict[str, Any], field_name: str = "ecosystem") -> str:
    if "ecosystem" not in obj:
        return "plain"
    return validate_ecosystem(obj["ecosystem"], field_name)


def validate_version(ecosystem: str, value: Any, field_name: str = "version") -> str:
    if not is_strict_str(value):
        raise validation_error(f"{field_name} must be a string")
    try:
        parse_version(ecosystem, value)
    except ValueError as exc:
        raise validation_error(f"{field_name}: {exc}") from None
    return value


def validate_non_empty_str(value: Any, field_name: str) -> str:
    if not is_strict_str(value) or len(value) == 0:
        raise validation_error(f"{field_name} must be a non-empty string")
    return value


def validate_day(value: Any, field_name: str = "day") -> int:
    if not is_strict_int(value) or value < 0:
        raise validation_error(f"{field_name} must be a non-negative integer")
    return value


def validate_int_range(value: Any, low: int, high: int, field_name: str) -> int:
    if not is_strict_int(value) or value < low or value > high:
        raise validation_error(f"{field_name} must be an integer between {low} and {high}")
    return value


def validate_windows(value: Any, field_name: str = "windows") -> list[int]:
    if type(value) is not list or len(value) == 0:
        raise validation_error(f"{field_name} must be a non-empty list")
    seen: set[int] = set()
    result: list[int] = []
    for item in value:
        if not is_strict_int(item) or item < 0 or item > 6:
            raise validation_error(f"{field_name} entries must be integers from 0 to 6")
        if item in seen:
            raise validation_error(f"{field_name} entries must be distinct")
        seen.add(item)
        result.append(item)
    return result


def validate_ranges(ecosystem: str, value: Any) -> list[dict[str, str | None]]:
    if type(value) is not list or len(value) < 1 or len(value) > 10:
        raise validation_error("ranges must be a list of 1 to 10 range objects")
    result: list[dict[str, str | None]] = []
    for idx, item in enumerate(value):
        if type(item) is not dict:
            raise validation_error(f"ranges[{idx}] must be an object")
        require_keys(item, {"introduced", "fixed"}, context=f"ranges[{idx}]")
        intro = item["introduced"]
        fixed = item["fixed"]
        if intro is not None:
            intro = validate_version(ecosystem, intro, f"ranges[{idx}].introduced")
        if fixed is not None:
            fixed = validate_version(ecosystem, fixed, f"ranges[{idx}].fixed")
        if intro is not None and fixed is not None:
            if not (parse_version(ecosystem, intro) < parse_version(ecosystem, fixed)):
                raise validation_error(f"ranges[{idx}].introduced must be older than fixed")
        result.append({"introduced": intro, "fixed": fixed})
    return result


def validate_idempotency_key(request: Request) -> str:
    """Spec §12: Idempotency-Key header of 1 to 200 characters."""
    values = request.headers.getlist("idempotency-key")
    if len(values) != 1:
        raise validation_error("Idempotency-Key header is required")
    key = values[0]
    if not key or len(key) > 200:
        raise validation_error("Idempotency-Key must be 1 to 200 characters")
    return key


def validate_reset_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(
        body,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
        context="reset",
    )
    feed_token = validate_non_empty_str(body["feed_token"], "feed_token")
    scanner_token = validate_non_empty_str(body["scanner_token"], "scanner_token")
    ops_token = validate_non_empty_str(body["ops_token"], "ops_token")

    used_tokens: set[str] = set()
    for name, tok in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
        if tok in used_tokens:
            raise validation_error(f"duplicate token in reset: {name}")
        used_tokens.add(tok)

    raw_teams = body["teams"]
    if type(raw_teams) is not list:
        raise validation_error("teams must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for idx, item in enumerate(raw_teams):
        if type(item) is not dict:
            raise validation_error(f"teams[{idx}] must be an object")
        require_keys(item, {"team_id", "token"}, context=f"teams[{idx}]")
        tid = validate_id(item["team_id"], f"teams[{idx}].team_id")
        tok = validate_non_empty_str(item["token"], f"teams[{idx}].token")
        if tid in team_ids:
            raise validation_error(f"duplicate team_id: {tid}")
        if tok in used_tokens:
            raise validation_error(f"duplicate token for team {tid}")
        team_ids.add(tid)
        used_tokens.add(tok)
        teams.append({"team_id": tid, "token": tok})

    raw_deps = body["deployments"]
    if type(raw_deps) is not list:
        raise validation_error("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for idx, item in enumerate(raw_deps):
        if type(item) is not dict:
            raise validation_error(f"deployments[{idx}] must be an object")
        require_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows"},
            context=f"deployments[{idx}]",
        )
        did = validate_id(item["deployment_id"], f"deployments[{idx}].deployment_id")
        tid = validate_id(item["team_id"], f"deployments[{idx}].team_id")
        if did in dep_ids:
            raise validation_error(f"duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise validation_error(f"deployments[{idx}].team_id references unknown team {tid}")
        crit = validate_int_range(item["criticality"], 1, 5, f"deployments[{idx}].criticality")
        windows = validate_windows(item["windows"], f"deployments[{idx}].windows")
        dep_ids.add(did)
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": windows,
            }
        )

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"day", "token"}, optional={"role", "team_id"}, context="token")
    has_role = "role" in body
    has_team = "team_id" in body
    if has_role == has_team:
        raise validation_error("body must contain exactly one of role or team_id")
    day = validate_day(body["day"])
    token = validate_non_empty_str(body["token"], "token")
    if has_role:
        role = body["role"]
        if not is_strict_str(role) or role not in ("feed", "scanner"):
            raise validation_error("role must be 'feed' or 'scanner'")
        return {"role": role, "token": token, "day": day}
    team_id = validate_id(body["team_id"], "team_id")
    return {"team_id": team_id, "token": token, "day": day}


def validate_release_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"package", "version", "day"}, optional={"ecosystem"}, context="release")
    eco = extract_optional_ecosystem(body)
    return {
        "ecosystem": eco,
        "package": validate_package(body["package"]),
        "version": validate_version(eco, body["version"]),
        "day": validate_day(body["day"]),
    }


def validate_yank_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"package", "version", "day"}, optional={"ecosystem"}, context="yank")
    eco = extract_optional_ecosystem(body)
    return {
        "ecosystem": eco,
        "package": validate_package(body["package"]),
        "version": validate_version(eco, body["version"]),
        "day": validate_day(body["day"]),
    }


def validate_freeze_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"deployment_id", "from", "until", "day"}, context="freeze")
    did = validate_id(body["deployment_id"], "deployment_id")
    day = validate_day(body["day"], "day")
    from_day = validate_day(body["from"], "from")
    until_day = validate_day(body["until"], "until")
    if from_day < day:
        raise validation_error("from must be at least day")
    if until_day < from_day:
        raise validation_error("until must be at least from")
    return {
        "deployment_id": did,
        "from": from_day,
        "until": until_day,
        "day": day,
    }


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(
        body,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        optional={"ecosystem"},
        context="advisory",
    )
    eco = extract_optional_ecosystem(body)
    return {
        "advisory_id": validate_id(body["advisory_id"], "advisory_id"),
        "ecosystem": eco,
        "package": validate_package(body["package"]),
        "ranges": validate_ranges(eco, body["ranges"]),
        "severity": validate_int_range(body["severity"], 0, 100, "severity"),
        "likelihood": validate_int_range(body["likelihood"], 0, 1000, "likelihood"),
        "day": validate_day(body["day"]),
    }


def validate_exploited_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"day"}, context="exploited")
    return {"day": validate_day(body["day"])}


def validate_scan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"day", "packages"}, context="scan")
    day = validate_day(body["day"])
    raw_packages = body["packages"]
    if type(raw_packages) is not list:
        raise validation_error("packages must be a list")
    seen_pkgs: set[tuple[str, str]] = set()
    packages: list[dict[str, str]] = []
    for idx, item in enumerate(raw_packages):
        if type(item) is not dict:
            raise validation_error(f"packages[{idx}] must be an object")
        require_keys(
            item,
            {"package", "version"},
            optional={"ecosystem"},
            context=f"packages[{idx}]",
        )
        eco = extract_optional_ecosystem(item, f"packages[{idx}].ecosystem")
        pkg = validate_package(item["package"], f"packages[{idx}].package")
        ver = validate_version(eco, item["version"], f"packages[{idx}].version")
        key = (eco, pkg)
        if key in seen_pkgs:
            raise validation_error(f"duplicate package in scan: {eco} {pkg}")
        seen_pkgs.add(key)
        packages.append({"ecosystem": eco, "package": pkg, "version": ver})
    return {"day": day, "packages": packages}


def validate_change_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"day"}, optional={"criticality", "windows"}, context="change")
    if "criticality" not in body and "windows" not in body:
        raise validation_error("change must include at least one of criticality or windows")
    result: dict[str, Any] = {"day": validate_day(body["day"])}
    if "criticality" in body:
        result["criticality"] = validate_int_range(body["criticality"], 1, 5, "criticality")
    if "windows" in body:
        result["windows"] = validate_windows(body["windows"])
    return result


def validate_plan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_keys(body, {"day", "slots"}, context="plan")
    return {
        "day": validate_day(body["day"]),
        "slots": validate_int_range(body["slots"], 0, 1000, "slots"),
    }


def validate_exposures_query(
    request: Request,
) -> tuple[str | None, str | None, int, tuple[str, str] | None]:
    """Validate query parameters for GET /exposures.

    Returns (deployment_id_or_None, ecosystem_or_None, limit, after_tuple_or_None).
    Note: deployment_id existence/ownership is checked after query validation (404).
    """
    params = request.query_params
    for name in ("deployment_id", "ecosystem", "limit", "after"):
        if len(params.getlist(name)) > 1:
            raise validation_error(f"duplicate query parameter: {name}")

    ecosystem: str | None = None
    if "ecosystem" in params:
        ecosystem = validate_ecosystem(params["ecosystem"], "ecosystem")

    limit = 100
    if "limit" in params:
        raw_limit = params["limit"]
        if not UNSIGNED_INT_RE.fullmatch(raw_limit):
            raise validation_error("limit must be an integer between 1 and 500")
        limit = int(raw_limit)
        if limit < 1 or limit > 500:
            raise validation_error("limit must be an integer between 1 and 500")

    after_tuple: tuple[str, str] | None = None
    if "after" in params:
        raw_after = params["after"]
        parts = raw_after.split("/")
        if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
            raise validation_error("after must be <deployment_id>/<advisory_id>")
        after_tuple = (parts[0], parts[1])

    deployment_id = params.get("deployment_id")
    return deployment_id, ecosystem, limit, after_tuple
