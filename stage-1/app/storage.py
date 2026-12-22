"""Durable SQLite WAL storage and validated export/import for Exposure Stage 1."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from typing import Any

from .models import (
    Advisory,
    Deployment,
    Exposure,
    IdempotencyRecord,
    Plan,
    parse_ranges,
)
from .validation import (
    canonical_json,
    is_strict_int,
    is_strict_str,
    require_keys,
    validate_day,
    validate_id,
    validate_int_range,
    validate_non_empty_str,
    validate_package,
    validate_ranges,
    validate_version,
    validate_windows,
    validation_error,
)

EXPORT_FORMAT = "exposure-stage-1-export-v1"
EXPORT_DOMAIN = b"exposure-stage-1-export-checksum-v1:"


def compute_export_checksum(state_payload: dict[str, Any]) -> str:
    raw = EXPORT_DOMAIN + canonical_json(state_payload).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class Storage:
    """Single-connection SQLite WAL store with atomic transactions."""

    def __init__(self, data_dir: str):
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "exposure.db")
        self.conn = sqlite3.connect(
            self.db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = NORMAL;")
        self.conn.execute("PRAGMA busy_timeout = 5000;")
        self.conn.execute("PRAGMA wal_autocheckpoint = 200;")
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        statements = (
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                packages_json TEXT NOT NULL,
                last_scan_day TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS tokens (
                token TEXT PRIMARY KEY,
                caller_id TEXT NOT NULL,
                active INTEGER NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS releases (
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day TEXT NOT NULL,
                PRIMARY KEY (package, version)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day TEXT NOT NULL,
                exploited_day TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day TEXT NOT NULL,
                fix_by TEXT NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS plans (
                day TEXT PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL,
                key TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                body_canonical TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                PRIMARY KEY (caller_id, key)
            );
            """,
        )
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            for stmt in statements:
                cur.execute(stmt)
            cur.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('highest_accepted_day', '0');"
            )
            cur.execute("COMMIT;")
        except Exception:
            if self.conn.in_transaction:
                cur.execute("ROLLBACK;")
            raise

    def load_all(self) -> dict[str, Any]:
        """Load the full durable state from SQLite."""
        cur = self.conn.cursor()
        row = cur.execute(
            "SELECT value FROM meta WHERE key = 'highest_accepted_day';"
        ).fetchone()
        highest_accepted_day = int(row[0]) if row else 0

        teams = [r[0] for r in cur.execute("SELECT team_id FROM teams ORDER BY team_id;")]

        deployments: dict[str, Deployment] = {}
        for did, tid, crit, w_json, p_json, last_scan in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day "
            "FROM deployments ORDER BY deployment_id;"
        ):
            deployments[did] = Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=json.loads(w_json),
                packages=json.loads(p_json),
                last_scan_day=int(last_scan) if last_scan is not None else None,
            )

        active_tokens: dict[str, str] = {}
        used_tokens: set[str] = set()
        for tok, caller_id, active in cur.execute(
            "SELECT token, caller_id, active FROM tokens;"
        ):
            used_tokens.add(tok)
            if active:
                active_tokens[tok] = caller_id

        releases: dict[str, dict[str, int]] = {}
        for pkg, ver, day in cur.execute(
            "SELECT package, version, day FROM releases;"
        ):
            releases.setdefault(pkg, {})[ver] = int(day)

        advisories: dict[str, Advisory] = {}
        for aid, pkg, r_json, sev, lik, pub_day, exp_day in cur.execute(
            "SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day "
            "FROM advisories ORDER BY advisory_id;"
        ):
            ranges = json.loads(r_json)
            advisories[aid] = Advisory(
                advisory_id=aid,
                package=pkg,
                ranges=ranges,
                parsed_ranges=parse_ranges(ranges),
                severity=sev,
                likelihood=lik,
                published_day=int(pub_day),
                exploited_day=int(exp_day) if exp_day is not None else None,
            )

        exposures: dict[tuple[str, str], Exposure] = {}
        for did, aid, pkg, ver, opened, fby in cur.execute(
            "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by "
            "FROM exposures ORDER BY deployment_id, advisory_id;"
        ):
            exposures[(did, aid)] = Exposure(
                deployment_id=did,
                advisory_id=aid,
                package=pkg,
                version=ver,
                opened_day=int(opened),
                fix_by=int(fby),
            )

        plans: dict[int, Plan] = {}
        for day, slots, u_json in cur.execute(
            "SELECT day, slots, upgrades_json FROM plans;"
        ):
            day_int = int(day)
            plans[day_int] = Plan(day=day_int, slots=slots, upgrades=json.loads(u_json))

        idempotency: dict[tuple[str, str], IdempotencyRecord] = {}
        for caller_id, key, method, path, body_c, status_code, resp_json in cur.execute(
            "SELECT caller_id, key, method, path, body_canonical, status_code, response_json "
            "FROM idempotency;"
        ):
            idempotency[(caller_id, key)] = IdempotencyRecord(
                caller_id=caller_id,
                key=key,
                method=method,
                path=path,
                body_canonical=body_c,
                status_code=status_code,
                response_json=resp_json,
            )

        return {
            "highest_accepted_day": highest_accepted_day,
            "teams": set(teams),
            "deployments": deployments,
            "active_tokens": active_tokens,
            "used_tokens": used_tokens,
            "releases": releases,
            "advisories": advisories,
            "exposures": exposures,
            "plans": plans,
            "idempotency": idempotency,
        }

    def execute_tx(self, fn) -> None:
        """Run a callable receiving a sqlite3.Cursor inside a single IMMEDIATE transaction."""
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            fn(cur)
            cur.execute("COMMIT;")
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    def clear_all_in_tx(self, cur: sqlite3.Cursor) -> None:
        for table in (
            "teams",
            "deployments",
            "tokens",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
        ):
            cur.execute(f"DELETE FROM {table};")

    def save_idempotency_in_tx(self, cur: sqlite3.Cursor, rec: IdempotencyRecord) -> None:
        cur.execute(
            "INSERT INTO idempotency "
            "(caller_id, key, method, path, body_canonical, status_code, response_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?);",
            (
                rec.caller_id,
                rec.key,
                rec.method,
                rec.path,
                rec.body_canonical,
                rec.status_code,
                rec.response_json,
            ),
        )

    def set_highest_day_in_tx(self, cur: sqlite3.Cursor, day: int) -> None:
        cur.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_accepted_day', ?);",
            (str(day),),
        )


def validate_import_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate an exported document produced by GET /_test/export."""
    require_keys(doc, {"format", "checksum", "state"}, context="import")
    if doc["format"] != EXPORT_FORMAT:
        raise validation_error("unsupported or foreign export format")
    checksum = doc["checksum"]
    if not is_strict_str(checksum):
        raise validation_error("invalid export checksum")
    state = doc["state"]
    if type(state) is not dict:
        raise validation_error("import state must be an object")

    expected = compute_export_checksum(state)
    if not hmac.compare_digest(checksum, expected):
        raise validation_error("export checksum mismatch")

    require_keys(
        state,
        {
            "highest_accepted_day",
            "teams",
            "deployments",
            "tokens",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
        },
        context="import.state",
    )

    highest_day = validate_day(state["highest_accepted_day"], "highest_accepted_day")

    # Validate teams
    raw_teams = state["teams"]
    if type(raw_teams) is not list:
        raise validation_error("teams must be a list")
    teams: set[str] = set()
    for t in raw_teams:
        tid = validate_id(t, "teams[]")
        if tid in teams:
            raise validation_error(f"duplicate team {tid}")
        teams.add(tid)

    # Validate releases
    raw_releases = state["releases"]
    if type(raw_releases) is not list:
        raise validation_error("releases must be a list")
    releases: list[tuple[str, str, int]] = []
    release_set: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_releases):
        if type(item) is not dict:
            raise validation_error(f"releases[{idx}] must be an object")
        require_keys(item, {"package", "version", "day"}, context=f"releases[{idx}]")
        pkg = validate_package(item["package"], f"releases[{idx}].package")
        ver = validate_version(item["version"], f"releases[{idx}].version")
        day = validate_day(item["day"], f"releases[{idx}].day")
        if (pkg, ver) in release_set:
            raise validation_error(f"duplicate release {pkg} {ver}")
        release_set.add((pkg, ver))
        releases.append((pkg, ver, day))

    # Validate deployments
    raw_deps = state["deployments"]
    if type(raw_deps) is not list:
        raise validation_error("deployments must be a list")
    deployments: list[Deployment] = []
    dep_ids: set[str] = set()
    for idx, item in enumerate(raw_deps):
        if type(item) is not dict:
            raise validation_error(f"deployments[{idx}] must be an object")
        require_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
            context=f"deployments[{idx}]",
        )
        did = validate_id(item["deployment_id"], f"deployments[{idx}].deployment_id")
        tid = validate_id(item["team_id"], f"deployments[{idx}].team_id")
        if did in dep_ids:
            raise validation_error(f"duplicate deployment {did}")
        if tid not in teams:
            raise validation_error(f"deployment {did} references unknown team {tid}")
        crit = validate_int_range(item["criticality"], 1, 5, f"deployments[{idx}].criticality")
        windows = validate_windows(item["windows"], f"deployments[{idx}].windows")
        raw_pkgs = item["packages"]
        if type(raw_pkgs) is not dict:
            raise validation_error(f"deployments[{idx}].packages must be an object")
        pkgs: dict[str, str] = {}
        for k, v in raw_pkgs.items():
            pkg = validate_package(k, f"deployments[{idx}].packages key")
            ver = validate_version(v, f"deployments[{idx}].packages[{k}]")
            if (pkg, ver) not in release_set:
                raise validation_error(f"deployment {did} runs unreleased {pkg} {ver}")
            pkgs[pkg] = ver
        last_scan = item["last_scan_day"]
        if last_scan is not None:
            last_scan = validate_day(last_scan, f"deployments[{idx}].last_scan_day")
        dep_ids.add(did)
        deployments.append(
            Deployment(
                deployment_id=did,
                team_id=tid,
                criticality=crit,
                windows=windows,
                packages=pkgs,
                last_scan_day=last_scan,
            )
        )

    # Validate tokens
    raw_tokens = state["tokens"]
    if type(raw_tokens) is not list:
        raise validation_error("tokens must be a list")
    tokens: list[tuple[str, str, int]] = []
    seen_tokens: set[str] = set()
    active_callers: set[str] = set()
    for idx, item in enumerate(raw_tokens):
        if type(item) is not dict:
            raise validation_error(f"tokens[{idx}] must be an object")
        require_keys(item, {"token", "caller_id", "active"}, context=f"tokens[{idx}]")
        tok = validate_non_empty_str(item["token"], f"tokens[{idx}].token")
        caller_id = validate_non_empty_str(item["caller_id"], f"tokens[{idx}].caller_id")
        active = item["active"]
        if type(active) is not bool:
            raise validation_error(f"tokens[{idx}].active must be boolean")
        if caller_id not in ("feed", "scanner", "ops"):
            if not caller_id.startswith("team:") or caller_id[5:] not in teams:
                raise validation_error(f"tokens[{idx}].caller_id is invalid: {caller_id}")
        if tok in seen_tokens:
            raise validation_error("duplicate token in import")
        if active:
            if caller_id in active_callers:
                raise validation_error(f"multiple active tokens for caller {caller_id}")
            active_callers.add(caller_id)
        seen_tokens.add(tok)
        tokens.append((tok, caller_id, 1 if active else 0))

    # Validate advisories
    raw_advs = state["advisories"]
    if type(raw_advs) is not list:
        raise validation_error("advisories must be a list")
    advisories: list[Advisory] = []
    adv_ids: set[str] = set()
    for idx, item in enumerate(raw_advs):
        if type(item) is not dict:
            raise validation_error(f"advisories[{idx}] must be an object")
        require_keys(
            item,
            {
                "advisory_id",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            },
            context=f"advisories[{idx}]",
        )
        aid = validate_id(item["advisory_id"], f"advisories[{idx}].advisory_id")
        if aid in adv_ids:
            raise validation_error(f"duplicate advisory {aid}")
        pkg = validate_package(item["package"], f"advisories[{idx}].package")
        ranges = validate_ranges(item["ranges"])
        sev = validate_int_range(item["severity"], 0, 100, f"advisories[{idx}].severity")
        lik = validate_int_range(item["likelihood"], 0, 1000, f"advisories[{idx}].likelihood")
        pub_day = validate_day(item["published_day"], f"advisories[{idx}].published_day")
        exp_day = item["exploited_day"]
        if exp_day is not None:
            exp_day = validate_day(exp_day, f"advisories[{idx}].exploited_day")
        adv_ids.add(aid)
        advisories.append(
            Advisory(
                advisory_id=aid,
                package=pkg,
                ranges=ranges,
                parsed_ranges=parse_ranges(ranges),
                severity=sev,
                likelihood=lik,
                published_day=pub_day,
                exploited_day=exp_day,
            )
        )

    # Validate exposures
    raw_exps = state["exposures"]
    if type(raw_exps) is not list:
        raise validation_error("exposures must be a list")
    exposures: list[Exposure] = []
    seen_exps: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_exps):
        if type(item) is not dict:
            raise validation_error(f"exposures[{idx}] must be an object")
        require_keys(
            item,
            {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
            context=f"exposures[{idx}]",
        )
        did = validate_id(item["deployment_id"], f"exposures[{idx}].deployment_id")
        aid = validate_id(item["advisory_id"], f"exposures[{idx}].advisory_id")
        if did not in dep_ids or aid not in adv_ids:
            raise validation_error(f"exposure ({did}, {aid}) references unknown entity")
        if (did, aid) in seen_exps:
            raise validation_error(f"duplicate exposure ({did}, {aid})")
        pkg = validate_package(item["package"], f"exposures[{idx}].package")
        ver = validate_version(item["version"], f"exposures[{idx}].version")
        opened = validate_day(item["opened_day"], f"exposures[{idx}].opened_day")
        fby = validate_day(item["fix_by"], f"exposures[{idx}].fix_by")
        seen_exps.add((did, aid))
        exposures.append(
            Exposure(
                deployment_id=did,
                advisory_id=aid,
                package=pkg,
                version=ver,
                opened_day=opened,
                fix_by=fby,
            )
        )

    # Validate plans
    raw_plans = state["plans"]
    if type(raw_plans) is not list:
        raise validation_error("plans must be a list")
    plans: list[Plan] = []
    seen_plan_days: set[int] = set()
    for idx, item in enumerate(raw_plans):
        if type(item) is not dict:
            raise validation_error(f"plans[{idx}] must be an object")
        require_keys(item, {"day", "slots", "upgrades"}, context=f"plans[{idx}]")
        pday = validate_day(item["day"], f"plans[{idx}].day")
        if pday in seen_plan_days:
            raise validation_error(f"duplicate plan day {pday}")
        pslots = validate_int_range(item["slots"], 0, 1000, f"plans[{idx}].slots")
        raw_upgrades = item["upgrades"]
        if type(raw_upgrades) is not list:
            raise validation_error(f"plans[{idx}].upgrades must be a list")
        upgrades: list[dict[str, str]] = []
        for u_idx, u in enumerate(raw_upgrades):
            if type(u) is not dict:
                raise validation_error(f"plans[{idx}].upgrades[{u_idx}] must be an object")
            require_keys(
                u,
                {"deployment_id", "package", "version"},
                context=f"plans[{idx}].upgrades[{u_idx}]",
            )
            upgrades.append(
                {
                    "deployment_id": validate_id(u["deployment_id"]),
                    "package": validate_package(u["package"]),
                    "version": validate_version(u["version"]),
                }
            )
        seen_plan_days.add(pday)
        plans.append(Plan(day=pday, slots=pslots, upgrades=upgrades))

    # Validate idempotency
    raw_idem = state["idempotency"]
    if type(raw_idem) is not list:
        raise validation_error("idempotency must be a list")
    idempotency: list[IdempotencyRecord] = []
    seen_idem: set[tuple[str, str]] = set()
    for idx, item in enumerate(raw_idem):
        if type(item) is not dict:
            raise validation_error(f"idempotency[{idx}] must be an object")
        require_keys(
            item,
            {
                "caller_id",
                "key",
                "method",
                "path",
                "body_canonical",
                "status_code",
                "response_json",
            },
            context=f"idempotency[{idx}]",
        )
        caller_id = validate_non_empty_str(item["caller_id"], f"idempotency[{idx}].caller_id")
        key = validate_non_empty_str(item["key"], f"idempotency[{idx}].key")
        if (caller_id, key) in seen_idem:
            raise validation_error(f"duplicate idempotency key ({caller_id}, {key})")
        method = validate_non_empty_str(item["method"], f"idempotency[{idx}].method")
        path = validate_non_empty_str(item["path"], f"idempotency[{idx}].path")
        body_c = item["body_canonical"]
        resp_j = item["response_json"]
        status_code = item["status_code"]
        if not is_strict_str(body_c) or not is_strict_str(resp_j) or not is_strict_int(status_code):
            raise validation_error(f"invalid idempotency[{idx}] field types")
        seen_idem.add((caller_id, key))
        idempotency.append(
            IdempotencyRecord(
                caller_id=caller_id,
                key=key,
                method=method,
                path=path,
                body_canonical=body_c,
                status_code=status_code,
                response_json=resp_j,
            )
        )

    return {
        "highest_accepted_day": highest_day,
        "teams": teams,
        "deployments": deployments,
        "tokens": tokens,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
        "plans": plans,
        "idempotency": idempotency,
    }
