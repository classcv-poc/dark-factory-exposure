"""Authoritative in-memory state backed by durable SQLite WAL write-through."""
from __future__ import annotations

import bisect
import json
import threading
from typing import Any

from .models import (
    Advisory,
    Deployment,
    Exposure,
    IdempotencyRecord,
    Plan,
    VersionTuple,
    compute_fix_by,
    exposure_weight,
    parse_ranges,
    parse_version,
    version_in_ranges,
)
from .planner import build_plan
from .storage import (
    EXPORT_FORMAT,
    Storage,
    compute_export_checksum,
    validate_import_document,
)
from .validation import APIError, canonical_json


class ServiceState:
    """Thread-safe, write-through persistent state for Exposure Stage 1."""

    def __init__(self, data_dir: str):
        self.lock = threading.RLock()
        self.storage = Storage(data_dir)

        self.highest_accepted_day: int = 0
        self.teams: set[str] = set()
        self.deployments: dict[str, Deployment] = {}
        self.active_tokens: dict[str, str] = {}       # token -> caller_id
        self.caller_token: dict[str, str] = {}        # caller_id -> active token
        self.used_tokens: set[str] = set()            # all tokens ever held
        self.releases: dict[str, dict[str, int]] = {}  # pkg -> {ver: day}
        self.sorted_releases: dict[str, list[tuple[VersionTuple, str]]] = {}
        self.advisories: dict[str, Advisory] = {}
        self.advisories_by_package: dict[str, list[str]] = {}
        self.pkg_ver_advisories: dict[tuple[str, str], set[str]] = {}
        self.deployments_by_package: dict[str, set[str]] = {}
        self.exposures: dict[tuple[str, str], Exposure] = {}
        self.exposures_by_dep: dict[str, dict[str, Exposure]] = {}
        self.plans: dict[int, Plan] = {}
        self.idempotency: dict[tuple[str, str], IdempotencyRecord] = {}

        self._load_from_storage()

    def close(self) -> None:
        with self.lock:
            self.storage.close()

    def _load_from_storage(self) -> None:
        raw = self.storage.load_all()
        self.highest_accepted_day = raw["highest_accepted_day"]
        self.teams = raw["teams"]
        self.deployments = raw["deployments"]
        self.active_tokens = raw["active_tokens"]
        self.used_tokens = raw["used_tokens"]
        self.releases = raw["releases"]
        self.advisories = raw["advisories"]
        self.exposures = raw["exposures"]
        self.plans = raw["plans"]
        self.idempotency = raw["idempotency"]
        self._rebuild_indexes()

    def _rebuild_indexes(self) -> None:
        self.caller_token = {caller: tok for tok, caller in self.active_tokens.items()}

        self.sorted_releases = {}
        for pkg, vers in self.releases.items():
            pairs = [(parse_version(v), v) for v in vers]
            pairs.sort()
            self.sorted_releases[pkg] = pairs

        self.advisories_by_package = {}
        for aid, adv in self.advisories.items():
            self.advisories_by_package.setdefault(adv.package, []).append(aid)

        self.pkg_ver_advisories = {}
        for pkg, pairs in self.sorted_releases.items():
            pkg_advs = [self.advisories[aid] for aid in self.advisories_by_package.get(pkg, ())]
            for v_tuple, v_str in pairs:
                covered = {
                    adv.advisory_id
                    for adv in pkg_advs
                    if version_in_ranges(v_tuple, adv.parsed_ranges)
                }
                self.pkg_ver_advisories[(pkg, v_str)] = covered

        self.deployments_by_package = {}
        for did, dep in self.deployments.items():
            for pkg in dep.packages:
                self.deployments_by_package.setdefault(pkg, set()).add(did)

        self.exposures_by_dep = {did: {} for did in self.deployments}
        for (did, aid), exp in self.exposures.items():
            self.exposures_by_dep.setdefault(did, {})[aid] = exp

    # ---- Auth & Idempotency helpers -----------------------------------------------------

    def authenticate(self, auth_header: str | None) -> str:
        """Step 1: validate Authorization: Bearer <token> -> caller_id."""
        if not auth_header or not auth_header.startswith("Bearer "):
            raise APIError(401, "unauthenticated", "missing or invalid bearer token")
        token = auth_header[7:]
        if not token:
            raise APIError(401, "unauthenticated", "missing bearer token")
        caller_id = self.active_tokens.get(token)
        if caller_id is None:
            raise APIError(401, "unauthenticated", "unknown or revoked token")
        return caller_id

    def check_idempotency(
        self,
        caller_id: str,
        key: str,
        method: str,
        path: str,
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]] | None:
        """Step 5: check repeated idempotency key BEFORE stale_time."""
        rec = self.idempotency.get((caller_id, key))
        if rec is None:
            return None
        if rec.method == method and rec.path == path and rec.body_canonical == body_canonical:
            return rec.status_code, json.loads(rec.response_json)
        raise APIError(
            409,
            "idempotency_key_reuse",
            "idempotency key already used for a different request",
        )

    def _record_refusal(
        self,
        caller_id: str,
        key: str,
        method: str,
        path: str,
        body_canonical: str,
        status_code: int,
        code: str,
        message: str,
    ) -> tuple[int, dict[str, Any]]:
        payload = {"error": {"code": code, "message": message}}
        resp_json = canonical_json(payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method=method,
            path=path,
            body_canonical=body_canonical,
            status_code=status_code,
            response_json=resp_json,
        )
        self.storage.execute_tx(lambda cur: self.storage.save_idempotency_in_tx(cur, rec))
        self.idempotency[(caller_id, key)] = rec
        return status_code, payload

    # ---- /_test/reset, /_test/export, /_test/import ------------------------------------

    def reset(self, validated: dict[str, Any]) -> None:
        with self.lock:
            teams = {t["team_id"] for t in validated["teams"]}
            deployments: dict[str, Deployment] = {}
            for d in validated["deployments"]:
                deployments[d["deployment_id"]] = Deployment(
                    deployment_id=d["deployment_id"],
                    team_id=d["team_id"],
                    criticality=d["criticality"],
                    windows=list(d["windows"]),
                    packages={},
                    last_scan_day=None,
                )

            token_rows: list[tuple[str, str, int]] = [
                (validated["feed_token"], "feed", 1),
                (validated["scanner_token"], "scanner", 1),
                (validated["ops_token"], "ops", 1),
            ]
            for t in validated["teams"]:
                token_rows.append((t["token"], f"team:{t['team_id']}", 1))

            def _tx(cur):
                self.storage.clear_all_in_tx(cur)
                self.storage.set_highest_day_in_tx(cur, 0)
                cur.executemany(
                    "INSERT INTO teams (team_id) VALUES (?);",
                    [(tid,) for tid in sorted(teams)],
                )
                cur.executemany(
                    "INSERT INTO deployments "
                    "(deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?, ?);",
                    [
                        (
                            dep.deployment_id,
                            dep.team_id,
                            dep.criticality,
                            json.dumps(dep.windows),
                            "{}",
                            None,
                        )
                        for dep in deployments.values()
                    ],
                )
                cur.executemany(
                    "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, ?);",
                    token_rows,
                )

            self.storage.execute_tx(_tx)

            # Commit succeeded -> replace in-memory state
            self.highest_accepted_day = 0
            self.teams = teams
            self.deployments = deployments
            self.active_tokens = {tok: caller for tok, caller, _ in token_rows}
            self.used_tokens = set(self.active_tokens.keys())
            self.releases = {}
            self.advisories = {}
            self.exposures = {}
            self.plans = {}
            self.idempotency = {}
            self._rebuild_indexes()

    def export_state(self) -> dict[str, Any]:
        with self.lock:
            cur = self.storage.conn.cursor()
            token_rows = [
                {"token": tok, "caller_id": caller, "active": bool(active)}
                for tok, caller, active in cur.execute(
                    "SELECT token, caller_id, active FROM tokens ORDER BY token;"
                )
            ]
            releases_list = [
                {"package": pkg, "version": ver, "day": day}
                for pkg, vers in sorted(self.releases.items())
                for ver, day in sorted(vers.items())
            ]
            deployments_list = [
                {
                    "deployment_id": dep.deployment_id,
                    "team_id": dep.team_id,
                    "criticality": dep.criticality,
                    "windows": list(dep.windows),
                    "packages": dict(sorted(dep.packages.items())),
                    "last_scan_day": dep.last_scan_day,
                }
                for _, dep in sorted(self.deployments.items())
            ]
            advisories_list = [
                adv.to_dict() for _, adv in sorted(self.advisories.items())
            ]
            exposures_list = [
                {
                    "deployment_id": exp.deployment_id,
                    "advisory_id": exp.advisory_id,
                    "package": exp.package,
                    "version": exp.version,
                    "opened_day": exp.opened_day,
                    "fix_by": exp.fix_by,
                }
                for _, exp in sorted(self.exposures.items())
            ]
            plans_list = [
                plan.to_dict() for _, plan in sorted(self.plans.items())
            ]
            idem_list = [
                {
                    "caller_id": rec.caller_id,
                    "key": rec.key,
                    "method": rec.method,
                    "path": rec.path,
                    "body_canonical": rec.body_canonical,
                    "status_code": rec.status_code,
                    "response_json": rec.response_json,
                }
                for _, rec in sorted(self.idempotency.items())
            ]

            state_payload = {
                "highest_accepted_day": self.highest_accepted_day,
                "teams": sorted(self.teams),
                "deployments": deployments_list,
                "tokens": token_rows,
                "releases": releases_list,
                "advisories": advisories_list,
                "exposures": exposures_list,
                "plans": plans_list,
                "idempotency": idem_list,
            }
            return {
                "format": EXPORT_FORMAT,
                "checksum": compute_export_checksum(state_payload),
                "state": state_payload,
            }

    def import_state(self, raw_doc: dict[str, Any]) -> None:
        validated = validate_import_document(raw_doc)
        with self.lock:
            def _tx(cur):
                self.storage.clear_all_in_tx(cur)
                self.storage.set_highest_day_in_tx(cur, validated["highest_accepted_day"])
                cur.executemany(
                    "INSERT INTO teams (team_id) VALUES (?);",
                    [(tid,) for tid in sorted(validated["teams"])],
                )
                cur.executemany(
                    "INSERT INTO deployments "
                    "(deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?, ?);",
                    [
                        (
                            dep.deployment_id,
                            dep.team_id,
                            dep.criticality,
                            json.dumps(dep.windows),
                            json.dumps(dep.packages),
                            str(dep.last_scan_day) if dep.last_scan_day is not None else None,
                        )
                        for dep in validated["deployments"]
                    ],
                )
                cur.executemany(
                    "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, ?);",
                    validated["tokens"],
                )
                cur.executemany(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?);",
                    [(pkg, ver, str(day)) for pkg, ver, day in validated["releases"]],
                )
                cur.executemany(
                    "INSERT INTO advisories "
                    "(advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?);",
                    [
                        (
                            adv.advisory_id,
                            adv.package,
                            json.dumps(adv.ranges),
                            adv.severity,
                            adv.likelihood,
                            str(adv.published_day),
                            str(adv.exploited_day) if adv.exploited_day is not None else None,
                        )
                        for adv in validated["advisories"]
                    ],
                )
                cur.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?);",
                    [
                        (
                            exp.deployment_id,
                            exp.advisory_id,
                            exp.package,
                            exp.version,
                            str(exp.opened_day),
                            str(exp.fix_by),
                        )
                        for exp in validated["exposures"]
                    ],
                )
                cur.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?);",
                    [
                        (str(plan.day), plan.slots, json.dumps(plan.upgrades))
                        for plan in validated["plans"]
                    ],
                )
                cur.executemany(
                    "INSERT INTO idempotency "
                    "(caller_id, key, method, path, body_canonical, status_code, response_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?);",
                    [
                        (
                            rec.caller_id,
                            rec.key,
                            rec.method,
                            rec.path,
                            rec.body_canonical,
                            rec.status_code,
                            rec.response_json,
                        )
                        for rec in validated["idempotency"]
                    ],
                )

            self.storage.execute_tx(_tx)
            self._load_from_storage()

    # ---- Mutating domain operations (Steps 5, 6, 7) ------------------------------------

    def post_tokens(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]]:
        replay = self.check_idempotency(caller_id, key, "POST", path, body_canonical)
        if replay is not None:
            return replay

        day = body["day"]
        if day < self.highest_accepted_day:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "stale_time", f"day {day} is earlier than highest accepted day {self.highest_accepted_day}",
            )

        if "team_id" in body:
            team_id = body["team_id"]
            if team_id not in self.teams:
                return self._record_refusal(
                    caller_id, key, "POST", path, body_canonical,
                    404, "not_found", f"unknown team: {team_id}",
                )
            target_caller = f"team:{team_id}"
            resp_payload = {"token": {"team_id": team_id, "day": day}}
        else:
            role = body["role"]
            target_caller = role
            resp_payload = {"token": {"role": role, "day": day}}

        new_token = body["token"]
        if new_token in self.used_tokens:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "token_taken", "token is already held or has been held",
            )

        old_token = self.caller_token.get(target_caller)
        new_highest = max(self.highest_accepted_day, day)
        resp_json = canonical_json(resp_payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method="POST",
            path=path,
            body_canonical=body_canonical,
            status_code=200,
            response_json=resp_json,
        )

        def _tx(cur):
            if old_token is not None:
                cur.execute("UPDATE tokens SET active = 0 WHERE token = ?;", (old_token,))
            cur.execute(
                "INSERT INTO tokens (token, caller_id, active) VALUES (?, ?, 1);",
                (new_token, target_caller),
            )
            self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.save_idempotency_in_tx(cur, rec)

        self.storage.execute_tx(_tx)

        if old_token is not None:
            self.active_tokens.pop(old_token, None)
        self.active_tokens[new_token] = target_caller
        self.caller_token[target_caller] = new_token
        self.used_tokens.add(new_token)
        self.highest_accepted_day = new_highest
        self.idempotency[(caller_id, key)] = rec
        return 200, resp_payload

    def post_releases(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]]:
        replay = self.check_idempotency(caller_id, key, "POST", path, body_canonical)
        if replay is not None:
            return replay

        day = body["day"]
        if day < self.highest_accepted_day:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "stale_time", f"day {day} is earlier than highest accepted day {self.highest_accepted_day}",
            )

        pkg = body["package"]
        ver = body["version"]
        if ver in self.releases.get(pkg, ()):
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "already_released", f"{pkg} {ver} is already released",
            )

        new_highest = max(self.highest_accepted_day, day)
        resp_payload = {"release": {"package": pkg, "version": ver, "day": day}}
        resp_json = canonical_json(resp_payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method="POST",
            path=path,
            body_canonical=body_canonical,
            status_code=201,
            response_json=resp_json,
        )

        def _tx(cur):
            cur.execute(
                "INSERT INTO releases (package, version, day) VALUES (?, ?, ?);",
                (pkg, ver, str(day)),
            )
            self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.save_idempotency_in_tx(cur, rec)

        self.storage.execute_tx(_tx)

        self.releases.setdefault(pkg, {})[ver] = day
        v_tuple = parse_version(ver)
        bisect.insort(self.sorted_releases.setdefault(pkg, []), (v_tuple, ver))
        covered = {
            aid
            for aid in self.advisories_by_package.get(pkg, ())
            if version_in_ranges(v_tuple, self.advisories[aid].parsed_ranges)
        }
        self.pkg_ver_advisories[(pkg, ver)] = covered
        self.highest_accepted_day = new_highest
        self.idempotency[(caller_id, key)] = rec
        return 201, resp_payload

    def post_advisories(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]]:
        replay = self.check_idempotency(caller_id, key, "POST", path, body_canonical)
        if replay is not None:
            return replay

        day = body["day"]
        if day < self.highest_accepted_day:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "stale_time", f"day {day} is earlier than highest accepted day {self.highest_accepted_day}",
            )

        aid = body["advisory_id"]
        if aid in self.advisories:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "already_exists", f"advisory {aid} already exists",
            )

        pkg = body["package"]
        ranges = body["ranges"]
        p_ranges = parse_ranges(ranges)
        sev = body["severity"]
        lik = body["likelihood"]

        adv = Advisory(
            advisory_id=aid,
            package=pkg,
            ranges=ranges,
            parsed_ranges=p_ranges,
            severity=sev,
            likelihood=lik,
            published_day=day,
            exploited_day=None,
        )

        # Compute newly opened exposures for deployments currently running `pkg`
        new_exposures: list[Exposure] = []
        fby = compute_fix_by(day, sev)
        for did in self.deployments_by_package.get(pkg, ()):
            dep = self.deployments[did]
            running_ver = dep.packages.get(pkg)
            if running_ver is not None and version_in_ranges(parse_version(running_ver), p_ranges):
                new_exposures.append(
                    Exposure(
                        deployment_id=did,
                        advisory_id=aid,
                        package=pkg,
                        version=running_ver,
                        opened_day=day,
                        fix_by=fby,
                    )
                )

        new_highest = max(self.highest_accepted_day, day)
        resp_payload = {"advisory": adv.to_dict()}
        resp_json = canonical_json(resp_payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method="POST",
            path=path,
            body_canonical=body_canonical,
            status_code=201,
            response_json=resp_json,
        )

        def _tx(cur):
            cur.execute(
                "INSERT INTO advisories "
                "(advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL);",
                (aid, pkg, json.dumps(ranges), sev, lik, str(day)),
            )
            if new_exposures:
                cur.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?);",
                    [
                        (
                            e.deployment_id,
                            e.advisory_id,
                            e.package,
                            e.version,
                            str(e.opened_day),
                            str(e.fix_by),
                        )
                        for e in new_exposures
                    ],
                )
            self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.save_idempotency_in_tx(cur, rec)

        self.storage.execute_tx(_tx)

        self.advisories[aid] = adv
        self.advisories_by_package.setdefault(pkg, []).append(aid)
        for v_tuple, v_str in self.sorted_releases.get(pkg, ()):
            if version_in_ranges(v_tuple, p_ranges):
                self.pkg_ver_advisories.setdefault((pkg, v_str), set()).add(aid)
        for exp in new_exposures:
            self.exposures[(exp.deployment_id, exp.advisory_id)] = exp
            self.exposures_by_dep.setdefault(exp.deployment_id, {})[exp.advisory_id] = exp

        self.highest_accepted_day = new_highest
        self.idempotency[(caller_id, key)] = rec
        return 201, resp_payload

    def post_advisory_exploited(
        self,
        advisory_id: str,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]]:
        replay = self.check_idempotency(caller_id, key, "POST", path, body_canonical)
        if replay is not None:
            return replay

        day = body["day"]
        if day < self.highest_accepted_day:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "stale_time", f"day {day} is earlier than highest accepted day {self.highest_accepted_day}",
            )

        adv = self.advisories[advisory_id]
        if adv.exploited_day is not None:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "already_exploited", f"advisory {advisory_id} is already flagged exploited",
            )

        new_highest = max(self.highest_accepted_day, day)
        adv_dict = adv.to_dict()
        adv_dict["exploited_day"] = day
        resp_payload = {"advisory": adv_dict}
        resp_json = canonical_json(resp_payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method="POST",
            path=path,
            body_canonical=body_canonical,
            status_code=200,
            response_json=resp_json,
        )

        def _tx(cur):
            cur.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?;",
                (str(day), advisory_id),
            )
            self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.save_idempotency_in_tx(cur, rec)

        self.storage.execute_tx(_tx)

        adv.exploited_day = day
        self.highest_accepted_day = new_highest
        self.idempotency[(caller_id, key)] = rec
        return 200, resp_payload

    def post_scan(
        self,
        deployment_id: str,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]]:
        replay = self.check_idempotency(caller_id, key, "POST", path, body_canonical)
        if replay is not None:
            return replay

        day = body["day"]
        if day < self.highest_accepted_day:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "stale_time", f"day {day} is earlier than highest accepted day {self.highest_accepted_day}",
            )

        new_packages: dict[str, str] = {}
        for item in body["packages"]:
            pkg = item["package"]
            ver = item["version"]
            if ver not in self.releases.get(pkg, ()):
                return self._record_refusal(
                    caller_id, key, "POST", path, body_canonical,
                    409, "unknown_release", f"unreleased package version: {pkg} {ver}",
                )
            new_packages[pkg] = ver

        dep = self.deployments[deployment_id]

        # Determine which advisories hold after this scan
        holding: dict[str, tuple[str, str]] = {}
        for pkg, ver in new_packages.items():
            for aid in self.pkg_ver_advisories.get((pkg, ver), ()):
                holding[aid] = (pkg, ver)

        current_dep_exps = self.exposures_by_dep.get(deployment_id, {})
        to_delete = [aid for aid in current_dep_exps if aid not in holding]
        to_update: list[tuple[str, str]] = []  # (aid, new_ver)
        to_insert: list[Exposure] = []

        for aid, (pkg, ver) in holding.items():
            existing = current_dep_exps.get(aid)
            if existing is not None:
                if existing.version != ver:
                    to_update.append((aid, ver))
            else:
                adv = self.advisories[aid]
                to_insert.append(
                    Exposure(
                        deployment_id=deployment_id,
                        advisory_id=aid,
                        package=pkg,
                        version=ver,
                        opened_day=day,
                        fix_by=compute_fix_by(day, adv.severity),
                    )
                )

        new_highest = max(self.highest_accepted_day, day)
        resp_dep = {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": dep.criticality,
            "windows": list(dep.windows),
            "packages": [
                {"package": p, "version": v} for p, v in sorted(new_packages.items())
            ],
            "last_scan_day": day,
        }
        resp_payload = {"deployment": resp_dep}
        resp_json = canonical_json(resp_payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method="POST",
            path=path,
            body_canonical=body_canonical,
            status_code=200,
            response_json=resp_json,
        )

        def _tx(cur):
            cur.execute(
                "UPDATE deployments SET packages_json = ?, last_scan_day = ? "
                "WHERE deployment_id = ?;",
                (json.dumps(new_packages), str(day), deployment_id),
            )
            if to_delete:
                cur.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?;",
                    [(deployment_id, aid) for aid in to_delete],
                )
            if to_update:
                cur.executemany(
                    "UPDATE exposures SET version = ? "
                    "WHERE deployment_id = ? AND advisory_id = ?;",
                    [(ver, deployment_id, aid) for aid, ver in to_update],
                )
            if to_insert:
                cur.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?);",
                    [
                        (
                            e.deployment_id,
                            e.advisory_id,
                            e.package,
                            e.version,
                            str(e.opened_day),
                            str(e.fix_by),
                        )
                        for e in to_insert
                    ],
                )
            self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.save_idempotency_in_tx(cur, rec)

        self.storage.execute_tx(_tx)

        # Update in-memory deployment package index
        old_pkgs = set(dep.packages.keys())
        new_pkg_set = set(new_packages.keys())
        for removed in old_pkgs - new_pkg_set:
            s = self.deployments_by_package.get(removed)
            if s is not None:
                s.discard(deployment_id)
        for added in new_pkg_set - old_pkgs:
            self.deployments_by_package.setdefault(added, set()).add(deployment_id)

        dep.packages = new_packages
        dep.last_scan_day = day

        dep_exp_map = self.exposures_by_dep.setdefault(deployment_id, {})
        for aid in to_delete:
            dep_exp_map.pop(aid, None)
            self.exposures.pop((deployment_id, aid), None)
        for aid, ver in to_update:
            dep_exp_map[aid].version = ver
        for exp in to_insert:
            dep_exp_map[exp.advisory_id] = exp
            self.exposures[(deployment_id, exp.advisory_id)] = exp

        self.highest_accepted_day = new_highest
        self.idempotency[(caller_id, key)] = rec
        return 200, resp_payload

    def post_deployment_change(
        self,
        deployment_id: str,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]]:
        replay = self.check_idempotency(caller_id, key, "POST", path, body_canonical)
        if replay is not None:
            return replay

        day = body["day"]
        if day < self.highest_accepted_day:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "stale_time", f"day {day} is earlier than highest accepted day {self.highest_accepted_day}",
            )

        dep = self.deployments[deployment_id]
        new_crit = body.get("criticality", dep.criticality)
        new_windows = list(body["windows"]) if "windows" in body else list(dep.windows)
        new_highest = max(self.highest_accepted_day, day)

        resp_dep = {
            "deployment_id": dep.deployment_id,
            "team_id": dep.team_id,
            "criticality": new_crit,
            "windows": new_windows,
            "packages": [
                {"package": p, "version": v} for p, v in sorted(dep.packages.items())
            ],
            "last_scan_day": dep.last_scan_day,
        }
        resp_payload = {"deployment": resp_dep}
        resp_json = canonical_json(resp_payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method="POST",
            path=path,
            body_canonical=body_canonical,
            status_code=200,
            response_json=resp_json,
        )

        def _tx(cur):
            cur.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? "
                "WHERE deployment_id = ?;",
                (new_crit, json.dumps(new_windows), deployment_id),
            )
            self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.save_idempotency_in_tx(cur, rec)

        self.storage.execute_tx(_tx)

        dep.criticality = new_crit
        dep.windows = new_windows
        self.highest_accepted_day = new_highest
        self.idempotency[(caller_id, key)] = rec
        return 200, resp_payload

    def post_plan(
        self,
        caller_id: str,
        key: str,
        path: str,
        body: dict[str, Any],
        body_canonical: str,
    ) -> tuple[int, dict[str, Any]]:
        replay = self.check_idempotency(caller_id, key, "POST", path, body_canonical)
        if replay is not None:
            return replay

        day = body["day"]
        if day < self.highest_accepted_day:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "stale_time", f"day {day} is earlier than highest accepted day {self.highest_accepted_day}",
            )

        if day in self.plans:
            return self._record_refusal(
                caller_id, key, "POST", path, body_canonical,
                409, "already_planned", f"plan already exists for day {day}",
            )

        slots = body["slots"]
        upgrades = build_plan(self, day, slots)
        plan = Plan(day=day, slots=slots, upgrades=upgrades)

        new_highest = max(self.highest_accepted_day, day)
        resp_payload = {"plan": plan.to_dict()}
        resp_json = canonical_json(resp_payload)
        rec = IdempotencyRecord(
            caller_id=caller_id,
            key=key,
            method="POST",
            path=path,
            body_canonical=body_canonical,
            status_code=201,
            response_json=resp_json,
        )

        def _tx(cur):
            cur.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?);",
                (str(day), slots, json.dumps(upgrades)),
            )
            self.storage.set_highest_day_in_tx(cur, new_highest)
            self.storage.save_idempotency_in_tx(cur, rec)

        self.storage.execute_tx(_tx)

        self.plans[day] = plan
        self.highest_accepted_day = new_highest
        self.idempotency[(caller_id, key)] = rec
        return 201, resp_payload

    # ---- Read operations ----------------------------------------------------------------

    def get_exposures(
        self,
        caller_id: str,
        deployment_id: str | None,
        limit: int,
        after: tuple[str, str] | None,
    ) -> dict[str, Any]:
        team_filter = caller_id[5:] if caller_id.startswith("team:") else None

        if deployment_id is not None:
            dep = self.deployments.get(deployment_id)
            if dep is None or (team_filter is not None and dep.team_id != team_filter):
                raise APIError(404, "not_found", f"unknown deployment: {deployment_id}")
            dep_exps = self.exposures_by_dep.get(deployment_id, {})
            keys = sorted((deployment_id, aid) for aid in dep_exps)
        elif team_filter is not None:
            keys = sorted(
                (did, aid)
                for (did, aid) in self.exposures
                if self.deployments[did].team_id == team_filter
            )
        else:
            keys = sorted(self.exposures.keys())

        if after is not None:
            idx = bisect.bisect_right(keys, after)
            keys = keys[idx:]

        has_more = len(keys) > limit
        page_keys = keys[:limit]
        d = self.highest_accepted_day

        rows = []
        for pair in page_keys:
            exp = self.exposures[pair]
            adv = self.advisories[exp.advisory_id]
            rows.append(exp.to_dict(exploited=(adv.exploited_day is not None), highest_accepted_day=d))

        return {"exposures": rows, "has_more": has_more}

    def get_summary(self) -> dict[str, Any]:
        d = self.highest_accepted_day
        open_count = len(self.exposures)
        overdue_count = 0
        exploited_count = 0
        total_risk = 0
        for exp in self.exposures.values():
            dep = self.deployments[exp.deployment_id]
            adv = self.advisories[exp.advisory_id]
            if d > exp.fix_by:
                overdue_count += 1
            if adv.exploited_day is not None:
                exploited_count += 1
            total_risk += exposure_weight(
                dep.criticality, adv.severity, adv.exploited_day, d, exp.fix_by
            )
        return {
            "day": d,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_count,
            "risk": total_risk,
        }
