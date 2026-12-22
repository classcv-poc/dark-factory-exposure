"""Deterministic patch planner obeying spec §1 Rules 3 & 4 and minimizing quarter loss (§11)."""
from __future__ import annotations

import bisect
import math
from typing import TYPE_CHECKING

from .models import Deployment, Exposure, compute_fix_by, exposure_weight, parse_version

if TYPE_CHECKING:
    from .state import ServiceState

# Expected mean time-to-exploit (days) used for Bayesian hazard estimation.
EXPLOIT_MEAN_DAYS = 10.0
SMITH_HORIZON_DAYS = 14
SMITH_DISCOUNT = 0.94


def _days_until_next_window(windows: list[int], day: int) -> int:
    """Exact number of days until the deployment's next maintenance window after `day`."""
    wset = set(windows)
    for delta in range(1, 8):
        if (day + delta) % 7 in wset:
            return delta
    return 7


def build_plan(state: ServiceState, day: int, slots: int) -> list[dict[str, str]]:
    """Compute a deterministic upgrade plan for `day` within `slots`.

    Combines:
    1. Multi-exposure package aggregation & best-target-version evaluation (net of any
       newly opened advisories; preferring the newest release on ties to avoid older branches).
    2. Exact daily weight integration catching 5x overdue cliffs and Bayesian 10x
       exploitation hazard over both the deployment's next-window wait and a discounted
       Smith's-rule backlog horizon, adaptively blended by current fleet slot congestion.
    3. Strict compliance with spec §1 Rules 3 and 4.
    """
    if slots <= 0:
        return []

    dow = day % 7
    windowed_deps: list[Deployment] = [
        dep for dep in state.deployments.values() if dow in dep.windows
    ]
    if not windowed_deps:
        return []

    # Estimate fleet-wide slot congestion from currently exposed (deployment, package) pairs
    total_exposed_pairs = 0
    for dep_exps in state.exposures_by_dep.values():
        if dep_exps:
            total_exposed_pairs += len({e.package for e in dep_exps.values()})
    backlog_days = max(0.0, (total_exposed_pairs - slots) / max(1.0, float(slots)))
    # Smooth interpolation between pure window-wait opportunity cost (uncongested)
    # and Smith's-rule long-horizon rate + window urgency premium (congested).
    alpha = backlog_days / (backlog_days + 2.0)
    wait_weight = 1.0 - 0.65 * alpha

    # Per-call cache: (advisory_id, fix_by, horizon_days, discount) -> unit loss (criticality = 1)
    unit_cache: dict[tuple[str, int, int, float], float] = {}
    post_cache: dict[str, tuple[bool, float]] = {}

    def _exploit_params(aid: str) -> tuple[bool, float]:
        cached = post_cache.get(aid)
        if cached is not None:
            return cached
        adv = state.advisories[aid]
        already = adv.exploited_day is not None and adv.exploited_day <= day
        if not already and adv.likelihood > 0:
            p = adv.likelihood / 1000.0
            age = max(0, day - adv.published_day)
            surv = math.exp(-age / EXPLOIT_MEAN_DAYS)
            p_post = (p * surv) / (1.0 - p + p * surv)
        else:
            p_post = 0.0
        res = (already, p_post)
        post_cache[aid] = res
        return res

    def _unit_loss(aid: str, fix_by: int, horizon: int, gamma: float) -> float:
        ck = (aid, fix_by, horizon, gamma)
        cached = unit_cache.get(ck)
        if cached is not None:
            return cached
        adv = state.advisories[aid]
        sev = float(adv.severity)
        if sev == 0.0:
            unit_cache[ck] = 0.0
            return 0.0
        already, p_post = _exploit_params(aid)
        total = 0.0
        disc = 1.0
        for delta in range(horizon):
            t = day + delta
            overdue_mult = 5.0 if t > fix_by else 1.0
            if already:
                exploit_mult = 10.0
            elif p_post > 0.0 and delta > 0:
                exploit_mult = 1.0 + 9.0 * p_post * (1.0 - math.exp(-delta / EXPLOIT_MEAN_DAYS))
            else:
                exploit_mult = 1.0
            total += disc * sev * overdue_mult * exploit_mult
            disc *= gamma
        unit_cache[ck] = total
        return total

    def _exposure_score(crit: int, aid: str, fix_by: int, wait_days: int) -> float:
        w_part = wait_weight * _unit_loss(aid, fix_by, wait_days, 1.0)
        if alpha > 0.0:
            s_part = alpha * _unit_loss(aid, fix_by, SMITH_HORIZON_DAYS, SMITH_DISCOUNT)
            return crit * (s_part + w_part)
        return crit * w_part

    # Candidate tuples: (net_score, immediate_saved, neg_new_opens, closed_count, dep_id, pkg, target_ver)
    closing_candidates: list[tuple[float, int, int, int, str, str, str]] = []

    for dep in windowed_deps:
        dep_exps = state.exposures_by_dep.get(dep.deployment_id)
        if not dep_exps:
            continue

        by_pkg: dict[str, list[Exposure]] = {}
        for exp in dep_exps.values():
            by_pkg.setdefault(exp.package, []).append(exp)

        wait_days = _days_until_next_window(dep.windows, day)
        crit = dep.criticality

        for pkg, exps in by_pkg.items():
            running_ver = dep.packages.get(pkg)
            if running_ver is None:
                continue
            rel_list = state.sorted_releases.get(pkg)
            if not rel_list:
                continue

            running_tuple = parse_version(running_ver)
            idx = bisect.bisect_right(rel_list, (running_tuple, "\uffff"))
            if idx >= len(rel_list):
                continue

            open_adv_ids = frozenset(e.advisory_id for e in exps)
            exp_saving: dict[str, float] = {}
            exp_immediate: dict[str, int] = {}
            for e in exps:
                adv = state.advisories[e.advisory_id]
                exp_saving[e.advisory_id] = _exposure_score(crit, e.advisory_id, e.fix_by, wait_days)
                exp_immediate[e.advisory_id] = exposure_weight(
                    crit, adv.severity, adv.exploited_day, day, e.fix_by
                )

            # Iterate newest-to-oldest and deduplicate identical covered advisory sets:
            # for any fixed covered set, the newest release strictly dominates older ones.
            seen_covered: set[frozenset[str]] = set()
            best_ver: str | None = None
            best_key: tuple[float, int, int, int, tuple[int, int, int]] | None = None
            best_immediate = 0
            best_new_opens = 0
            best_closed_count = 0

            for cand_tuple, cand_ver in reversed(rel_list[idx:]):
                cov_raw = state.pkg_ver_advisories.get((pkg, cand_ver))
                covered = frozenset(cov_raw) if cov_raw else frozenset()
                if covered in seen_covered:
                    continue
                seen_covered.add(covered)

                closed_ids = open_adv_ids - covered
                if not closed_ids:
                    continue

                newly_opened_ids = covered - open_adv_ids
                gain = sum(exp_saving[aid] for aid in closed_ids)
                penalty = 0.0
                imm_saved = sum(exp_immediate[aid] for aid in closed_ids)
                for aid in newly_opened_ids:
                    adv = state.advisories[aid]
                    new_fix_by = compute_fix_by(day, adv.severity)
                    penalty += _exposure_score(crit, aid, new_fix_by, wait_days)
                    imm_saved -= exposure_weight(
                        crit, adv.severity, adv.exploited_day, day, new_fix_by
                    )

                net = gain - penalty
                cand_key = (
                    net,
                    imm_saved,
                    -len(newly_opened_ids),
                    len(closed_ids),
                    cand_tuple,
                )
                if best_key is None or cand_key > best_key:
                    best_key = cand_key
                    best_ver = cand_ver
                    best_immediate = imm_saved
                    best_new_opens = len(newly_opened_ids)
                    best_closed_count = len(closed_ids)

            if best_ver is not None and best_key is not None:
                closing_candidates.append(
                    (
                        best_key[0],
                        best_immediate,
                        -best_new_opens,
                        best_closed_count,
                        dep.deployment_id,
                        pkg,
                        best_ver,
                    )
                )

    closing_candidates.sort(key=lambda c: (-c[0], -c[1], -c[2], -c[3], c[4], c[5]))
    return [
        {"deployment_id": c[4], "package": c[5], "version": c[6]}
        for c in closing_candidates[:slots]
    ]
