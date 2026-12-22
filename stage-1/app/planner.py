"""Deterministic patch planner obeying spec §1 Rules 3 & 4 and minimizing quarter loss (§11)."""
from __future__ import annotations

import math
from typing import TYPE_CHECKING

from .models import Deployment, Exposure, compute_fix_by, parse_version

if TYPE_CHECKING:
    from .state import ServiceState

# Expected mean time-to-exploit (days) used for Bayesian hazard estimation.
EXPLOIT_MEAN_DAYS = 10.0
# For age >= 8000 days, exp(-age / 10.0) underflows to 0.0 in IEEE 754 float64;
# clamping avoids OverflowError when converting arbitrary-precision ints to float.
MAX_EXPLOIT_AGE_DAYS = 8000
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
    exposures_by_dep = state.exposures_by_dep

    # Single pass over deployments: collect windowed exposed deployments + fleet congestion.
    windowed_by_pkg: list[tuple[Deployment, dict[str, list[Exposure]]]] = []
    total_exposed_pairs = 0
    for dep in state.deployments.values():
        dep_exps = exposures_by_dep.get(dep.deployment_id)
        if not dep_exps:
            continue
        if dow in dep.windows:
            by_pkg: dict[str, list[Exposure]] = {}
            for exp in dep_exps.values():
                pkg = exp.package
                bucket = by_pkg.get(pkg)
                if bucket is None:
                    by_pkg[pkg] = [exp]
                else:
                    bucket.append(exp)
            total_exposed_pairs += len(by_pkg)
            windowed_by_pkg.append((dep, by_pkg))
        else:
            total_exposed_pairs += len({e.package for e in dep_exps.values()})

    if not windowed_by_pkg:
        return []

    backlog_days = max(0.0, (total_exposed_pairs - slots) / max(1.0, float(slots)))
    # Smooth interpolation between pure window-wait opportunity cost (uncongested)
    # and Smith's-rule long-horizon rate + window urgency premium (congested).
    alpha = backlog_days / (backlog_days + 2.0)
    wait_weight = 1.0 - 0.65 * alpha

    advisories = state.advisories
    sorted_releases = state.sorted_releases
    pkg_ver_advisories = state.pkg_ver_advisories

    # Per-call caches
    post_cache: dict[str, tuple[bool, float]] = {}
    unit_loss_cache: dict[tuple[str, int, int, float], float] = {}
    unit_score_cache: dict[tuple[str, int, int], float] = {}
    new_open_cache: dict[tuple[str, int], tuple[float, int]] = {}
    pkg_dedup_cache: dict[str, list[tuple[tuple[int, int, int], str, frozenset[str]]]] = {}
    eval_cache: dict[
        tuple[str, int, int, tuple[tuple[str, int], ...]],
        tuple[float, int, int, int, str] | None,
    ] = {}

    def _exploit_params(aid: str) -> tuple[bool, float]:
        cached = post_cache.get(aid)
        if cached is not None:
            return cached
        adv = advisories[aid]
        already = adv.exploited_day is not None and adv.exploited_day <= day
        if not already and adv.likelihood > 0:
            p = adv.likelihood / 1000.0
            age = day - adv.published_day
            if age <= 0:
                surv = 1.0
            elif age >= MAX_EXPLOIT_AGE_DAYS:
                surv = 0.0
            else:
                surv = math.exp(-age / EXPLOIT_MEAN_DAYS)
            p_post = (p * surv) / (1.0 - p + p * surv)
        else:
            p_post = 0.0
        res = (already, p_post)
        post_cache[aid] = res
        return res

    def _unit_loss(aid: str, rem_days: int, horizon: int, gamma: float) -> float:
        clamped_rem = -1 if rem_days < 0 else (horizon if rem_days >= horizon else rem_days)
        ck = (aid, clamped_rem, horizon, gamma)
        cached = unit_loss_cache.get(ck)
        if cached is not None:
            return cached
        adv = advisories[aid]
        sev = float(adv.severity)
        if sev == 0.0:
            unit_loss_cache[ck] = 0.0
            return 0.0
        already, p_post = _exploit_params(aid)
        total = 0.0
        disc = 1.0
        for delta in range(horizon):
            overdue_mult = 5.0 if delta > clamped_rem else 1.0
            if already:
                exploit_mult = 10.0
            elif p_post > 0.0 and delta > 0:
                exploit_mult = 1.0 + 9.0 * p_post * (1.0 - math.exp(-delta / EXPLOIT_MEAN_DAYS))
            else:
                exploit_mult = 1.0
            total += disc * sev * overdue_mult * exploit_mult
            disc *= gamma
        unit_loss_cache[ck] = total
        return total

    def _unit_exposure_score(aid: str, rem_days: int, wait_days: int) -> float:
        eff_max = SMITH_HORIZON_DAYS if alpha > 0.0 else wait_days
        clamped = -1 if rem_days < 0 else (eff_max if rem_days >= eff_max else rem_days)
        ck = (aid, clamped, wait_days)
        cached = unit_score_cache.get(ck)
        if cached is not None:
            return cached
        w_part = wait_weight * _unit_loss(aid, clamped, wait_days, 1.0)
        if alpha > 0.0:
            s_part = alpha * _unit_loss(aid, clamped, SMITH_HORIZON_DAYS, SMITH_DISCOUNT)
            val = s_part + w_part
        else:
            val = w_part
        unit_score_cache[ck] = val
        return val

    def _unit_immediate(aid: str, is_overdue: bool) -> int:
        adv = advisories[aid]
        exploited_mult = 10 if (adv.exploited_day is not None and adv.exploited_day <= day) else 1
        overdue_mult = 5 if is_overdue else 1
        return adv.severity * exploited_mult * overdue_mult

    def _new_open_penalty(aid: str, wait_days: int) -> tuple[float, int]:
        ck = (aid, wait_days)
        cached = new_open_cache.get(ck)
        if cached is not None:
            return cached
        adv = advisories[aid]
        new_rem = compute_fix_by(day, adv.severity) - day
        res = (_unit_exposure_score(aid, new_rem, wait_days), _unit_immediate(aid, False))
        new_open_cache[ck] = res
        return res

    def _pkg_dedup_targets(
        pkg: str,
    ) -> list[tuple[tuple[int, int, int], str, frozenset[str]]]:
        """Deduplicate all releases of `pkg` newest-to-oldest by covered advisory set.

        Because any suffix `reversed(rel_list[idx:])` is a prefix of `reversed(rel_list)`,
        filtering this deduplicated list to `cand_tuple > running_tuple` yields the exact
        same dominating candidates as deduplicating per `(deployment, package)`.
        """
        cached = pkg_dedup_cache.get(pkg)
        if cached is not None:
            return cached
        rel_list = sorted_releases.get(pkg)
        if not rel_list:
            pkg_dedup_cache[pkg] = []
            return []
        seen_covered: set[frozenset[str]] = set()
        targets: list[tuple[tuple[int, int, int], str, frozenset[str]]] = []
        for cand_tuple, cand_ver in reversed(rel_list):
            cov_raw = pkg_ver_advisories.get((pkg, cand_ver))
            covered = frozenset(cov_raw) if cov_raw else frozenset()
            if covered in seen_covered:
                continue
            seen_covered.add(covered)
            targets.append((cand_tuple, cand_ver, covered))
        pkg_dedup_cache[pkg] = targets
        return targets

    def _evaluate_unit_candidate(
        pkg: str,
        targets: list[tuple[tuple[int, int, int], str, frozenset[str]]],
        target_count: int,
        wait_days: int,
        open_sig: tuple[tuple[str, int], ...],
    ) -> tuple[float, int, int, int, str] | None:
        ek = (pkg, target_count, wait_days, open_sig)
        if ek in eval_cache:
            return eval_cache[ek]

        open_adv_ids = frozenset(aid for aid, _ in open_sig)
        exp_saving: dict[str, float] = {}
        exp_immediate: dict[str, int] = {}
        total_gain = 0.0
        total_imm = 0
        for aid, rem in open_sig:
            sc = _unit_exposure_score(aid, rem, wait_days)
            im = _unit_immediate(aid, rem < 0)
            exp_saving[aid] = sc
            exp_immediate[aid] = im
            total_gain += sc
            total_imm += im
        open_count = len(open_sig)

        best_ver: str | None = None
        best_key: tuple[float, int, int, int, tuple[int, int, int]] | None = None
        best_immediate = 0
        best_new_opens = 0
        best_closed_count = 0

        for idx in range(target_count):
            cand_tuple, cand_ver, covered = targets[idx]
            if not covered:
                # Target closes all open exposures and opens no new ones.
                net = total_gain
                imm_saved = total_imm
                new_opens = 0
                closed_count = open_count
            else:
                closed_ids = open_adv_ids - covered
                if not closed_ids:
                    continue
                gain = 0.0
                imm_saved = 0
                for aid in closed_ids:
                    gain += exp_saving[aid]
                    imm_saved += exp_immediate[aid]
                newly_opened_ids = covered - open_adv_ids
                penalty = 0.0
                for aid in newly_opened_ids:
                    p_score, p_imm = _new_open_penalty(aid, wait_days)
                    penalty += p_score
                    imm_saved -= p_imm
                net = gain - penalty
                new_opens = len(newly_opened_ids)
                closed_count = len(closed_ids)

            cand_key = (
                net,
                imm_saved,
                -new_opens,
                closed_count,
                cand_tuple,
            )
            if best_key is None or cand_key > best_key:
                best_key = cand_key
                best_ver = cand_ver
                best_immediate = imm_saved
                best_new_opens = new_opens
                best_closed_count = closed_count

        if best_ver is not None and best_key is not None:
            res: tuple[float, int, int, int, str] | None = (
                best_key[0],
                best_immediate,
                -best_new_opens,
                best_closed_count,
                best_ver,
            )
        else:
            res = None
        eval_cache[ek] = res
        return res

    # Candidate tuples: (net_score, immediate_saved, neg_new_opens, closed_count, dep_id, pkg, target_ver)
    closing_candidates: list[tuple[float, int, int, int, str, str, str]] = []
    window_wait_cache: dict[tuple[int, ...], int] = {}

    for dep, by_pkg in windowed_by_pkg:
        w_key = tuple(dep.windows)
        wait_days = window_wait_cache.get(w_key)
        if wait_days is None:
            wait_days = _days_until_next_window(dep.windows, day)
            window_wait_cache[w_key] = wait_days

        eff_max = SMITH_HORIZON_DAYS if alpha > 0.0 else wait_days
        crit = dep.criticality
        dep_packages = dep.packages
        dep_id = dep.deployment_id

        for pkg, exps in by_pkg.items():
            running_ver = dep_packages.get(pkg)
            if running_ver is None:
                continue

            targets = _pkg_dedup_targets(pkg)
            if not targets:
                continue

            running_tuple = parse_version(running_ver)
            # Count prefix of descending `targets` strictly newer than `running_tuple`.
            target_count = 0
            for cand_tuple, _, _ in targets:
                if cand_tuple > running_tuple:
                    target_count += 1
                else:
                    break
            if target_count == 0:
                continue

            if len(exps) == 1:
                e0 = exps[0]
                rem = e0.fix_by - day
                clamped = -1 if rem < 0 else (eff_max if rem >= eff_max else rem)
                open_sig: tuple[tuple[str, int], ...] = ((e0.advisory_id, clamped),)
            else:
                sig_list = []
                for e in exps:
                    rem = e.fix_by - day
                    sig_list.append(
                        (e.advisory_id, -1 if rem < 0 else (eff_max if rem >= eff_max else rem))
                    )
                sig_list.sort()
                open_sig = tuple(sig_list)

            evaluated = _evaluate_unit_candidate(pkg, targets, target_count, wait_days, open_sig)
            if evaluated is not None:
                unit_net, unit_imm, neg_new_opens, closed_count, best_ver = evaluated
                closing_candidates.append(
                    (
                        crit * unit_net,
                        crit * unit_imm,
                        neg_new_opens,
                        closed_count,
                        dep_id,
                        pkg,
                        best_ver,
                    )
                )

    closing_candidates.sort(key=lambda c: (-c[0], -c[1], -c[2], -c[3], c[4], c[5]))
    return [
        {"deployment_id": c[4], "package": c[5], "version": c[6]}
        for c in closing_candidates[:slots]
    ]
