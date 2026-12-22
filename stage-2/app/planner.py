"""Deterministic Stage 2 patch planner: freeze-aware, shared-slot submodular optimizer."""
from __future__ import annotations

import heapq
import math
from typing import TYPE_CHECKING

from .models import Deployment, Exposure, PkgKey, compute_fix_by
from .versions import VersionKey, parse_version

if TYPE_CHECKING:
    from .state import ServiceState

EXPLOIT_MEAN_DAYS = 10.0
MAX_EXPLOIT_AGE_DAYS = 8000
SMITH_HORIZON_DAYS = 14
SMITH_DISCOUNT = 0.94
MAX_WAIT_DAYS = 35
# Hitchhike unexposed eligible deployments onto already-selected clean shared slots (0 extra slots).
PROACTIVE_SHARED_UPGRADE = True


def _days_until_next_window(
    windows: list[int],
    future_freezes: list[tuple[int, int]] | None,
    day: int,
) -> int:
    """Exact days until the deployment's next unfrozen maintenance window after `day` (capped)."""
    wset = set(windows)
    if not future_freezes:
        for delta in range(1, 8):
            if (day + delta) % 7 in wset:
                return delta
        return 7
    for delta in range(1, MAX_WAIT_DAYS + 1):
        d = day + delta
        if d % 7 not in wset:
            continue
        frozen = False
        for start, until in future_freezes:
            if start <= d <= until:
                frozen = True
                break
        if not frozen:
            return delta
    return MAX_WAIT_DAYS


def build_plan(state: ServiceState, day: int, slots: int) -> list[dict[str, str]]:
    """Compute a deterministic Stage 2 upgrade plan for `day` within `slots`.

    Obeys Stage 1 §1 Rules 3 & 4 with Stage 2 extensions:
    - Four ecosystems with ecosystem-specific version ordering & equivalence.
    - Non-plain (`wren`, `heron`, `crane`) upgrades of the same `(ecosystem, package, version)`
      share 1 slot across any number of deployments; `plain` upgrades take 1 slot each.
    - Frozen deployments and yanked releases are excluded.
    - Freeze-aware next-window opportunity cost + Bayesian exploitation hazard + greedy
      submodular shared-slot bundle selection + proactive zero-cost clean hitchhiking +
      strict Rule-4 completion guarantee.
    """
    if slots <= 0:
        return []

    dow = day % 7
    exposures_by_dep = state.exposures_by_dep
    freezes_by_dep = state.freezes_by_dep

    # Single pass over deployments: collect eligible (windowed & unfrozen) exposed deployments
    # and estimate fleet-wide effective slot demand.
    eligible_dep_ids: set[str] = set()
    eligible_exposed: list[tuple[Deployment, dict[PkgKey, list[Exposure]], list[tuple[int, int]] | None]] = []
    plain_exposed_pairs = 0
    non_plain_exposed_counts: dict[PkgKey, int] = {}

    for dep in state.deployments.values():
        did = dep.deployment_id
        dep_freezes = freezes_by_dep.get(did)
        is_eligible = dow in dep.windows
        future_freezes: list[tuple[int, int]] | None = None
        if is_eligible and dep_freezes:
            for start, until in dep_freezes:
                if start <= day <= until:
                    is_eligible = False
                    break
                if until > day:
                    if future_freezes is None:
                        future_freezes = [(start, until)]
                    else:
                        future_freezes.append((start, until))
        if is_eligible:
            eligible_dep_ids.add(did)

        dep_exps = exposures_by_dep.get(did)
        if not dep_exps:
            continue

        if is_eligible:
            by_pkg: dict[PkgKey, list[Exposure]] = {}
            for exp in dep_exps.values():
                pk = exp.pkg_key
                bucket = by_pkg.get(pk)
                if bucket is None:
                    by_pkg[pk] = [exp]
                else:
                    bucket.append(exp)
            for pk in by_pkg:
                if pk[0] == "plain":
                    plain_exposed_pairs += 1
                else:
                    non_plain_exposed_counts[pk] = non_plain_exposed_counts.get(pk, 0) + 1
            eligible_exposed.append((dep, by_pkg, future_freezes))
        else:
            seen_pks = {e.pkg_key for e in dep_exps.values()}
            for pk in seen_pks:
                if pk[0] == "plain":
                    plain_exposed_pairs += 1
                else:
                    non_plain_exposed_counts[pk] = non_plain_exposed_counts.get(pk, 0) + 1

    if not eligible_exposed:
        return []

    effective_demand = plain_exposed_pairs + sum(
        min(cnt, 3) for cnt in non_plain_exposed_counts.values()
    )
    backlog_days = max(0.0, (effective_demand - slots) / max(1.0, float(slots)))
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
    pkg_dedup_cache: dict[PkgKey, list[tuple[VersionKey, str, frozenset[str]]]] = {}
    plain_eval_cache: dict[
        tuple[PkgKey, int, int, tuple[tuple[str, int], ...]],
        tuple[float, int, int, int, str] | None,
    ] = {}
    shared_eval_cache: dict[
        tuple[PkgKey, int, int, tuple[tuple[str, int], ...]],
        tuple[float, int, int, int] | None,
    ] = {}
    window_wait_cache: dict[tuple[int, ...], int] = {}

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
        eff_max = max(SMITH_HORIZON_DAYS, wait_days) if alpha > 0.0 else wait_days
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
        pkg_key: PkgKey,
    ) -> list[tuple[VersionKey, str, frozenset[str]]]:
        """Deduplicate non-yanked releases of `pkg_key` newest-to-oldest by covered advisory set."""
        cached = pkg_dedup_cache.get(pkg_key)
        if cached is not None:
            return cached
        rel_list = sorted_releases.get(pkg_key)
        if not rel_list:
            pkg_dedup_cache[pkg_key] = []
            return []
        seen_covered: set[frozenset[str]] = set()
        targets: list[tuple[VersionKey, str, frozenset[str]]] = []
        for cand_vk, rel in reversed(rel_list):
            if rel.yanked_day is not None:
                continue
            cov_raw = pkg_ver_advisories.get((pkg_key, cand_vk))
            covered = frozenset(cov_raw) if cov_raw else frozenset()
            if covered in seen_covered:
                continue
            seen_covered.add(covered)
            targets.append((cand_vk, rel.version, covered))
        pkg_dedup_cache[pkg_key] = targets
        return targets

    def _make_open_sig(exps: list[Exposure], wait_days: int) -> tuple[tuple[str, int], ...]:
        eff_max = max(SMITH_HORIZON_DAYS, wait_days) if alpha > 0.0 else wait_days
        if len(exps) == 1:
            e0 = exps[0]
            rem = e0.fix_by - day
            clamped = -1 if rem < 0 else (eff_max if rem >= eff_max else rem)
            return ((e0.advisory_id, clamped),)
        sig_list = []
        for e in exps:
            rem = e.fix_by - day
            sig_list.append(
                (e.advisory_id, -1 if rem < 0 else (eff_max if rem >= eff_max else rem))
            )
        sig_list.sort()
        return tuple(sig_list)

    def _evaluate_plain_unit(
        pkg_key: PkgKey,
        targets: list[tuple[VersionKey, str, frozenset[str]]],
        target_count: int,
        wait_days: int,
        open_sig: tuple[tuple[str, int], ...],
    ) -> tuple[float, int, int, int, str] | None:
        ek = (pkg_key, target_count, wait_days, open_sig)
        if ek in plain_eval_cache:
            return plain_eval_cache[ek]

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
        best_key: tuple[float, int, int, int, VersionKey] | None = None
        best_imm = 0
        best_new_opens = 0
        best_closed = 0

        for idx in range(target_count):
            cand_vk, cand_ver, covered = targets[idx]
            if not covered:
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

            cand_key = (net, imm_saved, -new_opens, closed_count, cand_vk)
            if best_key is None or cand_key > best_key:
                best_key = cand_key
                best_ver = cand_ver
                best_imm = imm_saved
                best_new_opens = new_opens
                best_closed = closed_count

        if best_ver is not None and best_key is not None:
            res: tuple[float, int, int, int, str] | None = (
                best_key[0],
                best_imm,
                -best_new_opens,
                best_closed,
                best_ver,
            )
        else:
            res = None
        plain_eval_cache[ek] = res
        return res

    def _evaluate_shared_target_unit(
        pkg_key: PkgKey,
        t_idx: int,
        covered: frozenset[str],
        wait_days: int,
        open_sig: tuple[tuple[str, int], ...],
    ) -> tuple[float, int, int, int] | None:
        """Evaluate moving a unit-criticality exposure signature to `targets[t_idx]`."""
        ek = (pkg_key, t_idx, wait_days, open_sig)
        if ek in shared_eval_cache:
            return shared_eval_cache[ek]

        open_adv_ids = frozenset(aid for aid, _ in open_sig)
        if not covered:
            gain = 0.0
            imm_saved = 0
            for aid, rem in open_sig:
                gain += _unit_exposure_score(aid, rem, wait_days)
                imm_saved += _unit_immediate(aid, rem < 0)
            res: tuple[float, int, int, int] | None = (gain, imm_saved, 0, len(open_sig))
        else:
            closed_ids = open_adv_ids - covered
            if not closed_ids:
                res = None
            else:
                gain = 0.0
                imm_saved = 0
                for aid, rem in open_sig:
                    if aid in closed_ids:
                        gain += _unit_exposure_score(aid, rem, wait_days)
                        imm_saved += _unit_immediate(aid, rem < 0)
                newly_opened_ids = covered - open_adv_ids
                penalty = 0.0
                for aid in newly_opened_ids:
                    p_score, p_imm = _new_open_penalty(aid, wait_days)
                    penalty += p_score
                    imm_saved -= p_imm
                res = (gain - penalty, imm_saved, -len(newly_opened_ids), len(closed_ids))
        shared_eval_cache[ek] = res
        return res

    # ---- Build candidate pool ----------------------------------------------------------
    # Max-heap entries (negated primary scores, deterministic tie-breakers):
    # (-net, -imm, -neg_new_opens, -closed_count, kind_order, tie_id, payload)
    heap: list[tuple] = []

    # For Rule 4 fallback: all closing plain upgrades & all closing shared target evaluations.
    plain_fallback: list[tuple[float, int, int, int, str, PkgKey, str]] = []
    # shared_bundles[(pkg_key, t_idx)] = list of (dep_id, net, imm, neg_new_opens, closed_count)
    shared_positive_members: dict[
        tuple[PkgKey, int], list[tuple[str, float, int, int, int]]
    ] = {}
    shared_all_closing: dict[
        tuple[PkgKey, int], list[tuple[str, float, int, int, int]]
    ] = {}

    for dep, by_pkg, future_freezes in eligible_exposed:
        if future_freezes is None:
            w_key = tuple(dep.windows)
            wait_days = window_wait_cache.get(w_key)
            if wait_days is None:
                wait_days = _days_until_next_window(dep.windows, None, day)
                window_wait_cache[w_key] = wait_days
        else:
            wait_days = _days_until_next_window(dep.windows, future_freezes, day)

        crit = dep.criticality
        dep_packages = dep.packages
        dep_id = dep.deployment_id

        for pkg_key, exps in by_pkg.items():
            running_ver = dep_packages.get(pkg_key)
            if running_ver is None:
                continue

            targets = _pkg_dedup_targets(pkg_key)
            if not targets:
                continue

            running_vk = parse_version(pkg_key[0], running_ver)
            target_count = 0
            for cand_vk, _, _ in targets:
                if cand_vk > running_vk:
                    target_count += 1
                else:
                    break
            if target_count == 0:
                continue

            open_sig = _make_open_sig(exps, wait_days)

            if pkg_key[0] == "plain":
                evaluated = _evaluate_plain_unit(
                    pkg_key, targets, target_count, wait_days, open_sig
                )
                if evaluated is None:
                    continue
                unit_net, unit_imm, neg_new_opens, closed_count, best_ver = evaluated
                net = crit * unit_net
                imm = crit * unit_imm
                plain_fallback.append(
                    (net, imm, neg_new_opens, closed_count, dep_id, pkg_key, best_ver)
                )
                if net > 0.0 or (net == 0.0 and neg_new_opens == 0 and closed_count > 0):
                    heapq.heappush(
                        heap,
                        (
                            -net,
                            -imm,
                            -neg_new_opens,
                            -closed_count,
                            1,
                            dep_id,
                            pkg_key,
                            best_ver,
                        ),
                    )
            else:
                for t_idx in range(target_count):
                    _cand_vk, _cand_ver, covered = targets[t_idx]
                    ev = _evaluate_shared_target_unit(
                        pkg_key, t_idx, covered, wait_days, open_sig
                    )
                    if ev is None:
                        continue
                    unit_net, unit_imm, neg_new_opens, closed_count = ev
                    net = crit * unit_net
                    imm = crit * unit_imm
                    bk = (pkg_key, t_idx)
                    member = (dep_id, net, imm, neg_new_opens, closed_count)
                    shared_all_closing.setdefault(bk, []).append(member)
                    if net > 0.0 or (net == 0.0 and neg_new_opens == 0 and closed_count > 0):
                        shared_positive_members.setdefault(bk, []).append(member)

    # Push initial shared-slot bundles onto the max-heap
    for (pkg_key, t_idx), members in shared_positive_members.items():
        tot_net = sum(m[1] for m in members)
        tot_imm = sum(m[2] for m in members)
        tot_neg_new = sum(m[3] for m in members)
        tot_closed = sum(m[4] for m in members)
        heapq.heappush(
            heap,
            (
                -tot_net,
                -tot_imm,
                -tot_neg_new,
                -tot_closed,
                0,
                pkg_key,
                t_idx,
                None,
            ),
        )

    # ---- Phase 1: Lazy-greedy submodular selection of positive-gain 1-slot actions -----
    assigned: set[tuple[str, PkgKey]] = set()
    selected_shared: dict[PkgKey, list[tuple[VersionKey, str, frozenset[str], int]]] = {}
    upgrades: list[dict[str, str]] = []
    used_slots = 0

    while used_slots < slots and heap:
        top = heapq.heappop(heap)
        kind = top[4]
        if kind == 1:
            # Plain single-deployment upgrade
            dep_id = top[5]
            pkg_key = top[6]
            best_ver = top[7]
            if (dep_id, pkg_key) in assigned:
                continue
            assigned.add((dep_id, pkg_key))
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": pkg_key[0],
                    "package": pkg_key[1],
                    "version": best_ver,
                }
            )
            used_slots += 1
        else:
            # Shared non-plain bundle (pkg_key, t_idx)
            pkg_key = top[5]
            t_idx = top[6]
            members = shared_positive_members[(pkg_key, t_idx)]
            remaining = [m for m in members if (m[0], pkg_key) not in assigned]
            if not remaining:
                continue
            tot_net = sum(m[1] for m in remaining)
            tot_imm = sum(m[2] for m in remaining)
            tot_neg_new = sum(m[3] for m in remaining)
            tot_closed = sum(m[4] for m in remaining)
            new_score = (-tot_net, -tot_imm, -tot_neg_new, -tot_closed)
            old_score = top[:4]
            if new_score > old_score:
                # Re-insert with updated marginal score (lazy greedy)
                shared_positive_members[(pkg_key, t_idx)] = remaining
                heapq.heappush(
                    heap,
                    (*new_score, 0, pkg_key, t_idx, None),
                )
                continue

            cand_vk, cand_ver, covered = _pkg_dedup_targets(pkg_key)[t_idx]
            eco, pkg = pkg_key
            for m in remaining:
                dep_id = m[0]
                assigned.add((dep_id, pkg_key))
                upgrades.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": cand_ver,
                    }
                )
            selected_shared.setdefault(pkg_key, []).append((cand_vk, cand_ver, covered, t_idx))
            used_slots += 1

    # ---- Phase 2: Strict Rule-4 completion pass if used_slots < slots ------------------
    if used_slots < slots:
        # First attach any unassigned closing deployments to already-selected shared slots
        # only if doing so has net >= 0 (otherwise prefer cleaner spare slots if available).
        # Then greedily pick the best remaining closing action until used_slots == slots or
        # no further allowed upgrade would close any open exposure.
        selected_shared_tidx: set[tuple[PkgKey, int]] = {
            (pk, t_idx)
            for pk, entries in selected_shared.items()
            for (_, _, _, t_idx) in entries
        }
        plain_fallback.sort(key=lambda c: (-c[0], -c[1], -c[2], -c[3], c[4], c[5]))

        while used_slots < slots:
            # Find best remaining plain candidate
            best_plain: tuple[float, int, int, int, str, PkgKey, str] | None = None
            for cand in plain_fallback:
                if (cand[4], cand[5]) not in assigned:
                    best_plain = cand
                    break

            # Find best remaining shared candidate (either 0-slot attachment or 1-slot bundle)
            best_shared_key: tuple[float, int, int, int] | None = None
            best_shared_info: tuple[PkgKey, int, list[tuple[str, float, int, int, int]], bool] | None = None
            for (pkg_key, t_idx), members in shared_all_closing.items():
                rem = [m for m in members if (m[0], pkg_key) not in assigned]
                if not rem:
                    continue
                is_free = (pkg_key, t_idx) in selected_shared_tidx
                if is_free:
                    # For an already-selected slot, only pick the single best unassigned member
                    # or all positive/needed members; taking the best unassigned member avoids
                    # unnecessarily hurting other deployments if net < 0.
                    best_m = max(rem, key=lambda m: (m[1], m[2], m[3], m[4]))
                    rem_use = [best_m]
                else:
                    # Prefer positive members + best non-positive member so we don't drag in
                    # unrelated negative-net deployments.
                    pos = [m for m in rem if m[1] > 0.0]
                    rem_use = pos if pos else [max(rem, key=lambda m: (m[1], m[2], m[3], m[4]))]
                sc = (
                    sum(m[1] for m in rem_use),
                    sum(m[2] for m in rem_use),
                    sum(m[3] for m in rem_use),
                    sum(m[4] for m in rem_use),
                )
                if best_shared_key is None or sc > best_shared_key:
                    best_shared_key = sc
                    best_shared_info = (pkg_key, t_idx, rem_use, is_free)

            if best_plain is None and best_shared_info is None:
                break

            choose_plain = False
            if best_plain is not None:
                if best_shared_key is None:
                    choose_plain = True
                elif (best_plain[0], best_plain[1], best_plain[2], best_plain[3]) > best_shared_key:
                    choose_plain = True

            if choose_plain and best_plain is not None:
                _, _, _, _, dep_id, pkg_key, best_ver = best_plain
                assigned.add((dep_id, pkg_key))
                upgrades.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": pkg_key[0],
                        "package": pkg_key[1],
                        "version": best_ver,
                    }
                )
                used_slots += 1
            elif best_shared_info is not None:
                pkg_key, t_idx, rem_use, is_free = best_shared_info
                cand_vk, cand_ver, covered = _pkg_dedup_targets(pkg_key)[t_idx]
                eco, pkg = pkg_key
                for m in rem_use:
                    dep_id = m[0]
                    assigned.add((dep_id, pkg_key))
                    upgrades.append(
                        {
                            "deployment_id": dep_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": cand_ver,
                        }
                    )
                if not is_free:
                    selected_shared.setdefault(pkg_key, []).append(
                        (cand_vk, cand_ver, covered, t_idx)
                    )
                    selected_shared_tidx.add((pkg_key, t_idx))
                    used_slots += 1

    # ---- Phase 3: Proactive zero-cost clean hitchhiking on already-selected shared slots
    if PROACTIVE_SHARED_UPGRADE and selected_shared:
        deployments = state.deployments
        deps_by_pkg = state.deployments_by_package
        for pkg_key, chosen_list in selected_shared.items():
            # Pick the newest already-selected target for `pkg_key` with ZERO known advisories.
            clean_targets = [entry for entry in chosen_list if not entry[2]]
            if not clean_targets:
                continue
            cand_vk, cand_ver, _covered, _t_idx = max(clean_targets, key=lambda e: e[0])
            eco, pkg = pkg_key
            for did in deps_by_pkg.get(pkg_key, ()):
                if did not in eligible_dep_ids or (did, pkg_key) in assigned:
                    continue
                running_ver = deployments[did].packages.get(pkg_key)
                if running_ver is None:
                    continue
                if parse_version(eco, running_ver) < cand_vk:
                    assigned.add((did, pkg_key))
                    upgrades.append(
                        {
                            "deployment_id": did,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": cand_ver,
                        }
                    )

    upgrades.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return upgrades
