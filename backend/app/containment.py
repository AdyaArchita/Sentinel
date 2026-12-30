"""Containment planner: exhaustive search over 1-, 2-, and 3-action plans
against full multi-host reachability, active exfiltration, and inbound access.

Strict invariants:
1. Reachability is computed from EVERY compromised host (not just the first).
2. "Before" state = base graph + already applied actions.
   "After" state  = already applied actions + candidate's actions.
3. Reachable value and disruption are computed against the CURRENT state so
   services already broken by prior actions are not counted again.
4. Already applied actions are kept visible with applied=True, and are never
   offered again as a new candidate or inside a combination.
5. Locking an account removes ONLY edges whose requires_account matches that account.
6. Evaluates all 1-, 2-, and 3-action combinations of candidate actions, keeps
   non-redundant full blockers (DB + exfil + inbound), with fallback to DB + exfil
   and DB-only when no full blocker exists.
7. Recommends lowest disruption_score, tie-breaking by higher risk_removed_pct,
   then fewer actions.
"""
from __future__ import annotations

from itertools import combinations

import networkx as nx

from .models import BrokenService, ContainmentOption, ContainmentTarget
from .topology import Topology


def _service_is_broken(g: nx.DiGraph, svc: dict) -> bool:
    for src, dst, _port in svc["edges"]:
        if not g.has_edge(src, dst):
            return True
    return False


def _target_key(t: ContainmentTarget) -> tuple:
    return (t.action_type, t.host, t.src, t.dst, t.port, t.username)


def _target_label(t: ContainmentTarget) -> str:
    if t.action_type == "isolate_host":
        return f"Isolate host: {t.host}"
    if t.action_type == "block_connection":
        return f"Block {t.src} → {t.dst} (TCP/{t.port})"
    return f"Lock account: {t.username}"


def _target_id(t: ContainmentTarget) -> str:
    if t.action_type == "isolate_host":
        return f"opt-isolate-{t.host}"
    if t.action_type == "block_connection":
        return f"opt-block-{t.src}-{t.dst}-{t.port}"
    return f"opt-lock-{t.username}"


def _exfil_still_open(g: nx.DiGraph, exfil_sources: list[str]) -> bool:
    for src in exfil_sources:
        if src in g and "gateway" in g and nx.has_path(g, src, "gateway"):
            return True
    return False


def _inbound_still_open(g: nx.DiGraph, inbound_edges: list[tuple[str, str]]) -> bool:
    return any(g.has_edge(u, v) for u, v in inbound_edges)


def _evaluate_targets(
    topo: Topology,
    compromised_hosts: list[str],
    applied_actions: list[ContainmentTarget],
    candidate_targets: list[ContainmentTarget],
    option_id: str,
    label: str,
    action_type: str,
    exfil_sources: list[str],
    inbound_edges: list[tuple[str, str]] | None = None,
    *,
    is_applied_record: bool = False,
) -> ContainmentOption:
    g_before = topo.apply_actions(applied_actions)
    reached_before = topo.reachable_from(g_before, compromised_hosts)
    value_before = max(1, topo.value_of(reached_before))

    if is_applied_record:
        cand_keys = {_target_key(t) for t in candidate_targets}
        prior_actions = [a for a in applied_actions if _target_key(a) not in cand_keys]
        g_prior = topo.apply_actions(prior_actions)
        reached_before = topo.reachable_from(g_prior, compromised_hosts)
        value_before = max(1, topo.value_of(reached_before))
        g_after = topo.apply_actions(applied_actions)
        g_charge_base = g_prior
    else:
        g_after = topo.apply_actions(applied_actions + candidate_targets)
        g_charge_base = g_before

    reached_after = topo.reachable_from(g_after, compromised_hosts)
    value_after = topo.value_of(reached_after)

    crown_reachable_after = topo.crown_jewel in reached_after
    protects_db = not crown_reachable_after
    stops_exfil = (not _exfil_still_open(g_after, exfil_sources)) if exfil_sources else True
    cuts_inb = (not _inbound_still_open(g_after, inbound_edges)) if inbound_edges else True
    risk_removed = round(100.0 * (value_before - value_after) / value_before, 1)

    broken: list[BrokenService] = []
    broken_crit = 0
    for svc in topo.services:
        already_broken = _service_is_broken(g_charge_base, svc)
        if not already_broken and _service_is_broken(g_after, svc):
            broken.append(
                BrokenService(service=svc["name"], host=svc["host"], criticality=svc["criticality"])
            )
            broken_crit += svc["criticality"]

    total_crit = max(1, topo.total_service_criticality)
    disruption = round(100.0 * broken_crit / total_crit, 1)

    return ContainmentOption(
        option_id=option_id,
        label=label,
        action_type=action_type,  # type: ignore[arg-type]
        targets=candidate_targets,
        is_combination=len(candidate_targets) > 1,
        crown_jewel_reachable_after=crown_reachable_after,
        protects_db=protects_db,
        stops_exfiltration=stops_exfil,
        cuts_inbound=cuts_inb,
        assets_still_reachable=len(reached_after),
        reachable_host_ids=sorted(reached_after),
        total_assets=len(topo.hosts),
        broken_services=broken,
        disruption_score=disruption,
        risk_removed_pct=max(0.0, risk_removed),
        recommended=False,
        recommendation_reason="",
        applied=is_applied_record,
    )


def _candidate_single_targets(
    topo: Topology,
    compromised_hosts: list[str],
    applied_actions: list[ContainmentTarget],
    inbound_edges: list[tuple[str, str]] | None = None,
) -> list[tuple[str, str, ContainmentTarget]]:
    g_before = topo.apply_actions(applied_actions)
    applied_keys = {_target_key(t) for t in applied_actions}
    candidates: list[tuple[str, str, ContainmentTarget]] = []
    seen: set[tuple] = set()
    reached = topo.reachable_from(g_before, compromised_hosts)

    for host in sorted(compromised_hosts):
        if host == topo.crown_jewel:
            continue
        t = ContainmentTarget(action_type="isolate_host", host=host)
        k = _target_key(t)
        if k not in seen and k not in applied_keys:
            seen.add(k)
            candidates.append((_target_id(t), _target_label(t), t))

    inbound_set = set(inbound_edges or [])
    for u, v, attrs in sorted(g_before.edges(data=True)):
        port = attrs.get("port")
        if u in compromised_hosts or (u in reached and v == topo.crown_jewel) or (u, v) in inbound_set:
            t = ContainmentTarget(action_type="block_connection", src=u, dst=v, port=port)
            k = _target_key(t)
            if k not in seen and k not in applied_keys:
                seen.add(k)
                candidates.append((_target_id(t), _target_label(t), t))

    accounts_on_paths: set[str] = set()
    for u, v, attrs in g_before.edges(data=True):
        acct = attrs.get("requires_account")
        if acct and u in reached:
            accounts_on_paths.add(acct)
    for acct in sorted(accounts_on_paths):
        t = ContainmentTarget(action_type="lock_account", username=acct)
        k = _target_key(t)
        if k not in seen and k not in applied_keys:
            seen.add(k)
            candidates.append((_target_id(t), _target_label(t), t))

    return candidates


def _prune_redundant(plans: list[ContainmentOption]) -> list[ContainmentOption]:
    """Drop plan P if a strict subset Q achieves the same protection at <= disruption and >= exposure reduction."""
    if not plans:
        return []
    key_sets = [({_target_key(t) for t in p.targets}, p) for p in plans]
    kept: list[ContainmentOption] = []
    for p_keys, p in key_sets:
        p_prot = (p.protects_db, p.stops_exfiltration, p.cuts_inbound)
        redundant = False
        for q_keys, q in key_sets:
            if len(q_keys) < len(p_keys) and q_keys.issubset(p_keys):
                q_prot = (q.protects_db, q.stops_exfiltration, q.cuts_inbound)
                if (
                    q_prot == p_prot
                    and q.disruption_score <= p.disruption_score
                    and q.risk_removed_pct >= p.risk_removed_pct
                ):
                    redundant = True
                    break
        if not redundant:
            kept.append(p)
    return kept


MAX_EXTENDED_ACTIONS = 6
_extended_cache: dict[tuple, ContainmentOption | None] = {}


def _least_disruptive_extended(topo, compromised_hosts, applied, singles, exfil, inbound, limit):
    """Cheapest 4-6 action plan meeting all three goals with disruption below `limit`, else None."""
    key = (
        tuple(sorted(compromised_hosts)), tuple(_target_key(t) for t in applied),
        tuple(c[0] for c in singles), tuple(exfil), tuple(inbound), limit,
    )
    if key in _extended_cache:
        return _extended_cache[key]
    total = max(1, topo.total_service_criticality)
    base = topo.apply_actions(applied)
    live = [s for s in topo.services if not _service_is_broken(base, s)]
    best_key, best_combo = None, None
    for r in range(4, MAX_EXTENDED_ACTIONS + 1):
        for combo in combinations(singles, r):
            g = topo.apply_actions(applied + [c[2] for c in combo])
            cost = round(100.0 * sum(s["criticality"] for s in live if _service_is_broken(g, s)) / total, 1)
            if cost >= limit or (best_key and cost > best_key[0]):
                continue
            reached = topo.reachable_from(g, compromised_hosts)
            if topo.crown_jewel in reached or _exfil_still_open(g, exfil) or _inbound_still_open(g, inbound):
                continue
            rank = (cost, r, topo.value_of(reached))
            if best_key is None or rank < best_key:
                best_key, best_combo = rank, combo
    opt = None
    if best_combo:
        opt = _evaluate_targets(
            topo, compromised_hosts, applied, [c[2] for c in best_combo],
            "opt-combo-" + "+".join(c[0].replace("opt-", "") for c in best_combo),
            " + ".join(c[1] for c in best_combo), "combination", exfil, inbound,
        )
    _extended_cache[key] = opt
    return opt


def plan_containment(
    topo: Topology,
    compromised_hosts: list[str],
    applied_actions: list[ContainmentTarget] | None = None,
    exfil_sources: list[str] | None = None,
    inbound_edges: list[tuple[str, str]] | None = None,
) -> list[ContainmentOption]:
    """Evaluate all 1-, 2-, and 3-action combinations and return ranked non-redundant options."""
    if not compromised_hosts:
        return []

    applied = list(applied_actions or [])
    active_exfil = list(exfil_sources or [])
    active_inbound = list(inbound_edges or [])
    g_before = topo.apply_actions(applied)
    reached_before = topo.reachable_from(g_before, compromised_hosts)
    db_already_protected = topo.crown_jewel not in reached_before
    exfil_already_stopped = (not _exfil_still_open(g_before, active_exfil)) if active_exfil else True
    inbound_already_cut = (not _inbound_still_open(g_before, active_inbound)) if active_inbound else True
    all_already_contained = db_already_protected and exfil_already_stopped and inbound_already_cut

    applied_options: list[ContainmentOption] = []
    seen_applied: set[tuple] = set()
    for t in applied:
        k = _target_key(t)
        if k in seen_applied:
            continue
        seen_applied.add(k)
        opt = _evaluate_targets(
            topo,
            compromised_hosts,
            applied,
            [t],
            _target_id(t),
            _target_label(t),
            t.action_type,
            active_exfil,
            active_inbound,
            is_applied_record=True,
        )
        if all_already_contained:
            opt.recommendation_reason = (
                f"Applied. {topo.crown_jewel} is protected, exfiltration stopped, and inbound access cut."
            )
        elif not db_already_protected:
            opt.recommendation_reason = (
                f"Applied, but {topo.crown_jewel} is still reachable from compromised host(s)."
            )
        elif not exfil_already_stopped:
            opt.recommendation_reason = (
                f"Applied. {topo.crown_jewel} is protected, but outbound exfiltration is still open."
            )
        else:
            opt.recommendation_reason = (
                "Applied. DB and exfiltration stopped, but attacker inbound access is still open."
            )
        applied_options.append(opt)

    if all_already_contained:
        return applied_options

    singles = _candidate_single_targets(topo, compromised_hosts, applied, active_inbound)
    single_opts: list[ContainmentOption] = []
    for oid, label, target in singles:
        single_opts.append(
            _evaluate_targets(
                topo, compromised_hosts, applied, [target], oid, label, target.action_type, active_exfil, active_inbound
            )
        )

    # Exhaustively evaluate all combinations of size 1..3
    combo_opts: list[ContainmentOption] = []
    for r in (2, 3):
        for combo in combinations(singles, r):
            opt = _evaluate_targets(
                topo,
                compromised_hosts,
                applied,
                [c[2] for c in combo],
                "opt-combo-" + "+".join(c[0].replace("opt-", "") for c in combo),
                " + ".join(c[1] for c in combo),
                "combination",
                active_exfil,
                active_inbound,
            )
            combo_opts.append(opt)

    all_evaluated = single_opts + combo_opts
    crown_compromised = topo.crown_jewel in compromised_hosts
    rank_key = lambda o: (o.disruption_score, -o.risk_removed_pct, len(o.targets), o.option_id)

    # Special case: crown jewel itself is already compromised -> damage-control fallback.
    # Normal scenarios (crown_jewel not in compromised_hosts) are completely unchanged below.
    if crown_compromised:
        # Include isolate_host(crown_jewel) as a damage-control candidate if not already applied.
        dc_singles = list(singles)
        applied_keys = {_target_key(t) for t in applied}
        t_cj = ContainmentTarget(action_type="isolate_host", host=topo.crown_jewel)
        if _target_key(t_cj) not in applied_keys and all(_target_key(c[2]) != _target_key(t_cj) for c in dc_singles):
            dc_singles.append((_target_id(t_cj), _target_label(t_cj), t_cj))

        dc_all: list[ContainmentOption] = []
        for oid, label, target in dc_singles:
            dc_all.append(
                _evaluate_targets(
                    topo, compromised_hosts, applied, [target], oid, label, target.action_type, active_exfil, active_inbound
                )
            )
        for r in (2, 3):
            for combo in combinations(dc_singles, r):
                dc_all.append(
                    _evaluate_targets(
                        topo,
                        compromised_hosts,
                        applied,
                        [c[2] for c in combo],
                        "opt-combo-" + "+".join(c[0].replace("opt-", "") for c in combo),
                        " + ".join(c[1] for c in combo),
                        "combination",
                        active_exfil,
                        active_inbound,
                    )
                )

        dc_key = lambda o: (-o.risk_removed_pct, o.disruption_score, len(o.targets), o.option_id)
        stop_exfil_pool = _prune_redundant([o for o in dc_all if o.stops_exfiltration and o.cuts_inbound])
        if not stop_exfil_pool:
            stop_exfil_pool = _prune_redundant([o for o in dc_all if o.stops_exfiltration])

        if stop_exfil_pool:
            best_dc = min(stop_exfil_pool, key=dc_key)
            best_dc.recommended = True
            best_dc.recommendation_reason = (
                f"Damage control: {topo.crown_jewel} is already compromised. "
                f"Stops outbound exfiltration and maximizes exposure cut ({best_dc.risk_removed_pct:.1f}%) "
                f"among evaluated 1–3 action plans."
            )
            ordered_dc = sorted(stop_exfil_pool, key=dc_key)[:4]
            for o in ordered_dc:
                if o.option_id != best_dc.option_id:
                    o.recommendation_reason = (
                        "Damage control alternative: stops exfiltration, lower exposure cut or higher disruption."
                    )
        else:
            # No 1-3 action plan stops exfiltration: say so clearly and show possible actions.
            fallback_pool = sorted(dc_all, key=dc_key)
            ordered_dc = fallback_pool[:4]
            for o in ordered_dc:
                o.recommendation_reason = (
                    "Damage control: no evaluated 1–3 action plan stops exfiltration — "
                    "does NOT claim the data leak is stopped."
                )

        seen_dc: set[str] = set()
        out_dc: list[ContainmentOption] = []
        for o in ordered_dc + dc_all[: len(dc_singles)]:
            if o.option_id not in seen_dc:
                seen_dc.add(o.option_id)
                out_dc.append(o)
        return applied_options + out_dc

    full_blockers = _prune_redundant(
        [o for o in all_evaluated if o.protects_db and o.stops_exfiltration and o.cuts_inbound]
    )
    both_safe = _prune_redundant(
        [o for o in all_evaluated if o.protects_db and o.stops_exfiltration]
    )
    protective_db = _prune_redundant([o for o in all_evaluated if o.protects_db])

    # Fallback hierarchy: DB + exfil + inbound -> DB + exfil -> DB only
    ranked_pool = full_blockers if full_blockers else (both_safe if both_safe else protective_db)

    best: ContainmentOption | None = None
    best_higher_exp: ContainmentOption | None = None

    if ranked_pool:
        best = min(ranked_pool, key=rank_key)
        best.recommended = True
        prefix = "Combined option: " if best.is_combination else ""
        if best.protects_db and best.stops_exfiltration and best.cuts_inbound:
            goals = [f"protects {topo.crown_jewel}"]
            if active_exfil:
                goals.append("stops exfiltration")
            if active_inbound:
                goals.append("cuts inbound access")
            goal_msg = ", ".join(goals)
        elif not best.cuts_inbound:
            goal_msg = (
                f"protects {topo.crown_jewel} and stops exfiltration, but no evaluated option of size ≤3 cuts inbound access"
            )
        else:
            goal_msg = f"cuts every path to {topo.crown_jewel} (note: outbound leak still open)"
        best.recommendation_reason = (
            f"{prefix}Lowest disruption among plans of up to 3 actions ({best.disruption_score}) that {goal_msg} "
            f"from {', '.join(compromised_hosts)}."
        )

        # Find best higher-exposure-reduction alternative in the same ranked pool
        higher_exp_cands = [
            o for o in ranked_pool if o.option_id != best.option_id and o.risk_removed_pct > best.risk_removed_pct
        ]
        if higher_exp_cands:
            best_higher_exp = min(
                higher_exp_cands,
                key=lambda o: (-o.risk_removed_pct, o.disruption_score, len(o.targets), o.option_id),
            )
            best_higher_exp.recommendation_reason = (
                f"Higher exposure cut ({best_higher_exp.risk_removed_pct:.1f}% vs {best.risk_removed_pct:.1f}%), "
                f"{best_higher_exp.assets_still_reachable} of {best_higher_exp.total_assets} hosts reachable, "
                f"at higher disruption ({best_higher_exp.disruption_score} vs {best.disruption_score})."
            )

    # Set clear reasons on remaining options
    for o in ranked_pool:
        if best and o.option_id == best.option_id:
            continue
        if best_higher_exp and o.option_id == best_higher_exp.option_id:
            continue
        o.recommendation_reason = (
            f"Higher disruption ({o.disruption_score} vs {best.disruption_score}) among the options evaluated."
            if best
            else ""
        )

    for o in single_opts:
        if best and o.option_id == best.option_id:
            continue
        if best_higher_exp and o.option_id == best_higher_exp.option_id:
            continue
        if not o.protects_db and not o.stops_exfiltration:
            o.recommendation_reason = f"Leaves {topo.crown_jewel} reachable and outbound leak active."
        elif not o.protects_db:
            o.recommendation_reason = f"Does NOT protect {topo.crown_jewel}: path remains open."
        elif not o.stops_exfiltration:
            o.recommendation_reason = f"Protects {topo.crown_jewel}, but leaves outbound exfiltration active."
        elif not o.cuts_inbound:
            o.recommendation_reason = "Protects DB and stops leak, but leaves inbound access open."
        elif not ranked_pool:
            o.recommendation_reason = f"No evaluated option (up to 3 actions) protects {topo.crown_jewel}."

    # Compose ordered output: applied first, recommended, best higher-exposure-reduction, other ranked combos, then single options.
    seen_ids: set[str] = set()
    kept: list[ContainmentOption] = []

    def add_unique(opt: ContainmentOption) -> None:
        if opt.option_id not in seen_ids:
            seen_ids.add(opt.option_id)
            kept.append(opt)

    if best:
        add_unique(best)
    if best_higher_exp:
        add_unique(best_higher_exp)
    if best and best.protects_db and best.stops_exfiltration and best.cuts_inbound:
        ext = _least_disruptive_extended(
            topo, compromised_hosts, applied, singles, active_exfil, active_inbound, best.disruption_score
        )
        if ext:
            ext.recommendation_reason = (
                f"Least disruption with up to {MAX_EXTENDED_ACTIONS} actions: {ext.disruption_score} vs "
                f"{best.disruption_score}, but takes {len(ext.targets)} actions instead of {len(best.targets)}."
            )
            add_unique(ext)
    for o in sorted(ranked_pool, key=rank_key)[:4]:
        add_unique(o)
    if active_exfil:
        db_only_only = [o for o in protective_db if not o.stops_exfiltration]
        if db_only_only:
            add_unique(min(db_only_only, key=rank_key))
    for o in sorted(single_opts, key=lambda x: (not x.protects_db, x.disruption_score, -x.risk_removed_pct, x.option_id)):
        add_unique(o)

    return applied_options + kept
