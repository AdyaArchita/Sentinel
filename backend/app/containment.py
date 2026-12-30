"""Containment planner: simulates every option against full multi-host reachability
AND active outbound exfiltration paths.

Strict invariants:
1. Reachability is computed from EVERY compromised host (not just the first).
2. "Before" state = base graph + already applied actions.
   "After" state  = already applied actions + candidate's actions.
3. Reachable value and disruption are computed against the CURRENT state so
   services already broken by prior actions are not counted again.
4. Already applied actions are kept visible with applied=True, and are never
   offered again as a new candidate or inside a combination.
5. Locking an account removes ONLY edges whose requires_account matches that account.
6. Every option reports both protects_db and stops_exfiltration.
   If active exfiltration is occurring and the best DB-only option leaves exfiltration
   open, an immediate egress block / isolate action is added to the recommendation.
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


def _egress_stop_candidates(
    topo: Topology,
    applied_actions: list[ContainmentTarget],
    exfil_sources: list[str],
    exclude_keys: set[tuple],
) -> list[ContainmentTarget]:
    """Immediate actions that cut outbound exfiltration to gateway."""
    g_before = topo.apply_actions(applied_actions)
    out: list[ContainmentTarget] = []
    for src in sorted(exfil_sources):
        if g_before.has_edge(src, "gateway"):
            port = g_before.edges[src, "gateway"].get("port")
            t = ContainmentTarget(action_type="block_connection", src=src, dst="gateway", port=port)
            if _target_key(t) not in exclude_keys:
                out.append(t)
        t_iso = ContainmentTarget(action_type="isolate_host", host=src)
        if _target_key(t_iso) not in exclude_keys:
            out.append(t_iso)
    return out


def plan_containment(
    topo: Topology,
    compromised_hosts: list[str],
    applied_actions: list[ContainmentTarget] | None = None,
    exfil_sources: list[str] | None = None,
    inbound_edges: list[tuple[str, str]] | None = None,
) -> list[ContainmentOption]:
    """Generate, score, and rank containment options (plus combinations when needed)."""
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
    options: list[ContainmentOption] = []
    for oid, label, target in singles:
        options.append(
            _evaluate_targets(
                topo, compromised_hosts, applied, [target], oid, label, target.action_type, active_exfil, active_inbound
            )
        )

    protective_singles = [o for o in options if o.protects_db]

    # Generate 2-action combinations if NO single action protects the crown jewel.
    if not protective_singles:
        combo_pool = [c for c in singles if c[2].action_type in ("block_connection", "isolate_host", "lock_account")]
        for (id1, lbl1, t1), (id2, lbl2, t2) in combinations(combo_pool, 2):
            if t1.action_type == "isolate_host" and t2.action_type == "isolate_host" and t1.host == t2.host:
                continue
            opt = _evaluate_targets(
                topo,
                compromised_hosts,
                applied,
                [t1, t2],
                f"opt-combo-{id1.replace('opt-', '')}+{id2.replace('opt-', '')}",
                f"{lbl1} + {lbl2}",
                "combination",
                active_exfil,
                active_inbound,
            )
            if opt.protects_db:
                options.append(opt)

    # Augment DB-protective options with egress block if active exfiltration remains open.
    protective_db = [o for o in options if o.protects_db]
    both_safe = [o for o in protective_db if o.stops_exfiltration]

    if protective_db and not both_safe and active_exfil:
        best_db_only = min(
            protective_db,
            key=lambda o: (o.disruption_score, -o.risk_removed_pct, o.is_combination, o.option_id),
        )
        base_keys = {_target_key(t) for t in best_db_only.targets} | {_target_key(t) for t in applied}
        egress_cands = _egress_stop_candidates(topo, applied, active_exfil, base_keys)
        for ec in egress_cands:
            combined_targets = list(best_db_only.targets) + [ec]
            opt = _evaluate_targets(
                topo,
                compromised_hosts,
                applied,
                combined_targets,
                f"{best_db_only.option_id}+{_target_id(ec).replace('opt-', '')}",
                f"{best_db_only.label} + {_target_label(ec)}",
                "combination",
                active_exfil,
                active_inbound,
            )
            if opt.protects_db and opt.stops_exfiltration:
                options.append(opt)
        both_safe = [o for o in options if o.protects_db and o.stops_exfiltration]

    # Augment best DB+exfil option with inbound block (e.g. gateway -> ws-03) if inbound remains open.
    all_three_safe = [o for o in both_safe if o.cuts_inbound]
    if both_safe and not all_three_safe and active_inbound:
        best_two = min(
            both_safe,
            key=lambda o: (o.disruption_score, -o.risk_removed_pct, o.is_combination, o.option_id),
        )
        base_keys = {_target_key(t) for t in best_two.targets} | {_target_key(t) for t in applied}
        inbound_cands: list[ContainmentTarget] = []
        for u, v in active_inbound:
            if g_before.has_edge(u, v):
                port = g_before.edges[u, v].get("port")
                t = ContainmentTarget(action_type="block_connection", src=u, dst=v, port=port)
                if _target_key(t) not in base_keys:
                    inbound_cands.append(t)
        for ic in inbound_cands:
            combined_targets = list(best_two.targets) + [ic]
            opt = _evaluate_targets(
                topo,
                compromised_hosts,
                applied,
                combined_targets,
                f"{best_two.option_id}+{_target_id(ic).replace('opt-', '')}",
                f"{best_two.label} + {_target_label(ic)}",
                "combination",
                active_exfil,
                active_inbound,
            )
            if opt.protects_db and opt.stops_exfiltration and opt.cuts_inbound:
                options.append(opt)
        all_three_safe = [o for o in options if o.protects_db and o.stops_exfiltration and o.cuts_inbound]

    # Pick recommendation: prefer DB + exfil + inbound; fallback to DB + exfil, then DB only.
    ranked_pool = all_three_safe if all_three_safe else (both_safe if both_safe else protective_db)
    if ranked_pool:
        best = min(
            ranked_pool,
            key=lambda o: (o.disruption_score, -o.risk_removed_pct, o.is_combination, o.option_id),
        )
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
                f"protects {topo.crown_jewel} and stops exfiltration, but no evaluated option also cuts inbound access"
            )
        else:
            goal_msg = f"cuts every path to {topo.crown_jewel} (note: outbound leak still open)"
        best.recommendation_reason = (
            f"{prefix}Lowest disruption among the options evaluated ({best.disruption_score}) that {goal_msg} "
            f"from {', '.join(compromised_hosts)}."
        )
        for o in options:
            if o.option_id == best.option_id:
                continue
            if not o.protects_db and not o.stops_exfiltration:
                o.recommendation_reason = f"Leaves {topo.crown_jewel} reachable and outbound leak active."
            elif not o.protects_db:
                o.recommendation_reason = f"Does NOT protect {topo.crown_jewel}: path remains open."
            elif not o.stops_exfiltration:
                o.recommendation_reason = f"Protects {topo.crown_jewel}, but leaves outbound exfiltration active."
            else:
                o.recommendation_reason = (
                    f"Higher disruption ({o.disruption_score} vs {best.disruption_score}) among the options evaluated."
                )
    else:
        for o in options:
            o.recommendation_reason = (
                f"No evaluated 1- or 2-action option protects {topo.crown_jewel}: path remains open."
            )

    options.sort(
        key=lambda o: (
            not o.recommended,
            not (o.protects_db and o.stops_exfiltration and o.cuts_inbound),
            not (o.protects_db and o.stops_exfiltration),
            not o.protects_db,
            o.disruption_score,
            -o.risk_removed_pct,
            o.option_id,
        )
    )

    # Keep recommended + best DB-only comparison + top combos + all single options.
    kept: list[ContainmentOption] = []
    combo_count = 0
    kept_db_only_combo = False
    for o in options:
        if o.is_combination and not o.recommended:
            if o.protects_db and not o.stops_exfiltration and not kept_db_only_combo:
                kept_db_only_combo = True
                kept.append(o)
                continue
            if combo_count >= 3:
                continue
            combo_count += 1
        kept.append(o)

    return kept + applied_options
