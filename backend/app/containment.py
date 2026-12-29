"""Containment planner: simulates every option against full multi-host reachability.

Strict invariants:
1. Reachability is computed from EVERY compromised host (not just the first).
2. "Before" state = base graph + already applied actions.
   "After" state  = already applied actions + candidate's actions.
3. Reachable value and disruption are computed against the CURRENT state so
   services already broken by prior actions are not counted again.
4. Already applied actions are kept visible with applied=True, and are never
   offered again as a new candidate or inside a combination.
5. Locking an account removes ONLY edges whose requires_account matches that account.
6. If the crown jewel is already unreachable, recommend nothing further and say it is protected.
7. If no evaluated 1- or 2-action option protects it, say so plainly.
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


def _evaluate_targets(
    topo: Topology,
    compromised_hosts: list[str],
    applied_actions: list[ContainmentTarget],
    candidate_targets: list[ContainmentTarget],
    option_id: str,
    label: str,
    action_type: str,
    *,
    is_applied_record: bool = False,
) -> ContainmentOption:
    g_before = topo.apply_actions(applied_actions)
    reached_before = topo.reachable_from(g_before, compromised_hosts)
    value_before = max(1, topo.value_of(reached_before))

    if is_applied_record:
        # Already applied: report its current-state view without re-charging its own disruption.
        g_after = g_before
    else:
        g_after = topo.apply_actions(applied_actions + candidate_targets)

    reached_after = topo.reachable_from(g_after, compromised_hosts)
    value_after = topo.value_of(reached_after)

    crown_reachable_after = topo.crown_jewel in reached_after
    risk_removed = round(100.0 * (value_before - value_after) / value_before, 1)

    broken: list[BrokenService] = []
    broken_crit = 0
    for svc in topo.services:
        already_broken = _service_is_broken(g_before, svc)
        if is_applied_record:
            # Show services that this individual target itself breaks on the base graph.
            g_single = topo.apply_actions(candidate_targets)
            if _service_is_broken(g_single, svc):
                broken.append(
                    BrokenService(service=svc["name"], host=svc["host"], criticality=svc["criticality"])
                )
                broken_crit += svc["criticality"]
        else:
            # Only charge disruption for services NOT already broken in the current state.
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
) -> list[tuple[str, str, ContainmentTarget]]:
    """Build deterministic single containment candidates from the CURRENT graph state."""
    g_before = topo.apply_actions(applied_actions)
    applied_keys = {_target_key(t) for t in applied_actions}
    candidates: list[tuple[str, str, ContainmentTarget]] = []
    seen: set[tuple] = set()
    reached = topo.reachable_from(g_before, compromised_hosts)

    # 1. Isolate each compromised host (skip crown jewel itself as a containment target)
    for host in sorted(compromised_hosts):
        if host == topo.crown_jewel:
            continue
        t = ContainmentTarget(action_type="isolate_host", host=host)
        k = _target_key(t)
        if k not in seen and k not in applied_keys:
            seen.add(k)
            candidates.append((_target_id(t), _target_label(t), t))

    # 2. Block each active outgoing edge from compromised hosts OR edges entering crown_jewel from reachable hosts
    for u, v, attrs in sorted(g_before.edges(data=True)):
        port = attrs.get("port")
        if u in compromised_hosts or (u in reached and v == topo.crown_jewel):
            t = ContainmentTarget(action_type="block_connection", src=u, dst=v, port=port)
            k = _target_key(t)
            if k not in seen and k not in applied_keys:
                seen.add(k)
                candidates.append((_target_id(t), _target_label(t), t))

    # 3. Lock each account required on any active edge leaving a reachable host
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


def plan_containment(
    topo: Topology,
    compromised_hosts: list[str],
    applied_actions: list[ContainmentTarget] | None = None,
) -> list[ContainmentOption]:
    """Generate, score, and rank containment options (plus combinations if needed)."""
    if not compromised_hosts:
        return []

    applied = list(applied_actions or [])
    g_before = topo.apply_actions(applied)
    reached_before = topo.reachable_from(g_before, compromised_hosts)
    already_protected = topo.crown_jewel not in reached_before

    # Always keep already applied actions visible in the UI as applied (deduplicated).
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
            is_applied_record=True,
        )
        if already_protected:
            opt.recommendation_reason = (
                f"Applied. {topo.crown_jewel} is protected: no path remains from compromised hosts."
            )
        else:
            opt.recommendation_reason = (
                f"Applied, but {topo.crown_jewel} is still reachable from compromised host(s)."
            )
        applied_options.append(opt)

    # If the crown jewel is already unreachable, recommend nothing further.
    if already_protected:
        return applied_options

    singles = _candidate_single_targets(topo, compromised_hosts, applied)
    options: list[ContainmentOption] = []
    for oid, label, target in singles:
        options.append(
            _evaluate_targets(topo, compromised_hosts, applied, [target], oid, label, target.action_type)
        )

    protective_singles = [o for o in options if not o.crown_jewel_reachable_after]

    # Generate 2-action combinations from non-applied candidates if NO single action protects the crown jewel.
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
            )
            if not opt.crown_jewel_reachable_after:
                options.append(opt)

    # Pick recommendation: lowest disruption_score among evaluated protective options (tie-break: highest reachable value reduced).
    protective = [o for o in options if not o.crown_jewel_reachable_after]
    if protective:
        best = min(protective, key=lambda o: (o.disruption_score, -o.risk_removed_pct, o.is_combination, o.option_id))
        best.recommended = True
        prefix = "Combined option required: no single action cuts every path. " if best.is_combination else ""
        best.recommendation_reason = (
            f"{prefix}Lowest disruption among the options evaluated ({best.disruption_score}) that cuts "
            f"every path to {topo.crown_jewel} from all compromised hosts ({', '.join(compromised_hosts)})."
        )
        for o in options:
            if o.option_id == best.option_id:
                continue
            if o.crown_jewel_reachable_after:
                o.recommendation_reason = (
                    f"Does NOT protect {topo.crown_jewel}: compromised host(s) can still reach it."
                )
            else:
                o.recommendation_reason = (
                    f"Protects {topo.crown_jewel}, but higher disruption ({o.disruption_score} vs {best.disruption_score}) "
                    f"among the options evaluated."
                )
    else:
        for o in options:
            o.recommendation_reason = (
                f"No evaluated 1- or 2-action option protects {topo.crown_jewel}: "
                f"path remains from compromised host(s)."
            )

    # Sort cleanly: recommended first, then protective sorted by disruption, then non-protective single options.
    options.sort(
        key=lambda o: (
            not o.recommended,
            o.crown_jewel_reachable_after,
            o.is_combination,
            o.disruption_score,
            -o.risk_removed_pct,
            o.option_id,
        )
    )

    kept: list[ContainmentOption] = []
    combo_count = 0
    for o in options:
        if o.is_combination and not o.recommended:
            if combo_count >= 3:
                continue
            combo_count += 1
        kept.append(o)

    # Put already-applied options after the active recommendation so they remain visible in the UI.
    return kept + applied_options
