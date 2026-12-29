"""Containment planner: simulates every option against full multi-host reachability.

Strict invariants:
1. Reachability is computed from EVERY compromised host (not just the first).
2. Locking an account removes ONLY edges whose requires_account matches that account.
3. No hand-written scores: risk_removed_pct and disruption_score come purely from topology.json.
4. If no single action cuts every path to the crown jewel, 2-action combinations are evaluated.
"""
from __future__ import annotations

from itertools import combinations

from .models import BrokenService, ContainmentOption, ContainmentTarget
from .topology import Topology


def _evaluate_targets(
    topo: Topology,
    compromised_hosts: list[str],
    targets: list[ContainmentTarget],
    option_id: str,
    label: str,
    action_type: str,
    applied_keys: set[tuple],
) -> ContainmentOption:
    g_before = topo.base_graph
    reached_before = topo.reachable_from(g_before, compromised_hosts)
    value_before = max(1, topo.value_of(reached_before))

    g_after = topo.apply_actions(targets)
    reached_after = topo.reachable_from(g_after, compromised_hosts)
    value_after = topo.value_of(reached_after)

    crown_reachable_after = topo.crown_jewel in reached_after
    risk_removed = round(100.0 * (value_before - value_after) / value_before, 1)

    broken: list[BrokenService] = []
    broken_crit = 0
    for svc in topo.services:
        # A service breaks if ANY of its required edges is removed by the action(s).
        for src, dst, port in svc["edges"]:
            if not g_after.has_edge(src, dst):
                broken.append(
                    BrokenService(service=svc["name"], host=svc["host"], criticality=svc["criticality"])
                )
                broken_crit += svc["criticality"]
                break

    total_crit = max(1, topo.total_service_criticality)
    disruption = round(100.0 * broken_crit / total_crit, 1)
    is_applied = any(_target_key(t) in applied_keys for t in targets) and all(
        _target_key(t) in applied_keys for t in targets
    )

    return ContainmentOption(
        option_id=option_id,
        label=label,
        action_type=action_type,  # type: ignore[arg-type]
        targets=targets,
        is_combination=len(targets) > 1,
        crown_jewel_reachable_after=crown_reachable_after,
        assets_still_reachable=len(reached_after),
        total_assets=len(topo.hosts),
        broken_services=broken,
        disruption_score=disruption,
        risk_removed_pct=max(0.0, risk_removed),
        recommended=False,
        recommendation_reason="",
        applied=is_applied,
    )


def _target_key(t: ContainmentTarget) -> tuple:
    return (t.action_type, t.host, t.src, t.dst, t.port, t.username)


def _candidate_single_targets(topo: Topology, compromised_hosts: list[str]) -> list[tuple[str, str, ContainmentTarget]]:
    """Build deterministic single containment candidates relevant to compromised hosts & reachable paths."""
    candidates: list[tuple[str, str, ContainmentTarget]] = []
    seen: set[tuple] = set()
    reached = topo.reachable_from(topo.base_graph, compromised_hosts)

    # 1. Isolate each compromised host (skip crown jewel itself as a containment target)
    for host in sorted(compromised_hosts):
        if host == topo.crown_jewel:
            continue
        t = ContainmentTarget(action_type="isolate_host", host=host)
        if _target_key(t) not in seen:
            seen.add(_target_key(t))
            candidates.append((f"opt-isolate-{host}", f"Isolate host: {host}", t))

    # 2. Block each outgoing edge from compromised hosts OR edges directly entering crown_jewel from reachable hosts
    for u, v, attrs in sorted(topo.base_graph.edges(data=True)):
        port = attrs.get("port")
        if u in compromised_hosts or (u in reached and v == topo.crown_jewel):
            t = ContainmentTarget(action_type="block_connection", src=u, dst=v, port=port)
            if _target_key(t) not in seen:
                seen.add(_target_key(t))
                candidates.append(
                    (f"opt-block-{u}-{v}-{port}", f"Block {u} → {v} (TCP/{port})", t)
                )

    # 3. Lock each account required on any edge leaving a reachable host
    accounts_on_paths: set[str] = set()
    for u, v, attrs in topo.base_graph.edges(data=True):
        acct = attrs.get("requires_account")
        if acct and u in reached:
            accounts_on_paths.add(acct)
    for acct in sorted(accounts_on_paths):
        t = ContainmentTarget(action_type="lock_account", username=acct)
        if _target_key(t) not in seen:
            seen.add(_target_key(t))
            candidates.append((f"opt-lock-{acct}", f"Lock account: {acct}", t))

    return candidates


def plan_containment(
    topo: Topology,
    compromised_hosts: list[str],
    applied_actions: list[ContainmentTarget] | None = None,
) -> list[ContainmentOption]:
    """Generate, score, and rank containment options (plus combinations if needed)."""
    if not compromised_hosts:
        return []

    applied_keys = {_target_key(t) for t in (applied_actions or [])}
    singles = _candidate_single_targets(topo, compromised_hosts)

    options: list[ContainmentOption] = []
    for oid, label, target in singles:
        options.append(
            _evaluate_targets(topo, compromised_hosts, [target], oid, label, target.action_type, applied_keys)
        )

    protective_singles = [o for o in options if not o.crown_jewel_reachable_after]

    # Always generate 2-action combinations if NO single action protects the crown jewel
    if not protective_singles:
        # Limit combination pool to block_connection & isolate_host for clarity & speed
        combo_pool = [c for c in singles if c[2].action_type in ("block_connection", "isolate_host", "lock_account")]
        for (id1, lbl1, t1), (id2, lbl2, t2) in combinations(combo_pool, 2):
            if t1.action_type == "isolate_host" and t2.action_type == "isolate_host" and t1.host == t2.host:
                continue
            opt = _evaluate_targets(
                topo,
                compromised_hosts,
                [t1, t2],
                f"opt-combo-{id1.replace('opt-', '')}+{id2.replace('opt-', '')}",
                f"{lbl1} + {lbl2}",
                "combination",
                applied_keys,
            )
            if not opt.crown_jewel_reachable_after:
                options.append(opt)

    # Pick recommendation: lowest disruption_score among protective options (tie-break: highest risk_removed_pct)
    protective = [o for o in options if not o.crown_jewel_reachable_after]
    if protective:
        best = min(protective, key=lambda o: (o.disruption_score, -o.risk_removed_pct, o.is_combination, o.option_id))
        best.recommended = True
        prefix = "Combined option required: no single action cuts every path. " if best.is_combination else ""
        best.recommendation_reason = (
            f"{prefix}Lowest disruption ({best.disruption_score}) that cuts every path to "
            f"{topo.crown_jewel} from all compromised hosts ({', '.join(compromised_hosts)})."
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
                    f"Protects {topo.crown_jewel}, but higher disruption ({o.disruption_score} vs {best.disruption_score})."
                )
    else:
        for o in options:
            o.recommendation_reason = (
                f"Does NOT protect {topo.crown_jewel}: path remains from compromised host(s)."
            )

    # Sort cleanly: recommended first, then protective sorted by disruption, then non-protective single options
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
    # Always keep the recommended option + all single options + up to 4 combinations for crisp UI
    kept: list[ContainmentOption] = []
    combo_count = 0
    for o in options:
        if o.is_combination and not o.recommended:
            if combo_count >= 3:
                continue
            combo_count += 1
        kept.append(o)
    return kept
