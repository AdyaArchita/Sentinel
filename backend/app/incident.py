"""Incident builder: correlates linked alerts into one ordered attack chain.

Fix #2: Unlinked benign bursts (like the nightly backup from backup-srv) stay in
standalone_alert_ids so they can be dismissed without ever entering incident.stages.
"""
from __future__ import annotations

import networkx as nx

from .containment import plan_containment
from .models import Alert, AlertGroup, ContainmentTarget, GraphEdge, Incident, IncidentStage
from .topology import Topology


def group_alerts(alerts: list[Alert]) -> list[AlertGroup]:
    """Group repeated alerts by (src_host, detector) with count and first/last seen."""
    buckets: dict[tuple[str, str], list[Alert]] = {}
    for a in sorted(alerts, key=lambda x: (x.sim_time_sec, x.alert_id)):
        key = (a.src_host, a.detector)
        buckets.setdefault(key, []).append(a)
    groups: list[AlertGroup] = []
    for (src_host, detector), items in buckets.items():
        first = items[0]
        last = items[-1]
        status = "active" if any(i.status == "active" for i in items) else "false_positive"
        groups.append(
            AlertGroup(
                group_key=f"{src_host}:{detector}",
                src_host=src_host,
                detector=detector,
                layer=first.layer,
                mitre_id=first.mitre_id,
                title=first.title,
                count=len(items),
                first_seen_sec=first.sim_time_sec,
                last_seen_sec=last.sim_time_sec,
                alert_ids=[i.alert_id for i in items],
                status=status,  # type: ignore[arg-type]
            )
        )
    groups.sort(key=lambda g: (g.first_seen_sec, g.group_key))
    return groups


def _has_path(g: nx.DiGraph, src: str, dst: str) -> bool:
    return nx.has_path(g, src, dst)


def build_incident(
    topo: Topology,
    alerts: list[Alert],
    applied_actions: list[ContainmentTarget],
    summary: str | None = None,
) -> Incident:
    active_alerts = [a for a in alerts if a.status == "active"]
    dismissed_ids = [a.alert_id for a in alerts if a.status == "false_positive"]

    # Sort deterministically by sim_time_sec then alert_id
    active_alerts.sort(key=lambda a: (a.sim_time_sec, a.alert_id))

    # Determine seed attack hosts:
    # A host becomes compromised when:
    # - repeated_logins_success lands on dst_host
    # - first_time_internal_connection lands on dst_host (excluding crown_jewel unless it's actually compromised;
    #   for the demo we mark ws-03 on brute-force success and file-srv on lateral movement from compromised ws-03).
    compromised: list[str] = []
    linked_alert_ids: set[str] = set()
    chain_hosts: set[str] = set()

    # Pass 1: find scan / brute-force / ML alerts to seed the attack chain.
    # ML Portscan (T1046) alerts join the chain only when an active scan_fan_out rule
    # alert agrees on the same (src_host, dst_host), regardless of arrival order.
    active_scan_pairs = {
        (a.src_host, a.dst_host) for a in active_alerts if a.detector == "scan_fan_out"
    }
    for a in active_alerts:
        if a.detector == "xgboost_flow_classifier" and a.mitre_id == "T1046":
            if (a.src_host, a.dst_host) not in active_scan_pairs:
                continue
        if a.detector in ("scan_fan_out", "repeated_logins", "repeated_logins_success", "xgboost_flow_classifier"):
            linked_alert_ids.add(a.alert_id)
            chain_hosts.add(a.src_host)
            chain_hosts.add(a.dst_host)
            if a.detector == "repeated_logins_success" and a.dst_host not in compromised:
                compromised.append(a.dst_host)

    # Pass 2: propagate lateral movement & exfiltration linked to compromised/chain hosts
    exfil_sources: list[str] = []
    changed = True
    while changed:
        changed = False
        for a in active_alerts:
            if a.alert_id in linked_alert_ids:
                continue
            if a.detector == "first_time_internal_connection" and a.src_host in compromised:
                linked_alert_ids.add(a.alert_id)
                chain_hosts.add(a.src_host)
                chain_hosts.add(a.dst_host)
                if a.dst_host != topo.crown_jewel and a.dst_host not in compromised:
                    compromised.append(a.dst_host)
                changed = True
            elif a.detector == "unusual_outbound_volume" and a.src_host in compromised:
                linked_alert_ids.add(a.alert_id)
                chain_hosts.add(a.src_host)
                chain_hosts.add(a.dst_host)
                if a.src_host not in exfil_sources:
                    exfil_sources.append(a.src_host)
                changed = True

    chain_alerts = [a for a in active_alerts if a.alert_id in linked_alert_ids]
    standalone_ids = [a.alert_id for a in active_alerts if a.alert_id not in linked_alert_ids]

    # Build ordered stages strictly from chain_alerts (NEVER standalone alerts like nightly backup).
    # Merge duplicate T1046 port-scan alerts on the same (src_host, dst_host) into one stage.
    stages: list[IncidentStage] = []
    portscan_stage_by_pair: dict[tuple[str, str], IncidentStage] = {}
    for a in chain_alerts:
        if a.mitre_id == "T1046":
            pk = (a.src_host, a.dst_host)
            existing = portscan_stage_by_pair.get(pk)
            if existing is not None:
                if a.alert_id not in existing.alert_ids:
                    existing.alert_ids.append(a.alert_id)
                if a.data_origin == "dataset_heldout":
                    existing.data_origin = "dataset_heldout"
                if "ML + Rule" not in existing.label:
                    existing.label = f"Port Scan ({a.src_host} → {a.dst_host}, ML + Rule)"
                continue
        stage = IncidentStage(
            stage_order=len(stages) + 1,
            mitre_id=a.mitre_id,
            label=a.title,
            alert_ids=[a.alert_id],
            src_host=a.src_host,
            dst_host=a.dst_host,
            sim_time_sec=a.sim_time_sec,
            data_origin=a.data_origin,
        )
        stages.append(stage)
        if a.mitre_id == "T1046":
            portscan_stage_by_pair[(a.src_host, a.dst_host)] = stage

    # Graph edges: when no host is confirmed compromised, draw scan-only edges dashed amber (possible_next_step)
    active_graph = topo.apply_actions(applied_actions)
    graph_edges: list[GraphEdge] = []
    obs_map: dict[tuple[str, str], GraphEdge] = {}
    edge_kind = "observed_attack" if compromised else "possible_next_step"
    for a in chain_alerts:
        key = (a.src_host, a.dst_host)
        if key not in obs_map:
            obs_map[key] = GraphEdge(
                edge_id=f"e-obs-{a.src_host}-{a.dst_host}",
                src=a.src_host,
                dst=a.dst_host,
                kind=edge_kind,  # type: ignore[arg-type]
                mitre_id=a.mitre_id,
                alert_ids=[a.alert_id],
            )
        else:
            obs_map[key].alert_ids.append(a.alert_id)
            if a.mitre_id:
                obs_map[key].mitre_id = a.mitre_id
    graph_edges.extend(obs_map.values())

    # Possible next steps from ALL compromised hosts + reachable hosts toward crown jewel
    if compromised:
        reached = topo.reachable_from(active_graph, compromised)
        pos_seen: set[tuple[str, str]] = set()
        for u, v, attrs in sorted(active_graph.edges(data=True)):
            if u in reached and (u, v) not in obs_map and (u, v) not in pos_seen:
                pos_seen.add((u, v))
                graph_edges.append(
                    GraphEdge(
                        edge_id=f"e-pos-{u}-{v}",
                        src=u,
                        dst=v,
                        kind="possible_next_step",
                        mitre_id=None,
                        alert_ids=[],
                        port=attrs.get("port"),
                        requires_account=attrs.get("requires_account"),
                    )
                )

    hops, closest_src = topo.shortest_hops_to_crown_jewel(active_graph, compromised)
    crown_reachable = hops is not None
    open_exfil_sources = [
        src
        for src in exfil_sources
        if src in active_graph and "gateway" in active_graph and _has_path(active_graph, src, "gateway")
    ]

    if not compromised:
        if chain_alerts:
            status = "open"
            status_sentence = (
                f"Suspicious, unconfirmed — no host confirmed compromised yet ({len(chain_alerts)} alert(s))"
            )
        else:
            status = "monitoring"
            status_sentence = "Monitoring lab network — no active compromise"
    elif topo.crown_jewel in compromised:
        status = "open"
        status_sentence = f"Crown jewel already compromised: {topo.crown_jewel} — damage control mode"
    elif crown_reachable:
        status = "open"
        db_obs = next(
            (a for a in reversed(chain_alerts) if a.dst_host == topo.crown_jewel),
            None,
        )
        if db_obs is not None:
            dst_port = db_obs.raw_evidence.get("dst_port")
            if dst_port is not None:
                status_sentence = (
                    f"Database at risk: {db_obs.src_host} connected to {topo.crown_jewel} (TCP/{dst_port})"
                )
            else:
                status_sentence = f"Database at risk: {db_obs.src_host} connected to {topo.crown_jewel}"
        else:
            hop_word = "hop" if hops == 1 else "hops"
            status_sentence = f"Database at risk: {hops} {hop_word} away from {closest_src}"
    elif open_exfil_sources:
        status = "open"
        status_sentence = (
            f"Database protected, but outbound leak still open from {', '.join(open_exfil_sources)}"
        )
    elif not applied_actions:
        status = "contained"
        status_sentence = "Already contained, no action needed"
    else:
        status = "contained"
        status_sentence = f"Database contained: no path from compromised hosts ({', '.join(compromised)})"

    inbound_edges: list[tuple[str, str]] = []
    for a in chain_alerts:
        if a.src_host == "gateway" and a.dst_host in compromised:
            pair = (a.src_host, a.dst_host)
            if pair not in inbound_edges:
                inbound_edges.append(pair)

    containment_options = (
        plan_containment(
            topo,
            compromised,
            applied_actions,
            exfil_sources=exfil_sources,
            inbound_edges=inbound_edges,
        )
        if compromised
        else []
    )

    return Incident(
        incident_id="inc-001",
        title="College Lab Intrusion Investigation",
        status=status,
        crown_jewel=topo.crown_jewel,
        compromised_hosts=compromised,
        hops_to_crown_jewel=hops,
        crown_jewel_reachable=crown_reachable,
        status_sentence=status_sentence,
        active_alert_ids=[a.alert_id for a in chain_alerts],
        dismissed_alert_ids=dismissed_ids,
        standalone_alert_ids=standalone_ids,
        stages=stages,
        graph_edges=graph_edges,
        containment_options=containment_options,
        applied_actions=applied_actions,
        summary=summary,
    )
