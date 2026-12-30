"""Downloadable incident report generator (Markdown & JSON)."""
from __future__ import annotations

from datetime import datetime, timezone

from .models import Alert, ContainmentTarget, Incident
from .topology import Topology


def _format_action(act: ContainmentTarget) -> str:
    if act.action_type == "block_connection":
        if act.port is not None:
            return f"Block TCP/{act.port}: {act.src} → {act.dst}"
        return f"Block connection: {act.src} → {act.dst}"
    if act.action_type == "isolate_host":
        return f"Isolate host: {act.host}"
    if act.action_type == "lock_account":
        return f"Lock account: {act.username}"
    return str(act.action_type)


def _service_broken(g, svc: dict) -> bool:
    return any(not g.has_edge(src, dst) for src, dst, _port in svc["edges"])


def render_markdown_report(incident: Incident, alerts: list[Alert], topo: Topology | None = None) -> str:
    alert_map = {a.alert_id: a for a in alerts}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# Sentinel Incident Report — {incident.incident_id}",
        "",
        f"- **Generated**: {now}",
        f"- **Status**: `{incident.status}` — {incident.status_sentence}",
        f"- **Crown Jewel**: `{incident.crown_jewel}`",
        f"- **Compromised Hosts**: {', '.join(f'`{h}`' for h in incident.compromised_hosts) or 'None'}",
        f"- **Shortest Hops to Crown Jewel**: {incident.hops_to_crown_jewel if incident.hops_to_crown_jewel is not None else 'Unreachable'}",
        "",
    ]

    if incident.summary:
        lines.extend(["## Executive Summary", "", incident.summary, ""])

    lines.extend(["## Attack Chain Stages", ""])
    if not incident.stages:
        lines.append("_No active attack stages._")
    else:
        for s in incident.stages:
            mitre = f"`{s.mitre_id}`" if s.mitre_id else "N/A"
            lines.append(
                f"{s.stage_order}. **[{s.sim_time_sec:.1f}s]** {s.label} — {mitre} "
                f"(`{s.src_host}` → `{s.dst_host}`, origin: `{s.data_origin}`)"
            )
    lines.append("")

    lines.extend(["## Evidence by Alert", ""])
    for aid in incident.active_alert_ids:
        a = alert_map.get(aid)
        if not a:
            continue
        conf = f"{a.confidence:.2%}" if a.confidence is not None else "N/A (rule)"
        lines.extend(
            [
                f"### {a.alert_id}: {a.title}",
                f"- Layer: `{a.layer}` | Detector: `{a.detector}` | Confidence: `{conf}` | Origin: `{a.data_origin}`",
                f"- MITRE ATT&CK: `{a.mitre_id or 'N/A'}` ({a.mitre_name or 'N/A'})",
                f"- Explanation: {a.explanation}",
                f"- Raw evidence: `{a.raw_evidence}`",
                "",
            ]
        )

    lines.extend(["## Containment Comparison", ""])
    if not incident.containment_options:
        lines.append("_No containment options required._")
    else:
        has_applied = any(o.applied for o in incident.containment_options)
        if has_applied:
            lines.extend(
                [
                    "_Note: For **applied** rows, **DB Reachable After** and **Reachable Assets** reflect the full current applied set. "
                    "**Reachable Asset Value Reduced** and **Disruption** are **marginal (leave-one-out) deltas** from adding that action on top of the other applied actions, and are **non-additive** "
                    "— see **Applied Actions (Simulated)** below for the combined total._",
                    "",
                ]
            )
        lines.append("| Option | Type | Applied | DB Reachable After | Reachable Assets | Reachable Asset Value Reduced (marginal) | Disruption (marginal) | Recommended |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
        for o in incident.containment_options:
            lines.append(
                f"| {o.label} | `{o.action_type}` | {'Yes' if o.applied else 'No'} | "
                f"{'Yes' if o.crown_jewel_reachable_after else 'No'} | "
                f"{o.assets_still_reachable}/{o.total_assets} | {o.risk_removed_pct:.1f}% | "
                f"{o.disruption_score:.1f} | {'YES' if o.recommended else 'No'} |"
            )
    lines.append("")

    if incident.dismissed_alert_ids:
        lines.extend(["## Dismissed False Positives", ""])
        for aid in incident.dismissed_alert_ids:
            a = alert_map.get(aid)
            if a:
                lines.append(f"- `{a.alert_id}`: {a.title} (`{a.src_host}` → `{a.dst_host}`)")
        lines.append("")

    if incident.applied_actions:
        active_topo = topo or Topology.load()
        g_base = active_topo.base_graph
        g_applied = active_topo.apply_actions(incident.applied_actions)
        reached_before = active_topo.reachable_from(g_base, incident.compromised_hosts)
        reached_after = active_topo.reachable_from(g_applied, incident.compromised_hosts)
        val_before = max(1, active_topo.value_of(reached_before))
        val_after = active_topo.value_of(reached_after)
        combined_reduced = round(max(0.0, 100.0 * (val_before - val_after) / val_before), 1)

        broken_names: list[str] = []
        broken_crit = 0
        for svc in active_topo.services:
            if not _service_broken(g_base, svc) and _service_broken(g_applied, svc):
                broken_names.append(svc["name"])
                broken_crit += svc["criticality"]
        combined_disruption = round(100.0 * broken_crit / max(1, active_topo.total_service_criticality), 1)

        lines.extend(
            [
                "## Applied Actions (Simulated)",
                "",
                f"- **Combined Reachable Asset Value Reduced**: {combined_reduced:.1f}%",
                f"- **Combined Disruption**: {combined_disruption:.1f}",
                f"- **Reachable Assets After Applied Set**: {len(reached_after)}/{len(active_topo.hosts)}",
                f"- **Services Broken by Applied Set**: {', '.join(broken_names) if broken_names else 'None'}",
                "",
            ]
        )
        for act in incident.applied_actions:
            lines.append(f"- {_format_action(act)}")
        lines.append("")

    return "\n".join(lines)
