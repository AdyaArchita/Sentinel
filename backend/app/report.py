"""Downloadable incident report generator (Markdown & JSON)."""
from __future__ import annotations

from datetime import datetime, timezone

from .models import Alert, Incident


def render_markdown_report(incident: Incident, alerts: list[Alert]) -> str:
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
        lines.append("| Option | Type | DB Reachable After | Reachable Assets | Reachable Asset Value Reduced | Disruption | Recommended |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
        for o in incident.containment_options:
            lines.append(
                f"| {o.label} | `{o.action_type}` | {'Yes' if o.crown_jewel_reachable_after else 'No'} | "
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
        lines.extend(["## Applied Actions (Simulated)", ""])
        for act in incident.applied_actions:
            lines.append(f"- `{act.model_dump(exclude_none=True)}`")
        lines.append("")

    return "\n".join(lines)
