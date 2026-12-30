"""P2: Evidence-only LLM incident summary with offline template fallback."""
from __future__ import annotations

import json
import urllib.request

from .config import ENABLE_LLM, OPENAI_API_KEY, OPENAI_MODEL
from .models import Alert, Incident


def build_template_summary(incident: Incident, alerts: list[Alert]) -> str:
    """Deterministic offline summary strictly grounded in recorded evidence."""
    if not incident.stages:
        if incident.standalone_alert_ids:
            return (
                f"No active intrusion chain linked to compromised hosts. "
                f"{len(incident.standalone_alert_ids)} standalone alert(s) awaiting analyst review."
            )
        return "No active security alerts recorded in the current lab replay."

    stage_list = ", ".join(
        f"{s.mitre_id or 'alert'} ({s.src_host}→{s.dst_host})" for s in incident.stages
    )
    comp = ", ".join(incident.compromised_hosts) or "none confirmed"
    rec = next((o for o in incident.containment_options if o.recommended), None)
    leak_note = ""
    if "leak still open" in incident.status_sentence.lower():
        leak_note = " WARNING: an outbound data leak path to gateway is still open."
    elif rec and not rec.stops_exfiltration:
        leak_note = " WARNING: the top option still leaves an outbound data leak path open."

    rec_text = (
        f"Recommended action (lowest disruption among plans of up to 3 actions): {rec.label} "
        f"(disruption {rec.disruption_score}, reachable asset value reduced {rec.risk_removed_pct}%)."
        if rec
        else (
            f"{incident.crown_jewel} is already protected: no further containment recommended."
            if incident.compromised_hosts and not incident.crown_jewel_reachable and not leak_note
            else "Further action required to close remaining attack paths."
        )
    )
    return (
        f"Incident {incident.incident_id} ({incident.status}): {len(incident.stages)} linked stage(s) "
        f"[{stage_list}]. Confirmed compromised host(s): {comp}. "
        f"Status: {incident.status_sentence}.{leak_note} {rec_text}"
    )


def generate_summary(incident: Incident, alerts: list[Alert]) -> tuple[str, str]:
    """Return (summary_text, source) where source is 'llm' or 'template_fallback'."""
    fallback = build_template_summary(incident, alerts)
    if not ENABLE_LLM or not OPENAI_API_KEY:
        return fallback, "template_fallback"

    try:
        evidence = {
            "incident_id": incident.incident_id,
            "status": incident.status,
            "status_sentence": incident.status_sentence,
            "compromised_hosts": incident.compromised_hosts,
            "hops_to_crown_jewel": incident.hops_to_crown_jewel,
            "stages": [
                {
                    "order": s.stage_order,
                    "mitre_id": s.mitre_id,
                    "label": s.label,
                    "src": s.src_host,
                    "dst": s.dst_host,
                    "origin": s.data_origin,
                }
                for s in incident.stages
            ],
            "recommended_option": next(
                (
                    {
                        "label": o.label,
                        "disruption": o.disruption_score,
                        "risk_removed_pct": o.risk_removed_pct,
                        "reason": o.recommendation_reason,
                    }
                    for o in incident.containment_options
                    if o.recommended
                ),
                None,
            ),
        }
        body = json.dumps(
            {
                "model": OPENAI_MODEL,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Summarize this cybersecurity incident in 3 concise sentences using ONLY "
                            "the provided JSON evidence. Do not invent facts, IPs, or metrics."
                        ),
                    },
                    {"role": "user", "content": json.dumps(evidence)},
                ],
                "temperature": 0.0,
                "max_tokens": 180,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {OPENAI_API_KEY}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["choices"][0]["message"]["content"].strip()
        if text:
            return text, "llm"
    except Exception:
        pass
    return fallback, "template_fallback"
