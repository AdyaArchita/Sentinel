"""Tests for incident correlation, standalone backup alert, FP dismissal, and 3x determinism."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.app.detection.rules import RuleEngine
from backend.app.incident import build_incident
from backend.app.models import AuthEvent, Flow
from backend.app.replay import build_scenario
from backend.app.topology import Topology


def _run_full_scenario():
    topo = Topology.load()
    rules = RuleEngine()
    alerts = []
    for evt in build_scenario():
        if isinstance(evt, Flow):
            alerts.extend(rules.process_flow(evt))
        elif isinstance(evt, AuthEvent):
            alerts.extend(rules.process_auth(evt))
    incident = build_incident(topo, alerts, [])
    return incident, alerts


def test_nightly_backup_is_standalone_and_dismissible() -> None:
    topo = Topology.load()
    incident, alerts = _run_full_scenario()

    backup_alert = next((a for a in alerts if a.src_host == "backup-srv"), None)
    assert backup_alert is not None, "Harmless nightly backup alert must fire"
    assert backup_alert.alert_id in incident.standalone_alert_ids
    assert backup_alert.alert_id not in incident.active_alert_ids
    assert all(backup_alert.alert_id not in s.alert_ids for s in incident.stages)

    # Mark backup as false positive and recompute
    backup_alert.status = "false_positive"
    recomputed = build_incident(topo, alerts, [])
    assert backup_alert.alert_id in recomputed.dismissed_alert_ids
    assert backup_alert.alert_id not in recomputed.standalone_alert_ids
    assert recomputed.compromised_hosts == incident.compromised_hosts


def test_determinism_three_runs_identical() -> None:
    runs = []
    for _ in range(3):
        inc, alerts = _run_full_scenario()
        runs.append(
            (
                inc.compromised_hosts,
                inc.hops_to_crown_jewel,
                inc.status_sentence,
                [(s.mitre_id, s.src_host, s.dst_host) for s in inc.stages],
                [(o.option_id, o.disruption_score, o.risk_removed_pct, o.recommended) for o in inc.containment_options],
                [(a.alert_id, a.detector, a.confidence) for a in alerts],
            )
        )
    assert runs[0] == runs[1] == runs[2]
