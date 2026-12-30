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


def test_replay_brute_force_failure_counts_come_from_actual_events() -> None:
    _inc, alerts = _run_full_scenario()
    rl = next(a for a in alerts if a.detector == "repeated_logins")
    rl_ok = next(a for a in alerts if a.detector == "repeated_logins_success")

    # replay.py sends 5 failed SSH logins then 1 success; threshold is 4
    assert rl.raw_evidence["failure_count"] == 4
    assert len(rl.event_ids) == 4
    assert "4 failed" in rl.title

    assert rl_ok.raw_evidence["prior_failures"] == 5
    assert len(rl_ok.event_ids) == 6  # 5 failures + 1 success
    assert "5 total failed logins" in rl_ok.explanation


def test_status_banner_reflects_observed_crown_jewel_connection_dynamically() -> None:
    from backend.app.models import Alert

    topo = Topology.load()
    # 1. Full replay scenario observes file-srv -> student-db on TCP/5432
    inc, _alerts = _run_full_scenario()
    assert inc.status_sentence == "Database at risk: file-srv connected to student-db (TCP/5432)"

    # 2. Different host & port proves the banner is NOT hardcoded
    synthetic_alerts = [
        Alert(
            alert_id="a-bf",
            event_ids=["e-1"],
            sim_time_sec=10.0,
            layer="rule",
            detector="repeated_logins_success",
            severity="critical",
            confidence=None,
            title="Brute force succeeded",
            src_host="gateway",
            dst_host="admin-pc",
            username="lab_admin",
            mitre_id="T1110.001",
            mitre_name="Brute Force",
            data_origin="scripted",
            explanation="test",
            raw_evidence={"prior_failures": 5},
        ),
        Alert(
            alert_id="a-db",
            event_ids=["e-2"],
            sim_time_sec=15.0,
            layer="rule",
            detector="first_time_internal_connection",
            severity="critical",
            confidence=None,
            title="First-time DB connection",
            src_host="admin-pc",
            dst_host="student-db",
            username=None,
            mitre_id="T1021",
            mitre_name="Remote Services",
            data_origin="scripted",
            explanation="test",
            raw_evidence={"dst_port": 5433},
        ),
    ]
    inc_syn = build_incident(topo, synthetic_alerts, [])
    assert inc_syn.status_sentence == "Database at risk: admin-pc connected to student-db (TCP/5433)"


def test_duplicate_portscan_alerts_merge_into_one_stage() -> None:
    from backend.app.models import Alert

    topo = Topology.load()
    alerts = [
        Alert(
            alert_id="ml-1",
            event_ids=["f-1"],
            sim_time_sec=22.0,
            layer="ml",
            detector="xgboost_flow_classifier",
            severity="high",
            confidence=0.99,
            title="ML detected Portscan: gateway → ws-03",
            src_host="gateway",
            dst_host="ws-03",
            mitre_id="T1046",
            mitre_name="Network Service Discovery",
            data_origin="dataset_heldout",
            explanation="ml",
            raw_evidence={},
        ),
        Alert(
            alert_id="a-1",
            event_ids=["f-1", "f-2", "f-3", "f-4"],
            sim_time_sec=23.5,
            layer="rule",
            detector="scan_fan_out",
            severity="medium",
            confidence=None,
            title="Port scan: gateway → ws-03 (4 ports)",
            src_host="gateway",
            dst_host="ws-03",
            mitre_id="T1046",
            mitre_name="Network Service Discovery",
            data_origin="dataset_heldout",
            explanation="rule",
            raw_evidence={},
        ),
    ]
    inc = build_incident(topo, alerts, [])
    assert len(inc.stages) == 1
    assert set(inc.stages[0].alert_ids) == {"ml-1", "a-1"}
    assert "ML + Rule" in inc.stages[0].label


def test_status_not_contained_while_exfiltration_path_open() -> None:
    from backend.app.models import ContainmentTarget

    topo = Topology.load()
    inc_raw, alerts = _run_full_scenario()
    assert inc_raw.crown_jewel_reachable is True

    # Block DB paths only (file-srv -> student-db and admin-pc -> student-db); leak to gateway stays open!
    db_only_actions = [
        ContainmentTarget(action_type="block_connection", src="file-srv", dst="student-db", port=5432),
        ContainmentTarget(action_type="block_connection", src="admin-pc", dst="student-db", port=5432),
    ]
    inc_db_only = build_incident(topo, alerts, db_only_actions)
    assert inc_db_only.crown_jewel_reachable is False
    assert inc_db_only.status != "contained"
    assert "leak still open" in inc_db_only.status_sentence.lower()
    assert "file-srv" in inc_db_only.status_sentence
