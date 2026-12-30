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
    assert inc.stages[0].alert_ids == ["ml-1", "a-1"] or set(inc.stages[0].alert_ids) == {"ml-1", "a-1"}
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


def test_scan_only_incident_is_unconfirmed_and_dashed_amber() -> None:
    from backend.app.models import Alert

    topo = Topology.load()
    scan_only = [
        Alert(
            alert_id="a-scan",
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
            data_origin="scripted",
            explanation="scan",
            raw_evidence={},
        )
    ]
    inc = build_incident(topo, scan_only, [])
    assert inc.compromised_hosts == []
    assert inc.containment_options == []
    assert "Suspicious, unconfirmed" in inc.status_sentence
    assert len(inc.graph_edges) == 1
    assert inc.graph_edges[0].kind == "possible_next_step"


def test_group_alerts_by_src_and_detector_preserves_raw_alerts() -> None:
    from backend.app.incident import group_alerts
    from backend.app.models import Alert

    raw = [
        Alert(
            alert_id="a-1",
            event_ids=["f-1"],
            sim_time_sec=10.0,
            layer="rule",
            detector="scan_fan_out",
            severity="medium",
            confidence=None,
            title="Port scan 1",
            src_host="gateway",
            dst_host="ws-03",
            mitre_id="T1046",
            data_origin="scripted",
            explanation="e1",
            raw_evidence={},
        ),
        Alert(
            alert_id="a-2",
            event_ids=["f-2"],
            sim_time_sec=25.0,
            layer="rule",
            detector="scan_fan_out",
            severity="medium",
            confidence=None,
            title="Port scan 2",
            src_host="gateway",
            dst_host="ws-04",
            mitre_id="T1046",
            data_origin="scripted",
            explanation="e2",
            raw_evidence={},
        ),
        Alert(
            alert_id="a-3",
            event_ids=["f-3"],
            sim_time_sec=30.0,
            layer="rule",
            detector="unusual_outbound_volume",
            severity="medium",
            confidence=None,
            title="Backup",
            src_host="backup-srv",
            dst_host="gateway",
            mitre_id="T1048",
            data_origin="scripted",
            explanation="e3",
            raw_evidence={},
        ),
    ]
    groups = group_alerts(raw)
    assert len(raw) == 3  # raw alerts preserved untouched
    assert len(groups) == 2
    scan_g = next(g for g in groups if g.detector == "scan_fan_out")
    assert scan_g.count == 2
    assert scan_g.first_seen_sec == 10.0
    assert scan_g.last_seen_sec == 25.0
    assert scan_g.alert_ids == ["a-1", "a-2"]


def test_leaf_host_already_contained_and_crown_jewel_compromised_states() -> None:
    from backend.app.models import Alert

    topo = Topology.load()

    # Leaf host (auth-srv has zero outgoing edges)
    leaf_alert = Alert(
        alert_id="a-leaf",
        event_ids=["e-1"],
        sim_time_sec=12.0,
        layer="rule",
        detector="repeated_logins_success",
        severity="critical",
        confidence=None,
        title="Brute force succeeded on auth-srv",
        src_host="admin-pc",
        dst_host="auth-srv",
        username="lab_admin",
        mitre_id="T1110.001",
        data_origin="scripted",
        explanation="leaf",
        raw_evidence={"prior_failures": 5},
    )
    inc_leaf = build_incident(topo, [leaf_alert], [])
    assert inc_leaf.status == "contained"
    assert inc_leaf.status_sentence == "Already contained, no action needed"
    assert inc_leaf.containment_options == []

    # Crown jewel (student-db) itself compromised
    db_alert = Alert(
        alert_id="a-db-comp",
        event_ids=["e-2"],
        sim_time_sec=20.0,
        layer="rule",
        detector="repeated_logins_success",
        severity="critical",
        confidence=None,
        title="Brute force succeeded on student-db",
        src_host="file-srv",
        dst_host="student-db",
        username="lab_admin",
        mitre_id="T1110.001",
        data_origin="scripted",
        explanation="crown jewel compromised",
        raw_evidence={"prior_failures": 5},
    )
    inc_db = build_incident(topo, [db_alert], [])
    assert inc_db.status == "open"
    assert "Crown jewel already compromised: student-db" in inc_db.status_sentence
    assert len(inc_db.containment_options) > 0


def test_mixed_leaf_plus_ws03_and_student_db_plus_ws03() -> None:
    from backend.app.models import Alert

    topo = Topology.load()

    def _bf(aid: str, src: str, dst: str, t: float) -> Alert:
        return Alert(
            alert_id=aid,
            event_ids=[f"e-{aid}"],
            sim_time_sec=t,
            layer="rule",
            detector="repeated_logins_success",
            severity="critical",
            confidence=None,
            title=f"Brute force succeeded on {dst}",
            src_host=src,
            dst_host=dst,
            username="lab_admin",
            mitre_id="T1110.001",
            data_origin="scripted",
            explanation="test",
            raw_evidence={"prior_failures": 5},
        )

    # 1. Mixed: leaf host (auth-srv) + ws-03 -> NOT already contained; must protect student-db
    inc_leaf_ws = build_incident(topo, [_bf("a1", "admin-pc", "auth-srv", 10.0), _bf("a2", "gateway", "ws-03", 12.0)], [])
    assert inc_leaf_ws.status == "open"
    assert inc_leaf_ws.status_sentence != "Already contained, no action needed"
    rec1 = next((o for o in inc_leaf_ws.containment_options if o.recommended), None)
    assert rec1 is not None
    assert rec1.protects_db is True
    assert rec1.cuts_inbound is True

    # 2. Mixed: student-db + ws-03 with active exfiltration -> damage-control fallback
    exfil_alert = Alert(
        alert_id="a-exfil",
        event_ids=["e-exfil"],
        sim_time_sec=18.0,
        layer="rule",
        detector="unusual_outbound_volume",
        severity="critical",
        confidence=None,
        title="Large outbound transfer: ws-03 → gateway",
        src_host="ws-03",
        dst_host="gateway",
        mitre_id="T1048",
        data_origin="scripted",
        explanation="exfil",
        raw_evidence={"dst_port": 443, "bytes_out": 120_000_000},
    )
    inc_db_ws = build_incident(
        topo,
        [_bf("b1", "file-srv", "student-db", 10.0), _bf("b2", "gateway", "ws-03", 12.0), exfil_alert],
        [],
    )
    assert inc_db_ws.status == "open"
    assert "Crown jewel already compromised: student-db" in inc_db_ws.status_sentence
    assert "damage control" in inc_db_ws.status_sentence.lower()
    assert len(inc_db_ws.containment_options) > 0
    rec2 = next((o for o in inc_db_ws.containment_options if o.recommended), None)
    assert rec2 is not None
    assert rec2.stops_exfiltration is True
    assert "damage control" in rec2.recommendation_reason.lower()


def test_ml_portscan_requires_active_scan_fan_out_agreement() -> None:
    from backend.app.models import Alert

    topo = Topology.load()

    def _ml_ps(t: float = 22.0) -> Alert:
        return Alert(
            alert_id="ml-ps",
            event_ids=["f-1"],
            sim_time_sec=t,
            layer="ml",
            detector="xgboost_flow_classifier",
            severity="high",
            confidence=0.95,
            title="ML detected Portscan: gateway → ws-03",
            src_host="gateway",
            dst_host="ws-03",
            mitre_id="T1046",
            mitre_name="Network Service Discovery",
            data_origin="dataset_heldout",
            explanation="ml",
            raw_evidence={},
        )

    def _rule_ps(t: float = 23.5, status: str = "active") -> Alert:
        return Alert(
            alert_id="rule-ps",
            event_ids=["f-1", "f-2", "f-3", "f-4"],
            sim_time_sec=t,
            layer="rule",
            detector="scan_fan_out",
            severity="medium",
            confidence=None,
            title="Port scan: gateway → ws-03 (4 ports)",
            src_host="gateway",
            dst_host="ws-03",
            mitre_id="T1046",
            mitre_name="Network Service Discovery",
            data_origin="scripted",
            explanation="rule",
            raw_evidence={},
            status=status,  # type: ignore[arg-type]
        )

    # 1. ML Portscan alone -> standalone, NO hosts/stages/edges added
    inc_alone = build_incident(topo, [_ml_ps()], [])
    assert inc_alone.standalone_alert_ids == ["ml-ps"]
    assert inc_alone.active_alert_ids == []
    assert inc_alone.stages == []
    assert inc_alone.graph_edges == []
    assert inc_alone.compromised_hosts == []

    # 2. ML + rule in BOTH orders -> both join and merge into 1 stage
    for alerts in ([_ml_ps(22.0), _rule_ps(23.5)], [_rule_ps(20.0), _ml_ps(22.0)]):
        inc_both = build_incident(topo, alerts, [])
        assert inc_both.standalone_alert_ids == []
        assert set(inc_both.active_alert_ids) == {"ml-ps", "rule-ps"}
        assert len(inc_both.stages) == 1
        assert set(inc_both.stages[0].alert_ids) == {"ml-ps", "rule-ps"}
        assert len(inc_both.graph_edges) == 1

    # 3. Rule dismissed as false positive -> ML Portscan falls back to standalone
    inc_fp = build_incident(topo, [_ml_ps(), _rule_ps(status="false_positive")], [])
    assert inc_fp.standalone_alert_ids == ["ml-ps"]
    assert inc_fp.dismissed_alert_ids == ["rule-ps"]
    assert inc_fp.active_alert_ids == []
    assert inc_fp.stages == []
    assert inc_fp.graph_edges == []


def test_recommended_plan_lists_exact_5_reachable_hosts_in_demo() -> None:
    inc, _alerts = _run_full_scenario()
    rec = next(o for o in inc.containment_options if o.recommended)
    assert rec.reachable_host_ids == ["dns-srv", "file-srv", "printer-01", "ws-03", "ws-04"]
    assert rec.assets_still_reachable == 5
