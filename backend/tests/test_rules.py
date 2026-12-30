"""Tests for deterministic context rules and AuthEvent separation."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.app.detection.rules import RuleEngine
from backend.app.models import AuthEvent, Flow


def test_flow_has_no_label_hint_or_auth_fields() -> None:
    fields = set(Flow.model_fields.keys())
    assert "label_hint" not in fields
    assert "auth_result" not in fields
    assert "user" not in fields
    assert "username" not in fields


def test_rule_alerts_have_null_confidence() -> None:
    eng = RuleEngine()
    # Baseline
    eng.process_flow(
        Flow(
            flow_id="b-1",
            sim_time_sec=1.0,
            phase="baseline",
            src_host="ws-01",
            dst_host="file-srv",
            dst_port=445,
            protocol=6,
            bytes_out=100,
            bytes_in=100,
            packets=2,
            duration_ms=10,
            data_origin="scripted",
        )
    )
    # Scan fan-out
    alerts = []
    for i, port in enumerate([21, 22, 80, 443]):
        alerts.extend(
            eng.process_flow(
                Flow(
                    flow_id=f"s-{i}",
                    sim_time_sec=10.0 + i,
                    phase="attack",
                    src_host="gateway",
                    dst_host="ws-03",
                    dst_port=port,
                    protocol=6,
                    bytes_out=60,
                    bytes_in=40,
                    packets=2,
                    duration_ms=5,
                    data_origin="scripted",
                )
            )
        )
    assert any(a.detector == "scan_fan_out" and a.mitre_id == "T1046" for a in alerts)
    # First-time internal connection (ws-03 -> file-srv:445 was NOT in baseline)
    lat = eng.process_flow(
        Flow(
            flow_id="l-1",
            sim_time_sec=20.0,
            phase="attack",
            src_host="ws-03",
            dst_host="file-srv",
            dst_port=445,
            protocol=6,
            bytes_out=5000,
            bytes_in=5000,
            packets=10,
            duration_ms=100,
            data_origin="scripted",
        )
    )
    assert any(a.detector == "first_time_internal_connection" and a.mitre_id == "T1021.002" for a in lat)
    # Repeated baseline edge MUST NOT fire
    baseline_repeat = eng.process_flow(
        Flow(
            flow_id="b-2",
            sim_time_sec=21.0,
            phase="attack",
            src_host="ws-01",
            dst_host="file-srv",
            dst_port=445,
            protocol=6,
            bytes_out=500,
            bytes_in=500,
            packets=5,
            duration_ms=20,
            data_origin="scripted",
        )
    )
    assert baseline_repeat == []

    # Brute force via AuthEvent
    bf = []
    for i in range(4):
        bf.extend(
            eng.process_auth(
                AuthEvent(
                    event_id=f"a-{i}",
                    sim_time_sec=12.0 + i,
                    phase="attack",
                    src_host="gateway",
                    dst_host="ws-03",
                    service="ssh",
                    username="lab_admin",
                    auth_result="failure",
                )
            )
        )
    bf.extend(
        eng.process_auth(
            AuthEvent(
                event_id="a-ok",
                sim_time_sec=17.0,
                phase="attack",
                src_host="gateway",
                dst_host="ws-03",
                service="ssh",
                username="lab_admin",
                auth_result="success",
            )
        )
    )
    assert any(a.detector == "repeated_logins" for a in bf)
    assert any(a.detector == "repeated_logins_success" for a in bf)

    for a in alerts + lat + bf:
        assert a.layer == "rule"
        assert a.confidence is None
        assert len(a.raw_evidence) > 0


def test_outbound_severity_ignores_scenario_phase() -> None:
    def severity(src: str) -> str:
        flow = Flow(
            flow_id="f-x", sim_time_sec=1.0, phase="attack", src_host=src, dst_host="gateway",
            dst_port=443, protocol=6, bytes_out=85_000_000, bytes_in=1, packets=1,
            duration_ms=1, data_origin="scripted", features={},
        )
        return RuleEngine().process_flow(flow)[0].severity

    assert severity("backup-srv") == "medium"
    assert severity("file-srv") == "critical"
