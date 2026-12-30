"""API integration tests for Sentinel (replay, dismiss FP, approve containment, report, summary)."""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.app.main import app, state


def test_full_api_flow_end_to_end() -> None:
    client = TestClient(app)

    # Reset cleanly
    r = client.post("/api/replay/reset")
    assert r.status_code == 200
    assert r.json()["incident"]["compromised_hosts"] == []

    # Step through full scenario deterministically
    while state.step_one():
        pass

    snap = client.get("/api/snapshot").json()
    inc = snap["incident"]
    assert set(inc["compromised_hosts"]) == {"ws-03", "file-srv"}
    assert inc["hops_to_crown_jewel"] == 1
    assert inc["crown_jewel_reachable"] is True

    # Nightly backup is standalone and NOT in attack stages
    backup = next(a for a in snap["alerts"] if a["src_host"] == "backup-srv")
    assert backup["alert_id"] in inc["standalone_alert_ids"]
    assert backup["alert_id"] not in inc["active_alert_ids"]

    # Dismiss backup as false positive
    r_fp = client.post(f"/api/alerts/{backup['alert_id']}/dismiss")
    assert r_fp.status_code == 200
    assert backup["alert_id"] in r_fp.json()["incident"]["dismissed_alert_ids"]

    # Approve recommended containment option -> crown jewel MUST become unreachable AND leak stopped
    initial_opts = [(o["option_id"], o["disruption_score"], o["risk_removed_pct"], o["recommended"]) for o in r_fp.json()["incident"]["containment_options"]]
    rec = next(o for o in r_fp.json()["incident"]["containment_options"] if o["recommended"])
    assert rec["protects_db"] is True
    assert rec["stops_exfiltration"] is True
    r_app = client.post(f"/api/containment/{rec['option_id']}/approve")
    assert r_app.status_code == 200
    inc_after = r_app.json()["incident"]
    assert inc_after["crown_jewel_reachable"] is False
    assert inc_after["status"] == "contained"
    assert all(not o["recommended"] for o in inc_after["containment_options"])
    assert all(o["applied"] for o in inc_after["containment_options"])

    # Undo restores pre-approval open state
    r_undo = client.post("/api/containment/undo")
    assert r_undo.status_code == 200
    assert r_undo.json()["incident"]["crown_jewel_reachable"] is True
    assert r_undo.json()["incident"]["applied_actions"] == []

    # Re-approve so report assertions test the contained state
    client.post(f"/api/containment/{rec['option_id']}/approve")

    # Generate summary (template fallback works offline)
    r_sum = client.post("/api/summary")
    assert r_sum.status_code == 200
    assert r_sum.json()["source"] in ("llm", "template_fallback")
    assert len(r_sum.json()["summary"]) > 20

    # Download Markdown report
    r_md = client.get("/api/report.md")
    assert r_md.status_code == 200
    assert "Sentinel Incident Report" in r_md.text
    assert "Reachable Asset Value Reduced (marginal)" in r_md.text
    assert "Disruption (marginal)" in r_md.text
    assert "non-additive" in r_md.text
    assert "full current applied set" in r_md.text
    assert "marginal (leave-one-out) deltas" in r_md.text
    assert "Combined Reachable Asset Value Reduced**: 75.0%" in r_md.text
    assert "Combined Disruption**: 40.6" in r_md.text
    assert "Reachable Assets After Applied Set**: 5/15" in r_md.text
    assert "Isolate host: file-srv" in r_md.text
    assert "Block TCP/22: gateway → ws-03" in r_md.text
    assert "Block TCP/22: ws-03 → admin-pc" in r_md.text
    assert "'action_type'" not in r_md.text
    assert "Dismissed False Positives" in r_md.text

    # Reset clears applied actions and restores the original containment options
    r_reset = client.post("/api/replay/reset")
    assert r_reset.status_code == 200
    assert r_reset.json()["incident"]["applied_actions"] == []
    while state.step_one():
        pass
    restored_opts = [(o["option_id"], o["disruption_score"], o["risk_removed_pct"], o["recommended"]) for o in client.get("/api/snapshot").json()["incident"]["containment_options"]]
    assert restored_opts == initial_opts

    # Leave state clean
    client.post("/api/replay/reset")


def test_report_formats_all_applied_action_types_readably() -> None:
    from backend.app.models import ContainmentTarget, Incident
    from backend.app.report import render_markdown_report

    inc = Incident(
        incident_id="inc-fmt",
        title="Format Test",
        status="contained",
        crown_jewel="student-db",
        compromised_hosts=["ws-03", "file-srv"],
        hops_to_crown_jewel=None,
        crown_jewel_reachable=False,
        status_sentence="Database contained",
        active_alert_ids=[],
        dismissed_alert_ids=[],
        standalone_alert_ids=[],
        stages=[],
        graph_edges=[],
        containment_options=[],
        applied_actions=[
            ContainmentTarget(action_type="block_connection", src="file-srv", dst="student-db", port=5432),
            ContainmentTarget(action_type="isolate_host", host="ws-03"),
            ContainmentTarget(action_type="lock_account", username="lab_admin"),
        ],
        summary=None,
    )
    md = render_markdown_report(inc, [])
    assert "- Block TCP/5432: file-srv → student-db" in md
    assert "- Isolate host: ws-03" in md
    assert "- Lock account: lab_admin" in md
    assert "'action_type'" not in md


def test_applied_containment_blocks_later_replay_events() -> None:
    from backend.app.models import ContainmentTarget

    state.reset()
    # Apply isolate_host(ws-03), block(file-srv -> student-db:5432), lock_account(lab_admin)
    state.applied_actions = [
        ContainmentTarget(action_type="block_connection", src="file-srv", dst="student-db", port=5432),
        ContainmentTarget(action_type="lock_account", username="lab_admin"),
        ContainmentTarget(action_type="isolate_host", host="file-srv"),
    ]
    while state.step_one():
        pass

    # Blocked flows/logins must NOT raise alerts for lab_admin brute force, ws-03 -> file-srv SMB,
    # file-srv -> student-db:5432, or file-srv -> gateway exfil.
    for a in state.alerts:
        assert a.username != "lab_admin", f"Blocked account raised alert: {a.title}"
        assert a.src_host != "file-srv", f"Isolated host raised alert: {a.title}"
        assert a.dst_host != "file-srv", f"Isolated host raised alert: {a.title}"
        assert a.dst_host != "student-db", f"Blocked DB flow raised alert: {a.title}"

    # Verify port-specific block does NOT block a different port
    topo = state.topo
    port_only = [ContainmentTarget(action_type="block_connection", src="file-srv", dst="student-db", port=5432)]
    assert topo.is_flow_blocked("file-srv", "student-db", 5432, port_only) is True
    assert topo.is_flow_blocked("file-srv", "student-db", 9999, port_only) is False
    state.reset()
