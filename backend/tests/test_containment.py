"""Tests for containment planner invariants and topology-derived scoring."""
from __future__ import annotations

import sys
from pathlib import Path

import networkx as nx

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.app.containment import plan_containment
from backend.app.models import ContainmentTarget
from backend.app.topology import Topology


def test_blocking_ws03_to_filesrv_does_not_protect_db_when_filesrv_compromised() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]
    opts = plan_containment(topo, compromised)
    opt = next(o for o in opts if o.action_type == "block_connection" and o.targets[0].src == "ws-03" and o.targets[0].dst == "file-srv")
    assert opt.crown_jewel_reachable_after is True
    assert opt.recommended is False


def test_blocking_only_filesrv_to_db_misses_admin_pc_pivot() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]
    g_after = topo.apply_actions(
        [ContainmentTarget(action_type="block_connection", src="file-srv", dst="student-db", port=5432)]
    )
    # file-srv -> admin-pc -> student-db MUST still exist!
    assert nx.has_path(g_after, "file-srv", "admin-pc")
    assert nx.has_path(g_after, "admin-pc", "student-db")
    assert nx.has_path(g_after, "file-srv", "student-db")


def test_recommended_action_leaves_zero_paths_from_every_compromised_and_reachable_host() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]
    opts = plan_containment(topo, compromised)
    rec = next((o for o in opts if o.recommended), None)
    assert rec is not None, "Planner must recommend an option that cuts every path"
    assert rec.crown_jewel_reachable_after is False

    g_after = topo.apply_actions(rec.targets)
    reached = topo.reachable_from(g_after, compromised)
    assert topo.crown_jewel not in reached
    for host in reached:
        assert not nx.has_path(g_after, host, topo.crown_jewel), (
            f"Host {host} is still reachable and can reach {topo.crown_jewel} after {rec.label}"
        )


def test_lock_account_only_cuts_edges_requiring_that_account() -> None:
    topo = Topology.load()
    g_after = topo.apply_actions([ContainmentTarget(action_type="lock_account", username="lab_admin")])
    # lab_admin edges must be removed
    assert not g_after.has_edge("admin-pc", "student-db")
    assert not g_after.has_edge("ws-03", "file-srv")
    assert not g_after.has_edge("file-srv", "admin-pc")
    # student01 and unauthenticated edges must remain intact
    assert g_after.has_edge("ws-01", "file-srv")
    assert g_after.has_edge("gateway", "web-srv")
    assert g_after.has_edge("file-srv", "student-db")  # requires svc_backup, NOT lab_admin!


def test_hops_to_crown_jewel_is_shortest_across_all_compromised_hosts() -> None:
    topo = Topology.load()
    hops, src = topo.shortest_hops_to_crown_jewel(topo.base_graph, ["ws-03", "file-srv"])
    assert hops == 1
    assert src == "file-srv"


def test_approving_non_protective_action_changes_later_scores_and_excludes_from_candidates() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]

    # Baseline before any action
    initial = plan_containment(topo, compromised, applied_actions=[])
    initial_svc_backup = next(o for o in initial if o.option_id == "opt-lock-svc_backup")
    # Initially, svc_backup breaks Nightly DB Export Job (crit 2) + Backup Rsync (2) + DB Backup (3) = 7
    assert initial_svc_backup.disruption_score == round(100.0 * 7 / topo.total_service_criticality, 1)

    # Approve non-protective action: Block file-srv -> student-db (TCP/5432)
    applied = [ContainmentTarget(action_type="block_connection", src="file-srv", dst="student-db", port=5432)]
    after = plan_containment(topo, compromised, applied_actions=applied)

    # 1. Applied action stays visible as applied=True
    applied_card = next(o for o in after if o.option_id == "opt-block-file-srv-student-db-5432")
    assert applied_card.applied is True
    assert applied_card.recommended is False

    # 2. Applied action is NEVER offered inside any new candidate or combination
    for o in after:
        if not o.applied:
            for t in o.targets:
                assert not (t.action_type == "block_connection" and t.src == "file-srv" and t.dst == "student-db")

    # 3. Nightly DB Export Job is already broken, so lock_account svc_backup MUST NOT count it again
    after_svc_backup = next(o for o in after if o.option_id == "opt-lock-svc_backup")
    assert after_svc_backup.disruption_score < initial_svc_backup.disruption_score
    assert all(bs.service != "Nightly DB Export Job" for bs in after_svc_backup.broken_services)

    # 4. Now protecting DB costs only 9.4 disruption (Block admin-pc -> student-db:5432,
    #    optionally paired with zero-disruption Block ws-03 -> ws-04:22 which raises exposure reduction from 25% to 30%).
    rec = next((o for o in after if o.recommended), None)
    assert rec is not None
    assert rec.disruption_score == 9.4
    assert rec.protects_db is True
    assert any(t.action_type == "block_connection" and t.src == "admin-pc" and t.dst == "student-db" for t in rec.targets)
    assert "lowest disruption among plans of up to 3 actions" in rec.recommendation_reason.lower()


def test_approving_protective_combination_leaves_no_new_recommendation() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]

    initial = plan_containment(topo, compromised)
    rec = next(o for o in initial if o.recommended)
    assert rec.is_combination is True

    after = plan_containment(topo, compromised, applied_actions=rec.targets)
    assert all(not o.recommended for o in after)
    assert all(o.applied for o in after)
    assert len(after) == len(rec.targets)
    assert all("protected" in o.recommendation_reason.lower() for o in after)


def test_applied_action_not_forced_to_zero_scores_by_self_comparison() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]

    # Approving Block ws-03 -> ws-04 removes ws-04 (asset_value=1 out of 40 = 2.5% or 5.0% depending on reachable set).
    t_ws04 = ContainmentTarget(action_type="block_connection", src="ws-03", dst="ws-04", port=22)
    before = plan_containment(topo, compromised, applied_actions=[])
    orig_opt = next(o for o in before if o.option_id == "opt-block-ws-03-ws-04-22")
    assert orig_opt.risk_removed_pct > 0.0

    after = plan_containment(topo, compromised, applied_actions=[t_ws04])
    applied_opt = next(o for o in after if o.option_id == "opt-block-ws-03-ws-04-22")
    assert applied_opt.applied is True
    assert applied_opt.risk_removed_pct == orig_opt.risk_removed_pct
    assert applied_opt.disruption_score == orig_opt.disruption_score


def test_active_exfiltration_triggers_egress_block_in_recommendation() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]
    opts = plan_containment(topo, compromised, exfil_sources=["file-srv"])
    rec = next((o for o in opts if o.recommended), None)
    assert rec is not None
    assert rec.protects_db is True
    assert rec.stops_exfiltration is True
    # Confirm no path to student-db OR gateway remains from file-srv
    g_after = topo.apply_actions(rec.targets)
    assert not nx.has_path(g_after, "file-srv", "student-db")
    assert not nx.has_path(g_after, "file-srv", "gateway")
    # Also confirm there are DB-only options that accurately report stops_exfiltration=False
    db_only_opts = [o for o in opts if o.protects_db and not o.stops_exfiltration]
    assert len(db_only_opts) > 0


def test_planner_offers_inbound_block_and_cuts_inbound_access() -> None:
    topo = Topology.load()
    compromised = ["ws-03", "file-srv"]
    opts = plan_containment(
        topo,
        compromised,
        exfil_sources=["file-srv"],
        inbound_edges=[("gateway", "ws-03")],
    )
    assert any(
        o.action_type == "block_connection"
        and o.targets[0].src == "gateway"
        and o.targets[0].dst == "ws-03"
        for o in opts
    ), "Planner must offer blocking gateway -> ws-03"
    rec = next((o for o in opts if o.recommended), None)
    assert rec is not None
    assert rec.protects_db is True
    assert rec.stops_exfiltration is True
    assert rec.cuts_inbound is True
    g_after = topo.apply_actions(rec.targets)
    assert not g_after.has_edge("gateway", "ws-03")


def test_demo_recommends_40_6_plan_blocking_all_three_paths() -> None:
    topo = Topology.load()
    opts = plan_containment(
        topo,
        ["ws-03", "file-srv"],
        exfil_sources=["file-srv"],
        inbound_edges=[("gateway", "ws-03")],
    )
    rec = next(o for o in opts if o.recommended)
    assert rec.disruption_score == 40.6
    assert rec.risk_removed_pct == 75.0
    assert rec.assets_still_reachable == 5
    assert rec.protects_db is True
    assert rec.stops_exfiltration is True
    assert rec.cuts_inbound is True
    assert len(rec.targets) == 3

    g_after = topo.apply_actions(rec.targets)
    assert not g_after.has_edge("gateway", "ws-03")
    assert not g_after.has_edge("ws-03", "admin-pc")
    assert "file-srv" not in g_after or all(not g_after.has_edge("file-srv", n) for n in g_after.nodes)


def test_no_full_blocker_up_to_size_3_is_cheaper_than_recommendation() -> None:
    from itertools import combinations
    from backend.app.containment import _candidate_single_targets, _evaluate_targets

    topo = Topology.load()
    comp = ["ws-03", "file-srv"]
    exfil = ["file-srv"]
    inb = [("gateway", "ws-03")]
    opts = plan_containment(topo, comp, exfil_sources=exfil, inbound_edges=inb)
    rec = next(o for o in opts if o.recommended)

    singles = _candidate_single_targets(topo, comp, [], inb)
    for r in (1, 2, 3):
        for combo in combinations(singles, r):
            cand = _evaluate_targets(
                topo,
                comp,
                [],
                [c[2] for c in combo],
                "chk",
                "chk",
                "combination" if r > 1 else combo[0][2].action_type,
                exfil,
                inb,
            )
            if cand.protects_db and cand.stops_exfiltration and cand.cuts_inbound:
                assert cand.disruption_score >= rec.disruption_score


def test_damage_control_when_no_1_to_3_action_plan_stops_exfiltration() -> None:
    from backend.app.incident import build_incident
    from backend.app.models import Alert

    # Test-only topology: 4 compromised hosts (including crown jewel student-db),
    # each with its own independent unauthenticated edge to gateway -> no 1-3 action
    # plan can cut all 4 outbound exfiltration paths.
    test_topo = Topology(
        {
            "name": "Test Unstoppable Exfil Topology",
            "crown_jewel": "student-db",
            "hosts": [
                {"id": "gateway", "label": "GW", "role": "gateway", "ip": "10.0.0.1", "asset_value": 2, "zone": "edge"},
                {"id": "student-db", "label": "DB", "role": "crown_jewel", "ip": "10.0.0.2", "asset_value": 10, "zone": "restricted"},
                {"id": "h1", "label": "H1", "role": "server", "ip": "10.0.0.3", "asset_value": 2, "zone": "internal"},
                {"id": "h2", "label": "H2", "role": "server", "ip": "10.0.0.4", "asset_value": 2, "zone": "internal"},
                {"id": "h3", "label": "H3", "role": "server", "ip": "10.0.0.5", "asset_value": 2, "zone": "internal"},
            ],
            "accounts": [],
            "edges": [
                {"src": "student-db", "dst": "gateway", "port": 443, "protocol": 6, "label": "HTTPS", "requires_account": None},
                {"src": "h1", "dst": "gateway", "port": 443, "protocol": 6, "label": "HTTPS", "requires_account": None},
                {"src": "h2", "dst": "gateway", "port": 443, "protocol": 6, "label": "HTTPS", "requires_account": None},
                {"src": "h3", "dst": "gateway", "port": 443, "protocol": 6, "label": "HTTPS", "requires_account": None},
            ],
            "services": [
                {"id": "s1", "name": "DB Egress", "host": "student-db", "criticality": 2, "edges": [["student-db", "gateway", 443]]},
                {"id": "s2", "name": "H1 Egress", "host": "h1", "criticality": 1, "edges": [["h1", "gateway", 443]]},
                {"id": "s3", "name": "H2 Egress", "host": "h2", "criticality": 1, "edges": [["h2", "gateway", 443]]},
                {"id": "s4", "name": "H3 Egress", "host": "h3", "criticality": 1, "edges": [["h3", "gateway", 443]]},
            ],
        }
    )

    alerts = []
    for idx, h in enumerate(("student-db", "h1", "h2", "h3")):
        alerts.append(
            Alert(
                alert_id=f"a-bf-{idx}",
                event_ids=[f"e-bf-{idx}"],
                sim_time_sec=float(idx + 1),
                layer="rule",
                detector="repeated_logins_success",
                severity="critical",
                confidence=None,
                title=f"Compromised {h}",
                src_host="gateway",
                dst_host=h,
                username="admin",
                mitre_id="T1110.001",
                data_origin="scripted",
                explanation="test",
                raw_evidence={"prior_failures": 5},
            )
        )
        alerts.append(
            Alert(
                alert_id=f"a-ex-{idx}",
                event_ids=[f"e-ex-{idx}"],
                sim_time_sec=float(idx + 10),
                layer="rule",
                detector="unusual_outbound_volume",
                severity="critical",
                confidence=None,
                title=f"Exfil from {h}",
                src_host=h,
                dst_host="gateway",
                mitre_id="T1048",
                data_origin="scripted",
                explanation="test",
                raw_evidence={"dst_port": 443},
            )
        )

    inc = build_incident(test_topo, alerts, [])
    assert inc.status == "open"
    assert inc.status != "contained"
    assert "stopped" not in inc.status_sentence.lower()
    assert "contained" not in inc.status_sentence.lower()
    assert len(inc.containment_options) > 0
    assert all(not o.recommended for o in inc.containment_options)
    assert all(not o.stops_exfiltration for o in inc.containment_options)
    assert any("does not claim the data leak is stopped" in o.recommendation_reason.lower() for o in inc.containment_options)








def test_extended_plan_is_cheaper_and_meets_all_goals() -> None:
    topo = Topology.load()
    options = plan_containment(
        topo, ["ws-03", "file-srv"], exfil_sources=["file-srv"], inbound_edges=[("gateway", "ws-03")]
    )
    rec = next(o for o in options if o.recommended)
    ext = next(o for o in options if o.recommendation_reason.startswith("Least disruption"))
    assert len(rec.targets) <= 3 < len(ext.targets)
    assert ext.disruption_score < rec.disruption_score
    assert ext.protects_db and ext.stops_exfiltration and ext.cuts_inbound
    assert options.index(ext) < 3  # visible in the UI without "show more"
