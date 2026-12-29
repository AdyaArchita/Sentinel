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
