"""Topology loader and NetworkX graph utilities."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import networkx as nx

from .config import TOPOLOGY_PATH
from .models import ContainmentTarget, HostNode


class Topology:
    def __init__(self, data: dict[str, Any]) -> None:
        self.name: str = data["name"]
        self.crown_jewel: str = data["crown_jewel"]
        self.hosts: list[HostNode] = [HostNode(**h) for h in data["hosts"]]
        self.host_map: dict[str, HostNode] = {h.id: h for h in self.hosts}
        self.accounts: list[dict[str, Any]] = data["accounts"]
        self.raw_edges: list[dict[str, Any]] = data["edges"]
        self.services: list[dict[str, Any]] = data["services"]
        self.total_service_criticality: int = sum(s["criticality"] for s in self.services)
        self.base_graph: nx.DiGraph = self._build_graph()

    @classmethod
    def load(cls, path: Path = TOPOLOGY_PATH) -> "Topology":
        with path.open("r", encoding="utf-8") as fh:
            return cls(json.load(fh))

    def _build_graph(self) -> nx.DiGraph:
        g = nx.DiGraph()
        for h in self.hosts:
            g.add_node(h.id, **h.model_dump())
        for e in self.raw_edges:
            g.add_edge(
                e["src"],
                e["dst"],
                port=e["port"],
                protocol=e["protocol"],
                label=e["label"],
                requires_account=e.get("requires_account"),
            )
        return g

    def apply_actions(self, actions: list[ContainmentTarget]) -> nx.DiGraph:
        """Return a copy of the topology graph with containment actions applied."""
        g = self.base_graph.copy()
        isolated: set[str] = set()
        blocked_edges: set[tuple[str, str, int | None]] = set()
        locked_accounts: set[str] = set()

        for act in actions:
            if act.action_type == "isolate_host" and act.host:
                isolated.add(act.host)
            elif act.action_type == "block_connection" and act.src and act.dst:
                blocked_edges.add((act.src, act.dst, act.port))
            elif act.action_type == "lock_account" and act.username:
                locked_accounts.add(act.username)

        to_remove: list[tuple[str, str]] = []
        for u, v, attrs in g.edges(data=True):
            if u in isolated or v in isolated:
                to_remove.append((u, v))
            elif (u, v, attrs.get("port")) in blocked_edges or (u, v, None) in blocked_edges:
                to_remove.append((u, v))
            elif attrs.get("requires_account") in locked_accounts and attrs.get("requires_account") is not None:
                to_remove.append((u, v))

        g.remove_edges_from(to_remove)
        return g

    def reachable_from(self, g: nx.DiGraph, sources: list[str]) -> set[str]:
        """Union of all hosts reachable from EVERY source host (including sources)."""
        reached: set[str] = set()
        for s in sources:
            if s in g:
                reached.add(s)
                reached.update(nx.descendants(g, s))
        return reached

    def shortest_hops_to_crown_jewel(self, g: nx.DiGraph, sources: list[str]) -> tuple[int | None, str | None]:
        """Return (min_hops, closest_source) from any compromised host to crown_jewel."""
        if not sources:
            return None, None
        best_hops: int | None = None
        best_src: str | None = None
        for s in sources:
            if s == self.crown_jewel:
                return 0, s
            if s in g and self.crown_jewel in g and nx.has_path(g, s, self.crown_jewel):
                d = int(nx.shortest_path_length(g, s, self.crown_jewel))
                if best_hops is None or d < best_hops:
                    best_hops = d
                    best_src = s
        return best_hops, best_src

    def value_of(self, hosts: set[str]) -> int:
        return sum(self.host_map[h].asset_value for h in hosts if h in self.host_map)

    def is_flow_blocked(
        self, src_host: str, dst_host: str, dst_port: int, actions: list[ContainmentTarget]
    ) -> bool:
        """Return True if applied containment blocks this flow (by host, edge+port, or edge account)."""
        if not actions:
            return False
        edge_acct = (
            self.base_graph.edges[src_host, dst_host].get("requires_account")
            if self.base_graph.has_edge(src_host, dst_host)
            else None
        )
        for act in actions:
            if act.action_type == "isolate_host" and act.host in (src_host, dst_host):
                return True
            if (
                act.action_type == "block_connection"
                and act.src == src_host
                and act.dst == dst_host
                and (act.port is None or act.port == dst_port)
            ):
                return True
            if act.action_type == "lock_account" and act.username and edge_acct == act.username:
                return True
        return False

    def is_auth_blocked(
        self, src_host: str, dst_host: str, username: str, actions: list[ContainmentTarget]
    ) -> bool:
        """Return True if applied containment blocks this login event."""
        if not actions:
            return False
        for act in actions:
            if act.action_type == "isolate_host" and act.host in (src_host, dst_host):
                return True
            if act.action_type == "block_connection" and act.src == src_host and act.dst == dst_host:
                return True
            if act.action_type == "lock_account" and act.username == username:
                return True
        return False
