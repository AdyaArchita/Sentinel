"""Layer 2: Deterministic context rules across flows, hosts, and auth logs.

All rule alerts strictly have confidence=None and include raw_evidence.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from ..models import Alert, AuthEvent, Flow

SENSITIVE_PORTS = {22, 445, 3389, 5432}
OUTBOUND_VOLUME_THRESHOLD_BYTES = 50_000_000  # 50 MB
SCAN_MIN_DISTINCT_PORTS = 4
SCAN_MIN_DISTINCT_HOSTS = 4
BRUTE_FORCE_MIN_FAILURES = 4


class RuleEngine:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self._alert_seq = 0
        self.baseline_edges: set[tuple[str, str, int]] = set()
        self._scan_ports: dict[tuple[str, str], list[tuple[float, int, str]]] = defaultdict(list)
        self._scan_hosts: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
        self._scan_fired: set[tuple[str, str]] = set()
        self._auth_failures: dict[tuple[str, str, str], list[tuple[float, str]]] = defaultdict(list)
        self._brute_fired: set[tuple[str, str, str]] = set()
        self._brute_success_fired: set[tuple[str, str, str]] = set()
        self._first_time_fired: set[tuple[str, str, int]] = set()
        self._exfil_fired: set[tuple[str, str]] = set()

    def _next_id(self) -> str:
        self._alert_seq += 1
        return f"a-{self._alert_seq:04d}"

    def process_flow(self, flow: Flow) -> list[Alert]:
        alerts: list[Alert] = []
        if flow.phase == "baseline":
            self.baseline_edges.add((flow.src_host, flow.dst_host, flow.dst_port))
            return alerts

        # Rule 1: scan_fan_out (T1046)
        key_pair = (flow.src_host, flow.dst_host)
        self._scan_ports[key_pair].append((flow.sim_time_sec, flow.dst_port, flow.flow_id))
        recent_ports = [
            (t, p, fid) for (t, p, fid) in self._scan_ports[key_pair] if flow.sim_time_sec - t <= 10.0
        ]
        self._scan_ports[key_pair] = recent_ports
        distinct_ports = sorted({p for _, p, _ in recent_ports})
        if len(distinct_ports) >= SCAN_MIN_DISTINCT_PORTS and key_pair not in self._scan_fired:
            self._scan_fired.add(key_pair)
            alerts.append(
                Alert(
                    alert_id=self._next_id(),
                    event_ids=[fid for _, _, fid in recent_ports],
                    sim_time_sec=flow.sim_time_sec,
                    layer="rule",
                    detector="scan_fan_out",
                    severity="medium",
                    confidence=None,
                    title=f"Port scan: {flow.src_host} → {flow.dst_host} ({len(distinct_ports)} ports)",
                    src_host=flow.src_host,
                    dst_host=flow.dst_host,
                    username=None,
                    mitre_id="T1046",
                    mitre_name="Network Service Discovery",
                    data_origin=flow.data_origin,
                    explanation=(
                        f"{flow.src_host} probed {len(distinct_ports)} distinct ports on {flow.dst_host} "
                        f"within 10 seconds ({distinct_ports[:8]})."
                    ),
                    raw_evidence={
                        "rule": "scan_fan_out",
                        "distinct_port_count": len(distinct_ports),
                        "ports_probed": distinct_ports,
                        "window_sec": 10.0,
                    },
                )
            )

        # Also check host fan-out
        self._scan_hosts[flow.src_host].append((flow.sim_time_sec, flow.dst_host, flow.flow_id))
        recent_hosts = [
            (t, h, fid) for (t, h, fid) in self._scan_hosts[flow.src_host] if flow.sim_time_sec - t <= 10.0
        ]
        self._scan_hosts[flow.src_host] = recent_hosts
        distinct_hosts = sorted({h for _, h, _ in recent_hosts})
        fan_key = (flow.src_host, "__host_fanout__")
        if len(distinct_hosts) >= SCAN_MIN_DISTINCT_HOSTS and fan_key not in self._scan_fired:
            self._scan_fired.add(fan_key)
            alerts.append(
                Alert(
                    alert_id=self._next_id(),
                    event_ids=[fid for _, _, fid in recent_hosts],
                    sim_time_sec=flow.sim_time_sec,
                    layer="rule",
                    detector="scan_fan_out",
                    severity="medium",
                    confidence=None,
                    title=f"Host sweep from {flow.src_host} ({len(distinct_hosts)} targets)",
                    src_host=flow.src_host,
                    dst_host=flow.dst_host,
                    username=None,
                    mitre_id="T1046",
                    mitre_name="Network Service Discovery",
                    data_origin=flow.data_origin,
                    explanation=f"{flow.src_host} contacted {len(distinct_hosts)} distinct hosts within 10 seconds.",
                    raw_evidence={
                        "rule": "scan_fan_out",
                        "distinct_host_count": len(distinct_hosts),
                        "hosts_probed": distinct_hosts,
                        "window_sec": 10.0,
                    },
                )
            )

        # Rule 3: first_time_internal_connection (T1021.002 / T1021.004 / DB attempt)
        is_internal = flow.src_host != "gateway" and flow.dst_host != "gateway"
        edge_key = (flow.src_host, flow.dst_host, flow.dst_port)
        if (
            is_internal
            and flow.dst_port in SENSITIVE_PORTS
            and edge_key not in self.baseline_edges
            and edge_key not in self._first_time_fired
        ):
            self._first_time_fired.add(edge_key)
            if flow.dst_port == 445:
                mitre_id, mitre_name, title = (
                    "T1021.002",
                    "SMB/Windows Admin Shares",
                    f"First-time internal SMB: {flow.src_host} → {flow.dst_host}",
                )
                sev = "high"
            elif flow.dst_port == 5432:
                mitre_id, mitre_name, title = (
                    "T1021",
                    "Remote Services (DB access attempt)",
                    f"First-time DB connection: {flow.src_host} → {flow.dst_host}:5432",
                )
                sev = "critical"
            elif flow.dst_port == 22:
                mitre_id, mitre_name, title = (
                    "T1021.004",
                    "SSH",
                    f"First-time internal SSH: {flow.src_host} → {flow.dst_host}",
                )
                sev = "high"
            else:
                mitre_id, mitre_name, title = (
                    "T1021.001",
                    "Remote Desktop Protocol",
                    f"First-time internal RDP: {flow.src_host} → {flow.dst_host}",
                )
                sev = "high"
            alerts.append(
                Alert(
                    alert_id=self._next_id(),
                    event_ids=[flow.flow_id],
                    sim_time_sec=flow.sim_time_sec,
                    layer="rule",
                    detector="first_time_internal_connection",
                    severity=sev,
                    confidence=None,
                    title=title,
                    src_host=flow.src_host,
                    dst_host=flow.dst_host,
                    username=None,
                    mitre_id=mitre_id,
                    mitre_name=mitre_name,
                    data_origin=flow.data_origin,
                    explanation=(
                        f"{flow.src_host} connected to {flow.dst_host} on TCP/{flow.dst_port} — "
                        f"never observed during the baseline window ({len(self.baseline_edges)} baseline edges)."
                    ),
                    raw_evidence={
                        "rule": "first_time_internal_connection",
                        "dst_port": flow.dst_port,
                        "baseline_seen_count": 0,
                        "total_baseline_edges": len(self.baseline_edges),
                    },
                )
            )

        # Rule 4: unusual_outbound_volume (T1048 candidate)
        exfil_key = (flow.src_host, flow.dst_host)
        if (
            flow.dst_host == "gateway"
            and flow.bytes_out >= OUTBOUND_VOLUME_THRESHOLD_BYTES
            and exfil_key not in self._exfil_fired
        ):
            self._exfil_fired.add(exfil_key)
            mb = round(flow.bytes_out / 1_000_000, 1)
            is_backup_candidate = flow.phase == "benign_burst"
            alerts.append(
                Alert(
                    alert_id=self._next_id(),
                    event_ids=[flow.flow_id],
                    sim_time_sec=flow.sim_time_sec,
                    layer="rule",
                    detector="unusual_outbound_volume",
                    severity="medium" if is_backup_candidate else "critical",
                    confidence=None,
                    title=f"Large outbound transfer: {flow.src_host} → gateway ({mb} MB)",
                    src_host=flow.src_host,
                    dst_host=flow.dst_host,
                    username=None,
                    mitre_id="T1048",
                    mitre_name="Exfiltration Over Alternative Protocol",
                    data_origin=flow.data_origin,
                    explanation=(
                        f"{flow.src_host} sent {mb} MB outbound via TCP/{flow.dst_port} "
                        f"(threshold: {OUTBOUND_VOLUME_THRESHOLD_BYTES // 1_000_000} MB)."
                    ),
                    raw_evidence={
                        "rule": "unusual_outbound_volume",
                        "bytes_out": flow.bytes_out,
                        "threshold_bytes": OUTBOUND_VOLUME_THRESHOLD_BYTES,
                        "dst_port": flow.dst_port,
                    },
                )
            )

        return alerts

    def process_auth(self, event: AuthEvent) -> list[Alert]:
        """Rule 2: repeated_logins (T1110.001) on separate AuthEvent stream."""
        if event.phase == "baseline":
            return []
        key = (event.src_host, event.dst_host, event.username)
        alerts: list[Alert] = []
        if event.auth_result == "failure":
            self._auth_failures[key].append((event.sim_time_sec, event.event_id))
            recent = [
                (t, eid) for (t, eid) in self._auth_failures[key] if event.sim_time_sec - t <= 15.0
            ]
            self._auth_failures[key] = recent
            if len(recent) >= BRUTE_FORCE_MIN_FAILURES and key not in self._brute_fired:
                self._brute_fired.add(key)
                alerts.append(
                    Alert(
                        alert_id=self._next_id(),
                        event_ids=[eid for _, eid in recent],
                        sim_time_sec=event.sim_time_sec,
                        layer="rule",
                        detector="repeated_logins",
                        severity="high",
                        confidence=None,
                        title=f"Brute force threshold reached: {len(recent)} failed {event.service.upper()} logins to {event.dst_host}",
                        src_host=event.src_host,
                        dst_host=event.dst_host,
                        username=event.username,
                        mitre_id="T1110.001",
                        mitre_name="Brute Force: Password Guessing",
                        data_origin=event.data_origin,
                        explanation=(
                            f"{event.src_host} reached the brute-force threshold ({len(recent)}/{BRUTE_FORCE_MIN_FAILURES} failed "
                            f"{event.service.upper()} logins) for '{event.username}' on {event.dst_host} within 15 seconds. "
                            f"Any further failures before login are included in the total on the success alert."
                        ),
                        raw_evidence={
                            "rule": "repeated_logins",
                            "service": event.service,
                            "username": event.username,
                            "failure_count": len(recent),
                            "auth_result": "failure",
                            "window_sec": 15.0,
                        },
                    )
                )
        elif event.auth_result == "success" and key in self._brute_fired and key not in self._brute_success_fired:
            self._brute_success_fired.add(key)
            fail_ids = [eid for _, eid in self._auth_failures[key]]
            alerts.append(
                Alert(
                    alert_id=self._next_id(),
                    event_ids=fail_ids + [event.event_id],
                    sim_time_sec=event.sim_time_sec,
                    layer="rule",
                    detector="repeated_logins_success",
                    severity="critical",
                    confidence=None,
                    title=f"Brute force succeeded: '{event.username}' logged into {event.dst_host}",
                    src_host=event.src_host,
                    dst_host=event.dst_host,
                    username=event.username,
                    mitre_id="T1110.001",
                    mitre_name="Brute Force: Password Guessing",
                    data_origin=event.data_origin,
                    explanation=(
                        f"After {len(fail_ids)} total failed logins in the 15s window, '{event.username}' succeeded on "
                        f"{event.dst_host} ({event.service.upper()}). Host treated as compromised."
                    ),
                    raw_evidence={
                        "rule": "repeated_logins_success",
                        "service": event.service,
                        "username": event.username,
                        "prior_failures": len(fail_ids),
                        "auth_result": "success",
                    },
                )
            )
        return alerts


def summarize_baseline_edges(edges: Iterable[tuple[str, str, int]]) -> int:
    return len(set(edges))
