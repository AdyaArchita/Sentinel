"""Layer 2: Deterministic context rules across flows, hosts, and auth logs.

All rule alerts strictly have confidence=None and include raw_evidence.
"""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Iterable

from ..config import TOPOLOGY_PATH
from ..models import Alert, AuthEvent, Flow

SENSITIVE_PORTS = {22, 445, 3389, 5432}
OUTBOUND_VOLUME_THRESHOLD_BYTES = 50_000_000  # 50 MB
SCAN_MIN_DISTINCT_PORTS = 4
SCAN_MIN_DISTINCT_HOSTS = 4
BRUTE_FORCE_MIN_FAILURES = 4
# Each behaviour is checked over a short burst window and a longer "low and slow" one.
SCAN_FAST_WINDOW_SEC = 10.0
SCAN_SLOW_WINDOW_SEC = 120.0
SCAN_SLOW_MIN_DISTINCT = 6  # higher bar, and only never-seen-in-baseline connections count
BRUTE_FAST_WINDOW_SEC = 15.0
BRUTE_SLOW_WINDOW_SEC = 300.0
BRUTE_SLOW_MIN_FAILURES = 6
SPRAY_MIN_USERS = 4
OUTBOUND_WINDOW_SEC = 600.0
OUTBOUND_ESCALATION_FACTOR = 3  # alert again if the windowed total grows this many times
REARM_AFTER_SEC = 600.0  # a behaviour can alert again after this long


class RuleEngine:
    def __init__(self) -> None:
        config = json.loads(TOPOLOGY_PATH.read_text(encoding="utf-8"))
        self.approved_backup_hosts = set(config.get("approved_backup_hosts", []))
        self.reset()

    def reset(self) -> None:
        self._alert_seq = 0
        self.baseline_edges: set[tuple[str, str, int]] = set()
        self._scan_ports: dict[tuple[str, str], list[tuple[float, int, str]]] = defaultdict(list)
        self._scan_hosts: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
        self._scan_fired: dict[tuple[str, str], float] = {}
        self._auth_failures: dict[tuple[str, str], list[tuple[float, str, str]]] = defaultdict(list)
        self._brute_fired: dict[tuple[str, ...], float] = {}
        self._brute_success_fired: dict[tuple[str, str, str], float] = {}
        self._first_time_fired: set[tuple[str, str, int]] = set()
        self._outbound: dict[str, list[tuple[float, int, str]]] = defaultdict(list)
        self._exfil_alerted: dict[str, tuple[float, int]] = {}  # src -> (time, bytes)

    def _next_id(self) -> str:
        self._alert_seq += 1
        return f"a-{self._alert_seq:04d}"

    @staticmethod
    def _armed(fired: dict, key: tuple, now: float) -> bool:
        return key not in fired or now - fired[key] >= REARM_AFTER_SEC

    def process_flow(self, flow: Flow) -> list[Alert]:
        alerts: list[Alert] = []
        if flow.phase == "baseline":
            self.baseline_edges.add((flow.src_host, flow.dst_host, flow.dst_port))
            return alerts

        # Rule 1: scan_fan_out (T1046) - port scan on one host, then sweep across hosts
        now = flow.sim_time_sec
        is_new_edge = (flow.src_host, flow.dst_host, flow.dst_port) not in self.baseline_edges

        key_pair = (flow.src_host, flow.dst_host)
        history = self._scan_ports[key_pair]
        history.append((now, flow.dst_port, flow.flow_id))
        history[:] = [h for h in history if now - h[0] <= SCAN_SLOW_WINDOW_SEC]
        alert = self._check_scan(flow, key_pair, history, is_new_edge, kind="port")
        if alert:
            alerts.append(alert)

        sweep = self._scan_hosts[flow.src_host]
        sweep.append((now, flow.dst_host, flow.flow_id))
        sweep[:] = [h for h in sweep if now - h[0] <= SCAN_SLOW_WINDOW_SEC]
        alert = self._check_scan(flow, (flow.src_host, "__host_fanout__"), sweep, is_new_edge, kind="host")
        if alert:
            alerts.append(alert)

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

        # Rule 4: unusual_outbound_volume (T1048 candidate) - total per source over a window
        if flow.dst_host == "gateway":
            alert = self._check_outbound(flow)
            if alert:
                alerts.append(alert)

        return alerts

    def _check_scan(self, flow: Flow, key: tuple, history: list, is_new_edge: bool, kind: str) -> Alert | None:
        now = flow.sim_time_sec
        if not self._armed(self._scan_fired, key, now):
            return None
        recent = [h for h in history if now - h[0] <= SCAN_FAST_WINDOW_SEC]
        window = SCAN_FAST_WINDOW_SEC
        minimum = SCAN_MIN_DISTINCT_PORTS if kind == "port" else SCAN_MIN_DISTINCT_HOSTS
        if len({h[1] for h in recent}) < minimum:
            if not is_new_edge:
                return None
            if kind == "port":
                recent = [h for h in history if (flow.src_host, flow.dst_host, h[1]) not in self.baseline_edges]
            else:
                known = {(src, dst) for src, dst, _ in self.baseline_edges}
                recent = [h for h in history if (flow.src_host, h[1]) not in known]
            window = SCAN_SLOW_WINDOW_SEC
            if len({h[1] for h in recent}) < SCAN_SLOW_MIN_DISTINCT:
                return None
        self._scan_fired[key] = now
        targets = sorted({h[1] for h in recent})
        evidence = {"rule": "scan_fan_out", "window_sec": window}
        if kind == "port":
            title = f"Port scan: {flow.src_host} → {flow.dst_host} ({len(targets)} ports)"
            explanation = (
                f"{flow.src_host} probed {len(targets)} distinct ports on {flow.dst_host} "
                f"within {window:.0f} seconds ({targets[:8]})."
            )
            evidence.update(distinct_port_count=len(targets), ports_probed=targets)
        else:
            title = f"Host sweep from {flow.src_host} ({len(targets)} targets)"
            explanation = f"{flow.src_host} contacted {len(targets)} distinct hosts within {window:.0f} seconds."
            evidence.update(distinct_host_count=len(targets), hosts_probed=targets)
        return Alert(
            alert_id=self._next_id(),
            event_ids=[h[2] for h in recent],
            sim_time_sec=now,
            layer="rule",
            detector="scan_fan_out",
            severity="medium",
            confidence=None,
            title=title,
            src_host=flow.src_host,
            dst_host=flow.dst_host,
            username=None,
            mitre_id="T1046",
            mitre_name="Network Service Discovery",
            data_origin=flow.data_origin,
            explanation=explanation,
            raw_evidence=evidence,
        )

    def _check_outbound(self, flow: Flow) -> Alert | None:
        now = flow.sim_time_sec
        history = self._outbound[flow.src_host]
        history.append((now, flow.bytes_out, flow.flow_id))
        history[:] = [h for h in history if now - h[0] <= OUTBOUND_WINDOW_SEC]
        total = sum(h[1] for h in history)
        if total < OUTBOUND_VOLUME_THRESHOLD_BYTES:
            return None
        previous = self._exfil_alerted.get(flow.src_host)
        escalated = False
        if previous and now - previous[0] < REARM_AFTER_SEC:
            if total < previous[1] * OUTBOUND_ESCALATION_FACTOR:
                return None
            escalated = True
        self._exfil_alerted[flow.src_host] = (now, total)
        mb = round(total / 1_000_000, 1)
        # An approved backup host gets the benefit of the doubt only until its volume jumps.
        expected = flow.src_host in self.approved_backup_hosts and not escalated
        return Alert(
            alert_id=self._next_id(),
            event_ids=[h[2] for h in history],
            sim_time_sec=now,
            layer="rule",
            detector="unusual_outbound_volume",
            severity="medium" if expected else "critical",
            confidence=None,
            title=f"Large outbound transfer: {flow.src_host} → gateway ({mb} MB)",
            src_host=flow.src_host,
            dst_host=flow.dst_host,
            username=None,
            mitre_id="T1048",
            mitre_name="Exfiltration Over Alternative Protocol",
            data_origin=flow.data_origin,
            explanation=(
                f"{flow.src_host} sent {mb} MB outbound in {len(history)} transfer(s) within "
                f"{OUTBOUND_WINDOW_SEC / 60:.0f} minutes (threshold: {OUTBOUND_VOLUME_THRESHOLD_BYTES // 1_000_000} MB)."
                + (" Volume has jumped since the earlier alert." if escalated else "")
            ),
            raw_evidence={
                "rule": "unusual_outbound_volume",
                "bytes_out": total,
                "transfer_count": len(history),
                "threshold_bytes": OUTBOUND_VOLUME_THRESHOLD_BYTES,
                "window_sec": OUTBOUND_WINDOW_SEC,
                "dst_port": flow.dst_port,
                "escalated": escalated,
            },
        )

    def process_auth(self, event: AuthEvent) -> list[Alert]:
        """Rule 2: brute force (T1110.001) and password spraying (T1110.003) on the AuthEvent stream."""
        if event.phase == "baseline":
            return []
        now = event.sim_time_sec
        pair = (event.src_host, event.dst_host)
        key = (*pair, event.username)
        history = self._auth_failures[pair]
        history[:] = [h for h in history if now - h[0] <= BRUTE_SLOW_WINDOW_SEC]
        if event.auth_result == "failure":
            history.append((now, event.event_id, event.username))
        mine = [h for h in history if h[2] == event.username]
        users = {h[2] for h in history}

        if event.auth_result == "failure":
            fast = [h for h in mine if now - h[0] <= BRUTE_FAST_WINDOW_SEC]
            if len(fast) >= BRUTE_FORCE_MIN_FAILURES:
                return self._brute_alert(event, key, fast, BRUTE_FAST_WINDOW_SEC)
            if len(mine) >= BRUTE_SLOW_MIN_FAILURES:
                return self._brute_alert(event, key, mine, BRUTE_SLOW_WINDOW_SEC)
            if len(users) >= SPRAY_MIN_USERS:
                return self._brute_alert(event, (*pair, "__spray__"), list(history), BRUTE_SLOW_WINDOW_SEC, len(users))
            return []

        sprayed = event.username in users and len(users) >= SPRAY_MIN_USERS
        brute = len(mine) >= BRUTE_FORCE_MIN_FAILURES and key in self._brute_fired
        if not (brute or sprayed) or not self._armed(self._brute_success_fired, key, now):
            return []
        self._brute_success_fired[key] = now
        fails = mine if brute else list(history)
        return [
            Alert(
                alert_id=self._next_id(),
                event_ids=[h[1] for h in fails] + [event.event_id],
                sim_time_sec=now,
                layer="rule",
                detector="repeated_logins_success",
                severity="critical",
                confidence=None,
                title=f"Brute force succeeded: '{event.username}' logged into {event.dst_host}",
                src_host=event.src_host,
                dst_host=event.dst_host,
                username=event.username,
                mitre_id="T1110.001" if brute else "T1110.003",
                mitre_name="Brute Force: Password Guessing" if brute else "Brute Force: Password Spraying",
                data_origin=event.data_origin,
                explanation=(
                    f"After {len(fails)} total failed logins in the last {BRUTE_SLOW_WINDOW_SEC / 60:.0f} minutes, "
                    f"'{event.username}' succeeded on {event.dst_host} ({event.service.upper()}). "
                    f"Host treated as compromised."
                ),
                raw_evidence={
                    "rule": "repeated_logins_success",
                    "service": event.service,
                    "username": event.username,
                    "prior_failures": len(fails),
                    "auth_result": "success",
                },
            )
        ]

    def _brute_alert(self, event: AuthEvent, key: tuple, fails: list, window: float, users: int = 1) -> list[Alert]:
        now = event.sim_time_sec
        if not self._armed(self._brute_fired, key, now):
            return []
        self._brute_fired[key] = now
        spray = users > 1
        service = event.service.upper()
        who = f"{users} accounts" if spray else f"'{event.username}'"
        return [
            Alert(
                alert_id=self._next_id(),
                event_ids=[h[1] for h in fails],
                sim_time_sec=now,
                layer="rule",
                detector="repeated_logins",
                severity="high",
                confidence=None,
                title=(
                    f"{'Password spraying' if spray else 'Brute force threshold reached'}: "
                    f"{len(fails)} failed {service} logins to {event.dst_host}"
                ),
                src_host=event.src_host,
                dst_host=event.dst_host,
                username=None if spray else event.username,
                mitre_id="T1110.003" if spray else "T1110.001",
                mitre_name="Brute Force: Password Spraying" if spray else "Brute Force: Password Guessing",
                data_origin=event.data_origin,
                explanation=(
                    f"{event.src_host} made {len(fails)} failed {service} logins for {who} on {event.dst_host} "
                    f"within {window:.0f} seconds."
                ),
                raw_evidence={
                    "rule": "repeated_logins",
                    "service": event.service,
                    "username": None if spray else event.username,
                    "distinct_usernames": users,
                    "failure_count": len(fails),
                    "auth_result": "failure",
                    "window_sec": window,
                },
            )
        ]


def summarize_baseline_edges(edges: Iterable[tuple[str, str, int]]) -> int:
    return len(set(edges))
