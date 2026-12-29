"""Deterministic 90-second replay scenario (baseline -> benign burst -> attack).

If ml/artifacts/heldout_replay.json exists, Portscan flows carry real held-out
CIC-IDS2017 feature vectors with data_origin='dataset_heldout'. Otherwise the
scenario runs cleanly with scripted fallback flows and labels them honestly.
"""
from __future__ import annotations

import json
from typing import Union

from .config import HELDOUT_REPLAY_PATH
from .models import AuthEvent, Flow

ScenarioEvent = Union[Flow, AuthEvent]


def _load_heldout_portscan_features() -> list[dict[str, float]]:
    if not HELDOUT_REPLAY_PATH.exists():
        return []
    try:
        with HELDOUT_REPLAY_PATH.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        rows = data.get("portscan_features", [])
        if isinstance(rows, list):
            return rows
    except Exception:
        pass
    return []


def build_scenario() -> list[ScenarioEvent]:
    """Return the exact deterministic event list sorted by (sim_time_sec, id)."""
    events: list[ScenarioEvent] = []
    fid = 0
    aid = 0

    def next_fid() -> str:
        nonlocal fid
        fid += 1
        return f"f-{fid:04d}"

    def next_aid() -> str:
        nonlocal aid
        aid += 1
        return f"auth-{aid:04d}"

    # 1. BASELINE PHASE (0.0 -> 18.0s): establishes normal lab traffic
    baseline_flows = [
        (1.0, "ws-01", "file-srv", 445, 6, 12000, 48000, 42, 420),
        (2.5, "ws-02", "file-srv", 445, 6, 9500, 32000, 36, 380),
        (4.0, "ws-04", "file-srv", 445, 6, 14000, 51000, 48, 490),
        (5.5, "ws-05", "file-srv", 445, 6, 8200, 29000, 30, 310),
        (7.0, "ws-06", "file-srv", 445, 6, 11000, 41000, 40, 350),
        (8.5, "ws-01", "web-srv", 443, 6, 4200, 24000, 28, 220),
        (10.0, "ws-02", "web-srv", 443, 6, 3800, 19000, 24, 190),
        (11.5, "ws-06", "web-srv", 443, 6, 5100, 26000, 31, 250),
        (13.0, "ws-03", "dns-srv", 53, 17, 180, 420, 4, 25),
        (14.0, "gateway", "dns-srv", 53, 17, 210, 510, 4, 28),
        (15.0, "web-srv", "auth-srv", 389, 6, 1400, 2600, 12, 85),
        (16.0, "ws-04", "printer-01", 9100, 6, 92000, 1200, 74, 910),
        (17.0, "ws-05", "printer-01", 9100, 6, 64000, 980, 52, 740),
        (18.0, "student-db", "backup-srv", 873, 6, 12_000_000, 45000, 9200, 2400),
    ]
    for t, src, dst, port, proto, bout, bin_, pkts, dur in baseline_flows:
        events.append(
            Flow(
                flow_id=next_fid(),
                sim_time_sec=t,
                phase="baseline",
                src_host=src,
                dst_host=dst,
                dst_port=port,
                protocol=proto,
                bytes_out=bout,
                bytes_in=bin_,
                packets=pkts,
                duration_ms=dur,
                data_origin="scripted",
                features={},
            )
        )
    events.append(
        AuthEvent(
            event_id=next_aid(),
            sim_time_sec=6.0,
            phase="baseline",
            src_host="ws-01",
            dst_host="file-srv",
            service="smb",
            username="student01",
            auth_result="success",
            data_origin="scripted",
        )
    )

    # 2. STAGE 1 — PORT SCAN (T1046): gateway -> ws-03 (22.0 -> 26.0s)
    heldout_feats = _load_heldout_portscan_features()
    scan_ports = [21, 22, 23, 80, 139, 443, 445, 3389]
    for i, port in enumerate(scan_ports):
        feat = heldout_feats[i] if i < len(heldout_feats) else {}
        origin = "dataset_heldout" if feat else "scripted"
        events.append(
            Flow(
                flow_id=next_fid(),
                sim_time_sec=round(22.0 + i * 0.5, 2),
                phase="attack",
                src_host="gateway",
                dst_host="ws-03",
                dst_port=port,
                protocol=6,
                bytes_out=60,
                bytes_in=40,
                packets=2,
                duration_ms=5,
                data_origin=origin,  # type: ignore[arg-type]
                features=feat,
            )
        )

    # 3. STAGE 2 — SSH BRUTE FORCE (T1110.001): AuthEvents gateway -> ws-03 (30.0 -> 37.0s)
    for i in range(5):
        events.append(
            AuthEvent(
                event_id=next_aid(),
                sim_time_sec=round(30.0 + i * 1.2, 2),
                phase="attack",
                src_host="gateway",
                dst_host="ws-03",
                service="ssh",
                username="lab_admin",
                auth_result="failure",
                data_origin="scripted",
            )
        )
    events.append(
        AuthEvent(
            event_id=next_aid(),
            sim_time_sec=37.0,
            phase="attack",
            src_host="gateway",
            dst_host="ws-03",
            service="ssh",
            username="lab_admin",
            auth_result="success",
            data_origin="scripted",
        )
    )

    # 4. HARMLESS NIGHTLY BACKUP BURST (43.0s) — must stay OUT of incident.stages!
    events.append(
        Flow(
            flow_id=next_fid(),
            sim_time_sec=43.0,
            phase="benign_burst",
            src_host="backup-srv",
            dst_host="gateway",
            dst_port=443,
            protocol=6,
            bytes_out=85_000_000,
            bytes_in=120_000,
            packets=61_000,
            duration_ms=14_200,
            data_origin="scripted",
            features={},
        )
    )

    # 5. STAGE 3 — LATERAL MOVEMENT (T1021.002): first-time internal SMB ws-03 -> file-srv (50.0s)
    events.append(
        Flow(
            flow_id=next_fid(),
            sim_time_sec=50.0,
            phase="attack",
            src_host="ws-03",
            dst_host="file-srv",
            dst_port=445,
            protocol=6,
            bytes_out=18_500,
            bytes_in=94_000,
            packets=112,
            duration_ms=640,
            data_origin="scripted",
            features={},
        )
    )

    # 6. STAGE 4 — DATABASE ATTEMPT: first-time connection file-srv -> student-db:5432 (59.0s)
    events.append(
        Flow(
            flow_id=next_fid(),
            sim_time_sec=59.0,
            phase="attack",
            src_host="file-srv",
            dst_host="student-db",
            dst_port=5432,
            protocol=6,
            bytes_out=4_800,
            bytes_in=2_100,
            packets=22,
            duration_ms=280,
            data_origin="scripted",
            features={},
        )
    )

    # 7. STAGE 5 — DATA EXFILTRATION (T1048): large outbound transfer file-srv -> gateway (68.0s)
    events.append(
        Flow(
            flow_id=next_fid(),
            sim_time_sec=68.0,
            phase="attack",
            src_host="file-srv",
            dst_host="gateway",
            dst_port=443,
            protocol=6,
            bytes_out=120_000_000,
            bytes_in=85_000,
            packets=86_000,
            duration_ms=19_500,
            data_origin="scripted",
            features={},
        )
    )

    events.sort(key=lambda e: (e.sim_time_sec, e.flow_id if isinstance(e, Flow) else e.event_id))
    return events
