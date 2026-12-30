"""Low-and-slow cases that the first version of the rules missed, plus benign look-alikes."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.app.detection.rules import RuleEngine
from backend.app.models import AuthEvent, Flow


def flow(i, t, src="file-srv", dst="gateway", port=443, size=1000, phase="attack") -> Flow:
    return Flow(
        flow_id=f"f-{i}", sim_time_sec=t, phase=phase, src_host=src, dst_host=dst, dst_port=port,
        protocol=6, bytes_out=size, bytes_in=1, packets=2, duration_ms=1, data_origin="scripted",
    )


def auth(i, t, result, user="lab_admin") -> AuthEvent:
    return AuthEvent(
        event_id=f"a-{i}", sim_time_sec=t, phase="attack", src_host="gateway", dst_host="ws-03",
        service="ssh", username=user, auth_result=result,
    )


def run(flows=(), auths=()):
    engine = RuleEngine()
    out = []
    for f in flows:
        out += engine.process_flow(f)
    for a in auths:
        out += engine.process_auth(a)
    return out


def detectors(alerts):
    return [a.detector for a in alerts]


def test_split_uploads_are_totalled() -> None:
    alerts = run([flow(i, i * 2, size=40_000_000) for i in range(3)])
    assert detectors(alerts) == ["unusual_outbound_volume"]
    assert alerts[0].raw_evidence["transfer_count"] == 2


def test_uploads_far_apart_are_not_totalled() -> None:
    assert run([flow(i, i * 700, size=40_000_000) for i in range(3)]) == []


def test_backup_host_volume_jump_alerts_again_as_critical() -> None:
    alerts = run([flow(0, 0, "backup-srv", size=85_000_000), flow(1, 60, "backup-srv", size=900_000_000)])
    assert [a.severity for a in alerts] == ["medium", "critical"]


def test_slow_port_scan() -> None:
    ports = [21, 22, 23, 80, 139, 443, 445, 3389]
    alerts = run([flow(i, i * 6, "gateway", "ws-03", p) for i, p in enumerate(ports)])
    assert detectors(alerts) == ["scan_fan_out"]


def test_slow_window_ignores_baseline_connections() -> None:
    ports = [21, 22, 23, 80, 139, 443]
    known = [flow(f"b{p}", 0, "ws-01", "web-srv", p, phase="baseline") for p in ports]
    later = [flow(i, 20 + i * 6, "ws-01", "web-srv", p) for i, p in enumerate(ports)]
    assert run(known + later) == []


def test_slow_brute_force_then_success() -> None:
    events = [auth(i, i * 6, "failure") for i in range(8)] + [auth(9, 48, "success")]
    assert detectors(run(auths=events)) == ["repeated_logins", "repeated_logins_success"]


def test_password_spray_then_success() -> None:
    events = [auth(i, i, "failure", f"user{i}") for i in range(5)] + [auth(9, 9, "success", "user2")]
    alerts = run(auths=events)
    assert detectors(alerts) == ["repeated_logins", "repeated_logins_success"]
    assert alerts[0].mitre_id == "T1110.003"


def test_a_few_typos_do_not_alert() -> None:
    events = [auth(i, i * 20, "failure") for i in range(3)] + [auth(9, 70, "success")]
    assert run(auths=events) == []


def test_old_failures_do_not_make_a_later_login_a_breach() -> None:
    events = [auth(i, i, "failure") for i in range(5)] + [auth(9, 3600, "success")]
    assert detectors(run(auths=events)) == ["repeated_logins"]


def test_second_attack_an_hour_later_alerts_again() -> None:
    events = [auth(i, i, "failure") for i in range(4)] + [auth(i + 10, 3600 + i, "failure") for i in range(4)]
    assert detectors(run(auths=events)) == ["repeated_logins", "repeated_logins"]
