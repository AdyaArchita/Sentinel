"""SQLite persistence for alerts, incidents, dismissals, and containment decisions."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .config import DB_PATH
from .models import Alert, ContainmentTarget


class Database:
    def __init__(self, path: Path = DB_PATH) -> None:
        self.path = path
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    incident_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def reset(self) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM alerts")
            self.conn.execute("DELETE FROM decisions")
            self.conn.execute("DELETE FROM snapshots")

    def save_alert(self, alert: Alert) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO alerts (alert_id, status, payload) VALUES (?, ?, ?)",
                (alert.alert_id, alert.status, alert.model_dump_json()),
            )

    def log_decision(self, kind: str, payload: dict[str, Any]) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO decisions (kind, payload) VALUES (?, ?)",
                (kind, json.dumps(payload)),
            )

    def save_incident_snapshot(self, incident_id: str, payload: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO snapshots (incident_id, payload) VALUES (?, ?)",
                (incident_id, payload),
            )

    def get_decisions(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT kind, payload, created_at FROM decisions ORDER BY id").fetchall()
        return [{"kind": r["kind"], "payload": json.loads(r["payload"]), "created_at": r["created_at"]} for r in rows]

    def close(self) -> None:
        self.conn.close()
