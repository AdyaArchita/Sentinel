"""FastAPI application + WebSocket replay engine for Sentinel."""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Literal

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pathlib import Path
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .config import ENABLE_ML, EVAL_REPORT_PATH, REPLAY_SPEED, REPLAY_TICK_SEC
from .db import Database
from .detection.ml_model import MLDetector
from .detection.rules import RuleEngine
from .incident import build_incident, group_alerts
from .models import Alert, AuthEvent, ContainmentTarget, Flow, SnapshotResponse
from .replay import build_scenario
from .report import render_markdown_report
from .summary import generate_summary
from .topology import Topology

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel")

app = FastAPI(title="Sentinel API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class EngineState:
    def __init__(self) -> None:
        self.topo = Topology.load()
        self.db = Database()
        self.rules = RuleEngine()
        self.ml = MLDetector()
        self.scenario = build_scenario()
        self.replay_status: Literal["idle", "running", "paused", "completed"] = "idle"
        self.cursor = 0
        self.sim_time_sec = 0.0
        self.phase = "idle"
        self.alerts: list[Alert] = []
        self.recent_flows: list[Flow] = []
        self.recent_auth: list[AuthEvent] = []
        self.applied_actions: list[ContainmentTarget] = []
        self.action_history: list[list[ContainmentTarget]] = []
        self.summary_text: str | None = None
        self.clients: set[WebSocket] = set()
        self._task: asyncio.Task | None = None
        self.incident = build_incident(self.topo, self.alerts, self.applied_actions, self.summary_text)

    def reset(self) -> None:
        self.replay_status = "idle"
        self.cursor = 0
        self.sim_time_sec = 0.0
        self.phase = "idle"
        self.alerts = []
        self.recent_flows = []
        self.recent_auth = []
        self.applied_actions = []
        self.action_history = []
        self.summary_text = None
        self.rules.reset()
        self.ml.reset()
        self.db.reset()
        self.scenario = build_scenario()
        self._recompute()

    def _recompute(self) -> None:
        self.incident = build_incident(self.topo, self.alerts, self.applied_actions, self.summary_text)
        self.db.save_incident_snapshot(self.incident.incident_id, self.incident.model_dump_json())

    def step_one(self) -> bool:
        if self.cursor >= len(self.scenario):
            self.replay_status = "completed"
            return False
        evt = self.scenario[self.cursor]
        self.cursor += 1
        self.sim_time_sec = evt.sim_time_sec
        self.phase = evt.phase
        new_alerts: list[Alert] = []

        if isinstance(evt, Flow):
            self.recent_flows = (self.recent_flows + [evt])[-40:]
            if not self.topo.is_flow_blocked(evt.src_host, evt.dst_host, evt.dst_port, self.applied_actions):
                ml_alert = self.ml.predict_flow(evt)
                if ml_alert:
                    new_alerts.append(ml_alert)
                new_alerts.extend(self.rules.process_flow(evt))
        else:
            self.recent_auth = (self.recent_auth + [evt])[-25:]
            if not self.topo.is_auth_blocked(evt.src_host, evt.dst_host, evt.username, self.applied_actions):
                new_alerts.extend(self.rules.process_auth(evt))

        for a in new_alerts:
            self.alerts.append(a)
            self.db.save_alert(a)

        self._recompute()
        if self.cursor >= len(self.scenario):
            self.replay_status = "completed"
        return True

    def snapshot(self) -> SnapshotResponse:
        return SnapshotResponse(
            replay_status=self.replay_status,
            sim_time_sec=self.sim_time_sec,
            phase=self.phase,
            ml_enabled=ENABLE_ML,
            ml_model_loaded=self.ml.loaded,
            hosts=self.topo.hosts,
            base_edges=self.topo.raw_edges,
            incident=self.incident,
            alerts=self.alerts,
            grouped_alerts=group_alerts(self.alerts),
            recent_flows=self.recent_flows,
            recent_auth=self.recent_auth,
        )

    async def broadcast(self) -> None:
        if not self.clients:
            return
        payload = self.snapshot().model_dump_json()
        dead: list[WebSocket] = []
        for ws in list(self.clients):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    async def run_loop(self) -> None:
        while self.replay_status == "running":
            advanced = self.step_one()
            await self.broadcast()
            if not advanced or self.replay_status != "running":
                break
            await asyncio.sleep(REPLAY_TICK_SEC / max(0.5, REPLAY_SPEED))


state = EngineState()


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "ml_enabled": ENABLE_ML,
        "ml_model_loaded": state.ml.loaded,
        "hosts": len(state.topo.hosts),
    }


@app.get("/api/snapshot", response_model=SnapshotResponse)
def get_snapshot() -> SnapshotResponse:
    return state.snapshot()


@app.get("/api/eval")
def get_eval_report() -> dict:
    if not EVAL_REPORT_PATH.exists():
        return {"available": False, "message": "Model evaluation report not generated yet."}
    with EVAL_REPORT_PATH.open("r", encoding="utf-8") as fh:
        return {"available": True, **json.load(fh)}


@app.post("/api/replay/start")
async def replay_start() -> SnapshotResponse:
    if state.replay_status == "completed":
        state.reset()
    state.replay_status = "running"
    if state._task is None or state._task.done():
        state._task = asyncio.create_task(state.run_loop())
    await state.broadcast()
    return state.snapshot()


@app.post("/api/replay/pause")
async def replay_pause() -> SnapshotResponse:
    if state.replay_status == "running":
        state.replay_status = "paused"
    await state.broadcast()
    return state.snapshot()


@app.post("/api/replay/reset")
async def replay_reset() -> SnapshotResponse:
    state.replay_status = "idle"
    if state._task and not state._task.done():
        state._task.cancel()
        try:
            await state._task
        except (asyncio.CancelledError, Exception):
            pass
    state.reset()
    await state.broadcast()
    return state.snapshot()


@app.post("/api/alerts/{alert_id}/dismiss")
async def dismiss_alert(alert_id: str) -> SnapshotResponse:
    target = next((a for a in state.alerts if a.alert_id == alert_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    target.status = "false_positive"
    state.db.save_alert(target)
    state.db.log_decision("dismiss_false_positive", {"alert_id": alert_id})
    state._recompute()
    await state.broadcast()
    return state.snapshot()


@app.post("/api/containment/{option_id}/approve")
async def approve_containment(option_id: str) -> SnapshotResponse:
    opt = next((o for o in state.incident.containment_options if o.option_id == option_id), None)
    if opt is None:
        raise HTTPException(status_code=404, detail=f"Option {option_id} not found")
    if opt.applied:
        return state.snapshot()
    state.action_history.append(list(state.applied_actions))
    state.applied_actions.extend(opt.targets)
    state.summary_text = None
    state.db.log_decision(
        "approve_containment",
        {"option_id": option_id, "label": opt.label, "targets": [t.model_dump() for t in opt.targets]},
    )
    state._recompute()
    await state.broadcast()
    return state.snapshot()


@app.post("/api/containment/undo")
async def undo_containment() -> SnapshotResponse:
    if not state.action_history:
        return state.snapshot()
    state.applied_actions = state.action_history.pop()
    state.summary_text = None
    state.db.log_decision("undo_containment", {"remaining_actions": len(state.applied_actions)})
    state._recompute()
    await state.broadcast()
    return state.snapshot()


@app.post("/api/summary")
async def create_summary() -> dict:
    text, source = generate_summary(state.incident, state.alerts)
    state.summary_text = text
    state._recompute()
    await state.broadcast()
    return {"summary": text, "source": source}


@app.get("/api/report.md", response_class=PlainTextResponse)
def download_report_md() -> PlainTextResponse:
    md = render_markdown_report(state.incident, state.alerts, state.topo)
    return PlainTextResponse(
        content=md,
        headers={"Content-Disposition": 'attachment; filename="sentinel-incident-report.md"'},
    )


@app.get("/api/report.json")
def download_report_json() -> dict:
    return {
        "incident": state.incident.model_dump(),
        "alerts": [a.model_dump() for a in state.alerts],
        "decisions": state.db.get_decisions(),
    }


@app.websocket("/ws/replay")
async def ws_replay(ws: WebSocket) -> None:
    await ws.accept()
    state.clients.add(ws)
    try:
        await ws.send_text(state.snapshot().model_dump_json())
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_text('{"type":"pong"}')
    except WebSocketDisconnect:
        state.clients.discard(ws)
    except Exception:
        state.clients.discard(ws)


# Serve built React frontend (production / Render single-service deploy) when frontend/dist exists.
_FRONTEND_DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if _FRONTEND_DIST.is_dir():
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str) -> FileResponse:
        candidate = (_FRONTEND_DIST / full_path).resolve()
        if full_path and candidate.is_file() and candidate.is_relative_to(_FRONTEND_DIST.resolve()):
            return FileResponse(candidate)
        return FileResponse(_FRONTEND_DIST / "index.html")
