"""Pydantic contracts for Sentinel matching contracts/schemas.json."""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field

DataOrigin = Literal["dataset_heldout", "scripted"]
Phase = Literal["baseline", "benign_burst", "attack"]
AlertLayer = Literal["ml", "rule"]
AlertStatus = Literal["active", "false_positive"]
Severity = Literal["low", "medium", "high", "critical"]
EdgeKind = Literal["observed_attack", "possible_next_step"]
ActionType = Literal["isolate_host", "block_connection", "lock_account", "combination"]


class Flow(BaseModel):
    """Network flow record. Strictly excludes label_hint, auth_result, and username."""

    flow_id: str
    sim_time_sec: float
    phase: Phase
    src_host: str
    dst_host: str
    dst_port: int
    protocol: int
    bytes_out: int
    bytes_in: int
    packets: int
    duration_ms: int
    data_origin: DataOrigin
    features: dict[str, float] = Field(default_factory=dict)


class AuthEvent(BaseModel):
    """Authentication log record, separate from network flows."""

    event_id: str
    sim_time_sec: float
    phase: Phase
    src_host: str
    dst_host: str
    service: str
    username: str
    auth_result: Literal["success", "failure"]
    data_origin: DataOrigin = "scripted"


class ShapFeature(BaseModel):
    feature: str
    value: float
    impact: float
    plain_english: str


class Alert(BaseModel):
    """Detection alert. confidence MUST be None for layer == 'rule'."""

    alert_id: str
    event_ids: list[str]
    sim_time_sec: float
    layer: AlertLayer
    detector: str
    severity: Severity
    confidence: Optional[float] = None
    title: str
    src_host: str
    dst_host: str
    username: Optional[str] = None
    mitre_id: Optional[str] = None
    mitre_name: Optional[str] = None
    data_origin: DataOrigin
    explanation: str
    shap_features: list[ShapFeature] = Field(default_factory=list)
    raw_evidence: dict[str, Any] = Field(default_factory=dict)
    status: AlertStatus = "active"


class IncidentStage(BaseModel):
    stage_order: int
    mitre_id: Optional[str]
    label: str
    alert_ids: list[str]
    src_host: str
    dst_host: str
    sim_time_sec: float
    data_origin: DataOrigin


class GraphEdge(BaseModel):
    edge_id: str
    src: str
    dst: str
    kind: EdgeKind
    mitre_id: Optional[str] = None
    alert_ids: list[str] = Field(default_factory=list)
    port: Optional[int] = None
    requires_account: Optional[str] = None


class BrokenService(BaseModel):
    service: str
    host: str
    criticality: int


class ContainmentTarget(BaseModel):
    action_type: Literal["isolate_host", "block_connection", "lock_account"]
    host: Optional[str] = None
    src: Optional[str] = None
    dst: Optional[str] = None
    port: Optional[int] = None
    username: Optional[str] = None


class ContainmentOption(BaseModel):
    option_id: str
    label: str
    action_type: ActionType
    targets: list[ContainmentTarget]
    is_combination: bool
    crown_jewel_reachable_after: bool
    protects_db: bool = True
    stops_exfiltration: bool = True
    cuts_inbound: bool = True
    assets_still_reachable: int
    reachable_host_ids: list[str] = Field(default_factory=list)
    total_assets: int
    broken_services: list[BrokenService]
    disruption_score: float
    risk_removed_pct: float
    recommended: bool
    recommendation_reason: str
    applied: bool = False


class Incident(BaseModel):
    incident_id: str
    title: str
    status: Literal["monitoring", "open", "contained"]
    crown_jewel: str
    compromised_hosts: list[str]
    hops_to_crown_jewel: Optional[int]
    crown_jewel_reachable: bool
    status_sentence: str
    active_alert_ids: list[str]
    dismissed_alert_ids: list[str]
    standalone_alert_ids: list[str]
    stages: list[IncidentStage]
    graph_edges: list[GraphEdge]
    containment_options: list[ContainmentOption]
    applied_actions: list[ContainmentTarget]
    summary: Optional[str] = None


class HostNode(BaseModel):
    id: str
    label: str
    role: str
    ip: str
    asset_value: int
    zone: str


class AlertGroup(BaseModel):
    """Repeated alerts grouped by (src_host, detector) while preserving raw alerts."""

    group_key: str
    src_host: str
    detector: str
    layer: AlertLayer
    mitre_id: Optional[str] = None
    title: str
    count: int
    first_seen_sec: float
    last_seen_sec: float
    alert_ids: list[str]
    status: AlertStatus


class SnapshotResponse(BaseModel):
    replay_status: Literal["idle", "running", "paused", "completed"]
    sim_time_sec: float
    phase: str
    ml_enabled: bool
    ml_model_loaded: bool
    hosts: list[HostNode]
    base_edges: list[dict[str, Any]]
    incident: Incident
    alerts: list[Alert]
    grouped_alerts: list[AlertGroup] = Field(default_factory=list)
    recent_flows: list[Flow]
    recent_auth: list[AuthEvent]
