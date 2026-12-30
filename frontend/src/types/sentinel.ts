export type DataOrigin = 'dataset_heldout' | 'scripted';
export type AlertLayer = 'ml' | 'rule';
export type AlertStatus = 'active' | 'false_positive';
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type EdgeKind = 'observed_attack' | 'possible_next_step';
export type ActionType = 'isolate_host' | 'block_connection' | 'lock_account' | 'combination';

export interface HostNode {
  id: string;
  label: string;
  role: string;
  ip: string;
  asset_value: number;
  zone: string;
}

export interface BaseEdge {
  src: string;
  dst: string;
  port: number;
  protocol: number;
  label: string;
  requires_account: string | null;
}

export interface ShapFeature {
  feature: string;
  value: number;
  impact: number;
  plain_english: string;
}

export interface Alert {
  alert_id: string;
  event_ids: string[];
  sim_time_sec: number;
  layer: AlertLayer;
  detector: string;
  severity: Severity;
  confidence: number | null;
  title: string;
  src_host: string;
  dst_host: string;
  username: string | null;
  mitre_id: string | null;
  mitre_name: string | null;
  data_origin: DataOrigin;
  explanation: string;
  shap_features: ShapFeature[];
  raw_evidence: Record<string, unknown>;
  status: AlertStatus;
}

export interface IncidentStage {
  stage_order: number;
  mitre_id: string | null;
  label: string;
  alert_ids: string[];
  src_host: string;
  dst_host: string;
  sim_time_sec: number;
  data_origin: DataOrigin;
}

export interface GraphEdge {
  edge_id: string;
  src: string;
  dst: string;
  kind: EdgeKind;
  mitre_id: string | null;
  alert_ids: string[];
  port?: number | null;
  requires_account?: string | null;
}

export interface BrokenService {
  service: string;
  host: string;
  criticality: number;
}

export interface ContainmentTarget {
  action_type: 'isolate_host' | 'block_connection' | 'lock_account';
  host?: string | null;
  src?: string | null;
  dst?: string | null;
  port?: number | null;
  username?: string | null;
}

export interface ContainmentOption {
  option_id: string;
  label: string;
  action_type: ActionType;
  targets: ContainmentTarget[];
  is_combination: boolean;
  crown_jewel_reachable_after: boolean;
  protects_db: boolean;
  stops_exfiltration: boolean;
  cuts_inbound: boolean;
  assets_still_reachable: number;
  reachable_host_ids: string[];
  total_assets: number;
  broken_services: BrokenService[];
  disruption_score: number;
  risk_removed_pct: number;
  recommended: boolean;
  recommendation_reason: string;
  applied: boolean;
}

export interface Incident {
  incident_id: string;
  title: string;
  status: 'monitoring' | 'open' | 'contained';
  crown_jewel: string;
  compromised_hosts: string[];
  hops_to_crown_jewel: number | null;
  crown_jewel_reachable: boolean;
  status_sentence: string;
  active_alert_ids: string[];
  dismissed_alert_ids: string[];
  standalone_alert_ids: string[];
  stages: IncidentStage[];
  graph_edges: GraphEdge[];
  containment_options: ContainmentOption[];
  applied_actions: ContainmentTarget[];
  summary: string | null;
}

export interface AlertGroup {
  group_key: string;
  src_host: string;
  detector: string;
  layer: AlertLayer;
  mitre_id: string | null;
  title: string;
  count: number;
  first_seen_sec: number;
  last_seen_sec: number;
  alert_ids: string[];
  status: AlertStatus;
}

export interface SnapshotResponse {
  replay_status: 'idle' | 'running' | 'paused' | 'completed';
  sim_time_sec: number;
  phase: string;
  ml_enabled: boolean;
  ml_model_loaded: boolean;
  hosts: HostNode[];
  base_edges: BaseEdge[];
  incident: Incident;
  alerts: Alert[];
  grouped_alerts: AlertGroup[];
}
