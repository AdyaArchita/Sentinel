import { useEffect, useRef, useState } from 'react';
import cytoscape, { type Core } from 'cytoscape';
import { Eye, EyeOff } from 'lucide-react';
import type { ContainmentOption, GraphEdge, SnapshotResponse } from '../types/sentinel';

interface NetworkGraphProps {
  snapshot: SnapshotResponse | null;
  previewOption: ContainmentOption | null;
}

const FIXED_POSITIONS: Record<string, { x: number; y: number }> = {
  gateway: { x: 40, y: 185 },
  'ws-01': { x: 185, y: 55 },
  'web-srv': { x: 350, y: 55 },
  'ws-02': { x: 520, y: 55 },
  'ws-06': { x: 690, y: 55 },
  'auth-srv': { x: 855, y: 80 },
  'ws-03': { x: 265, y: 185 },
  'file-srv': { x: 530, y: 185 },
  'admin-pc': { x: 725, y: 118 },
  'student-db': { x: 920, y: 185 },
  'dns-srv': { x: 295, y: 265 },
  'ws-04': { x: 455, y: 265 },
  'backup-srv': { x: 700, y: 270 },
  'ws-05': { x: 345, y: 315 },
  'printer-01': { x: 550, y: 315 },
};

const NODE_FONT_SIZE = 13;
const EDGE_FONT_SIZE = 12;
const FIT_PADDING = 28;

function edgeMatchesOption(
  src: string,
  dst: string,
  port: number | null | undefined,
  requiresAccount: string | null | undefined,
  opt: ContainmentOption | null,
): boolean {
  if (!opt) return false;
  return opt.targets.some((t) => {
    if (t.action_type === 'isolate_host') return t.host === src || t.host === dst;
    if (t.action_type === 'block_connection') {
      return t.src === src && t.dst === dst && (t.port == null || port == null || t.port === port);
    }
    if (t.action_type === 'lock_account') {
      return Boolean(t.username && requiresAccount && t.username === requiresAccount);
    }
    return false;
  });
}

function rankPredictedEdges(edges: GraphEdge[], snapshot: SnapshotResponse): GraphEdge[] {
  const hostVal = new Map(snapshot.hosts.map((h) => [h.id, h.asset_value]));
  const crown = snapshot.incident.crown_jewel;
  return [...edges].sort((a, b) => {
    const aCrown = a.dst === crown ? 1 : 0;
    const bCrown = b.dst === crown ? 1 : 0;
    if (aCrown !== bCrown) return bCrown - aCrown;
    const aGw = a.dst === 'gateway' ? 1 : 0;
    const bGw = b.dst === 'gateway' ? 1 : 0;
    if (aGw !== bGw) return bGw - aGw;
    return (hostVal.get(b.dst) ?? 0) - (hostVal.get(a.dst) ?? 0);
  });
}

export function NetworkGraph({ snapshot, previewOption }: NetworkGraphProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [showAllPaths, setShowAllPaths] = useState(false);

  const totalPredicted =
    snapshot?.incident.graph_edges.filter((e) => e.kind === 'possible_next_step').length ?? 0;

  useEffect(() => {
    if (!containerRef.current || cyRef.current) return;
    cyRef.current = cytoscape({
      container: containerRef.current,
      layout: { name: 'preset' },
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            color: '#171717',
            'font-size': NODE_FONT_SIZE,
            'font-weight': 600,
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'text-background-color': '#fafafa',
            'text-background-opacity': 0.94,
            'text-background-padding': '2px',
            'text-background-shape': 'roundrectangle',
            'background-color': '#ffffff',
            'border-width': 2,
            'border-color': '#737373',
            width: 34,
            height: 34,
            'z-index': 4,
          },
        },
        {
          selector: 'node[role = "crown_jewel"]',
          style: {
            shape: 'hexagon',
            'background-color': '#fef3c7',
            'border-color': '#b45309',
            'border-width': 3,
            width: 44,
            height: 44,
            color: '#78350f',
          },
        },
        {
          selector: 'node[role = "gateway"]',
          style: {
            shape: 'diamond',
            'background-color': '#ffffff',
            'border-color': '#525252',
            width: 38,
            height: 38,
          },
        },
        {
          selector: 'node[role = "server"]',
          style: {
            shape: 'round-rectangle',
            width: 36,
            height: 30,
          },
        },
        {
          selector: 'node[compromised = "true"]',
          style: {
            'background-color': '#fee2e2',
            'border-color': '#dc2626',
            'border-width': 3.5,
            color: '#991b1b',
          },
        },
        {
          selector: 'node[isolated = "true"]',
          style: {
            'background-color': '#e2e8f0',
            'border-color': '#475569',
            'border-style': 'dashed',
            'border-width': 3.5,
            color: '#334155',
          },
        },
        {
          selector: 'edge[kind = "base"]',
          style: {
            width: 1.2,
            'line-color': '#d4d4d4',
            'target-arrow-color': '#d4d4d4',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 0.65,
            'curve-style': 'bezier',
            opacity: 0.7,
            'z-index': 1,
          },
        },
        {
          selector: 'edge[kind = "observed_attack"]',
          style: {
            width: 3.5,
            'line-style': 'solid',
            'line-color': '#dc2626',
            'target-arrow-color': '#dc2626',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 1.0,
            'curve-style': 'bezier',
            label: 'data(label)',
            color: '#991b1b',
            'font-size': EDGE_FONT_SIZE,
            'font-weight': 700,
            'text-margin-y': -16,
            'text-background-color': '#fafafa',
            'text-background-opacity': 0.96,
            'text-background-padding': '3px',
            'text-border-width': 1,
            'text-border-color': '#dc2626',
            'text-border-opacity': 0.55,
            'z-index': 10,
          },
        },
        {
          selector: 'edge[source = "file-srv"][target = "gateway"]',
          style: {
            'curve-style': 'unbundled-bezier',
            'control-point-distances': [85],
            'control-point-weights': [0.5],
            'text-margin-y': 14,
          },
        },
        {
          selector: 'edge[source = "file-srv"][target = "student-db"]',
          style: {
            'text-margin-y': 18,
          },
        },
        {
          selector: 'edge[source = "ws-03"][target = "file-srv"]',
          style: {
            'text-margin-y': 18,
          },
        },
        {
          selector: 'edge[source = "ws-05"][target = "file-srv"]',
          style: {
            'text-margin-y': -22,
            'text-margin-x': -22,
          },
        },
        {
          selector: 'edge[kind = "possible_next_step"]',
          style: {
            width: 2.2,
            'line-style': 'dashed',
            'line-dash-pattern': [7, 5],
            'line-color': '#b45309',
            'target-arrow-color': '#b45309',
            'target-arrow-shape': 'vee',
            'arrow-scale': 0.85,
            'curve-style': 'bezier',
            opacity: 0.88,
            'z-index': 2,
          },
        },
        {
          selector: 'edge[preview_cut = "true"]',
          style: {
            width: 4.5,
            'line-style': 'dashed',
            'line-dash-pattern': [4, 4],
            'line-color': '#2563eb',
            'target-arrow-color': '#2563eb',
            'z-index': 15,
            opacity: 1,
          },
        },
        {
          selector: 'edge[blocked = "true"]',
          style: {
            width: 2.2,
            'line-style': 'dashed',
            'line-dash-pattern': [4, 4],
            'line-color': '#64748b',
            'target-arrow-shape': 'none',
            opacity: 0.8,
            label: 'data(label)',
            color: '#475569',
            'font-size': 10,
            'font-weight': 600,
            'text-background-color': '#fafafa',
            'text-background-opacity': 0.94,
            'text-background-padding': '2px',
            'z-index': 6,
          },
        },
        {
          selector: 'edge[kind = "observed_attack"][blocked = "true"]',
          style: {
            width: 2.5,
            'line-style': 'dashed',
            'line-dash-pattern': [5, 4],
            'line-color': '#64748b',
            'target-arrow-color': '#64748b',
            'target-arrow-shape': 'none',
            color: '#475569',
            'text-border-color': '#64748b',
            opacity: 0.85,
            'z-index': 8,
          },
        },
      ],
      userZoomingEnabled: true,
      userPanningEnabled: true,
      boxSelectionEnabled: false,
    });
    return () => {
      cyRef.current?.destroy();
      cyRef.current = null;
    };
  }, []);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || !snapshot) return;

    const compSet = new Set(snapshot.incident.compromised_hosts);
    const isolated = new Set<string>();
    const blockedEdges = new Set<string>();
    const lockedAccounts = new Set<string>();

    for (const act of snapshot.incident.applied_actions) {
      if (act.action_type === 'isolate_host' && act.host) isolated.add(act.host);
      if (act.action_type === 'block_connection' && act.src && act.dst) {
        blockedEdges.add(`${act.src}->${act.dst}`);
      }
      if (act.action_type === 'lock_account' && act.username) lockedAccounts.add(act.username);
    }

    const obsEdges = snapshot.incident.graph_edges.filter((e) => e.kind === 'observed_attack');
    const predAll = rankPredictedEdges(
      snapshot.incident.graph_edges.filter((e) => e.kind === 'possible_next_step'),
      snapshot,
    );
    const predVisible = showAllPaths ? predAll : predAll.slice(0, 3);

    const overlayKeys = new Set<string>();
    const elements: cytoscape.ElementDefinition[] = [];

    for (const h of snapshot.hosts) {
      const isIsolated = isolated.has(h.id);
      const tags: string[] = [];
      if (compSet.has(h.id)) tags.push('[!]');
      if (isIsolated) tags.push('[isolated]');
      if (h.role === 'crown_jewel') tags.push('★');
      elements.push({
        group: 'nodes',
        data: {
          id: h.id,
          label: `${h.id}${tags.length > 0 ? ' ' + tags.join(' ') : ''}`,
          role: h.role,
          compromised: compSet.has(h.id) ? 'true' : 'false',
          isolated: isIsolated ? 'true' : 'false',
        },
        position: FIXED_POSITIONS[h.id] ?? { x: 400, y: 240 },
      });
    }

    for (const e of [...obsEdges, ...predVisible]) {
      const k = `${e.src}->${e.dst}`;
      overlayKeys.add(k);
      const isBlocked =
        isolated.has(e.src) ||
        isolated.has(e.dst) ||
        blockedEdges.has(k) ||
        Boolean(e.requires_account && lockedAccounts.has(e.requires_account));
      const isCutPreview =
        !isBlocked && edgeMatchesOption(e.src, e.dst, e.port, e.requires_account, previewOption);
      const edgeLabel =
        e.kind === 'observed_attack'
          ? e.mitre_id
            ? isBlocked
              ? `${e.mitre_id} (blocked)`
              : e.mitre_id
            : isBlocked
              ? 'blocked'
              : ''
          : isBlocked
            ? 'blocked'
            : '';
      elements.push({
        group: 'edges',
        data: {
          id: e.edge_id,
          source: e.src,
          target: e.dst,
          kind: e.kind,
          label: edgeLabel,
          blocked: isBlocked ? 'true' : 'false',
          preview_cut: isCutPreview ? 'true' : 'false',
        },
      });
    }

    for (const be of snapshot.base_edges) {
      const k = `${be.src}->${be.dst}`;
      if (overlayKeys.has(k)) continue;
      const isBlocked =
        isolated.has(be.src) ||
        isolated.has(be.dst) ||
        blockedEdges.has(k) ||
        (be.requires_account !== null && lockedAccounts.has(be.requires_account));
      const isCutPreview =
        !isBlocked && edgeMatchesOption(be.src, be.dst, be.port, be.requires_account, previewOption);
      elements.push({
        group: 'edges',
        data: {
          id: `base-${k}-${be.port}`,
          source: be.src,
          target: be.dst,
          kind: 'base',
          label: isBlocked ? 'blocked' : '',
          blocked: isBlocked ? 'true' : 'false',
          preview_cut: isCutPreview ? 'true' : 'false',
        },
      });
    }

    const first = cy.elements().length === 0;
    cy.elements().remove();
    cy.add(elements);
    if (first) cy.fit(undefined, FIT_PADDING);
    const z = cy.zoom();
    if (containerRef.current) {
      containerRef.current.dataset.zoom = z.toFixed(3);
      containerRef.current.dataset.nodePx = (NODE_FONT_SIZE * z).toFixed(1);
      containerRef.current.dataset.edgePx = (EDGE_FONT_SIZE * z).toFixed(1);
    }
  }, [snapshot, showAllPaths, previewOption]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      const cy = cyRef.current;
      if (!cy) return;
      cy.resize();
      cy.fit(undefined, FIT_PADDING);
      const z = cy.zoom();
      el.dataset.zoom = z.toFixed(3);
      el.dataset.nodePx = (NODE_FONT_SIZE * z).toFixed(1);
      el.dataset.edgePx = (EDGE_FONT_SIZE * z).toFixed(1);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  return (
    <div className="relative w-full h-full bg-slate-950">
      <div ref={containerRef} className="w-full h-full" />

      {/* Predicted path toggle */}
      {totalPredicted > 3 && (
        <button
          onClick={() => setShowAllPaths((v) => !v)}
          className="absolute top-3 right-3 inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900/90 hover:bg-slate-800 border border-slate-700 text-[11px] font-medium text-amber-200 transition"
        >
          {showAllPaths ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
          {showAllPaths ? 'Top 3 predicted paths' : `Show all paths (${totalPredicted})`}
        </button>
      )}

      {/* Hover preview indicator */}
      {previewOption && (
        <div className="absolute top-3 left-3 bg-cyan-950/90 border border-cyan-500/50 rounded-lg px-3 py-1.5 text-[11px] text-cyan-100">
          Previewing cut for: <strong>{previewOption.label}</strong>
        </div>
      )}

      {/* Legend */}
      <div className="absolute bottom-3 left-3 bg-slate-900/90 border border-slate-700/80 rounded-lg px-3 py-2 text-[11px] text-slate-300 space-y-1">
        <div className="font-semibold text-slate-200 text-[10px]">
          Lines
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-6 h-0 border-t-[3px] border-solid border-rose-500" />
          <span>Seen attack</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-6 h-0 border-t-2 border-dashed border-amber-400" />
          <span>Possible next step</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-6 h-0 border-t-[3px] border-dashed border-cyan-500" />
          <span>Would be cut</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-6 h-0 border-t-2 border-dashed border-slate-500" />
          <span>Blocked link</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-3.5 h-3.5 rounded-sm bg-slate-200 border-2 border-dashed border-slate-600" />
          <span>Isolated host</span>
        </div>
      </div>

      {/* Empty state hint */}
      {snapshot && snapshot.replay_status === 'idle' && snapshot.alerts.length === 0 && !previewOption && (
        <div className="absolute top-3 left-3 bg-slate-900/90 border border-cyan-500/30 rounded-lg px-3 py-1.5 text-xs text-cyan-200">
          Click <strong className="text-slate-100">Start</strong> to stream the lab replay.
        </div>
      )}
    </div>
  );
}
