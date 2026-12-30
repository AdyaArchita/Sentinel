import { useEffect, useRef } from 'react';
import cytoscape, { type Core } from 'cytoscape';
import type { SnapshotResponse } from '../types/sentinel';

interface NetworkGraphProps {
  snapshot: SnapshotResponse | null;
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

export function NetworkGraph({ snapshot }: NetworkGraphProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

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
            color: '#e2e8f0',
            'font-size': NODE_FONT_SIZE,
            'font-weight': 600,
            'text-valign': 'bottom',
            'text-margin-y': 6,
            'background-color': '#1e293b',
            'border-width': 2,
            'border-color': '#475569',
            width: 34,
            height: 34,
            'z-index': 4,
          },
        },
        {
          selector: 'node[role = "crown_jewel"]',
          style: {
            shape: 'hexagon',
            'background-color': '#422006',
            'border-color': '#f59e0b',
            'border-width': 3,
            width: 44,
            height: 44,
            color: '#fde68a',
          },
        },
        {
          selector: 'node[role = "gateway"]',
          style: {
            shape: 'diamond',
            'background-color': '#0f172a',
            'border-color': '#38bdf8',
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
            'background-color': '#4c0519',
            'border-color': '#f43f5e',
            'border-width': 3.5,
            color: '#fecdd3',
          },
        },
        {
          selector: 'edge[kind = "base"]',
          style: {
            width: 1.2,
            'line-color': '#1e293b',
            'target-arrow-color': '#334155',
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
            'line-color': '#f43f5e',
            'target-arrow-color': '#f43f5e',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 1.0,
            'curve-style': 'bezier',
            label: 'data(label)',
            color: '#fecdd3',
            'font-size': EDGE_FONT_SIZE,
            'font-weight': 700,
            'text-margin-y': -16,
            'text-background-color': '#020617',
            'text-background-opacity': 0.96,
            'text-background-padding': '3px',
            'text-border-width': 1,
            'text-border-color': '#f43f5e',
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
          selector: 'edge[kind = "possible_next_step"]',
          style: {
            width: 2.2,
            'line-style': 'dashed',
            'line-dash-pattern': [7, 5],
            'line-color': '#f59e0b',
            'target-arrow-color': '#f59e0b',
            'target-arrow-shape': 'vee',
            'arrow-scale': 0.85,
            'curve-style': 'bezier',
            opacity: 0.88,
            'z-index': 2,
          },
        },
        {
          selector: 'edge[blocked = "true"]',
          style: {
            width: 1.5,
            'line-style': 'dotted',
            'line-color': '#334155',
            'target-arrow-shape': 'none',
            opacity: 0.35,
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

    const overlayKeys = new Set<string>();
    const elements: cytoscape.ElementDefinition[] = [];

    for (const h of snapshot.hosts) {
      elements.push({
        group: 'nodes',
        data: {
          id: h.id,
          label: `${h.id}${compSet.has(h.id) ? ' [!]' : h.role === 'crown_jewel' ? ' ★' : ''}`,
          role: h.role,
          compromised: compSet.has(h.id) ? 'true' : 'false',
        },
        position: FIXED_POSITIONS[h.id] ?? { x: 400, y: 240 },
      });
    }

    // Add observed & possible edges from incident first
    for (const e of snapshot.incident.graph_edges) {
      overlayKeys.add(`${e.src}->${e.dst}`);
      elements.push({
        group: 'edges',
        data: {
          id: e.edge_id,
          source: e.src,
          target: e.dst,
          kind: e.kind,
          label: e.kind === 'observed_attack' && e.mitre_id ? e.mitre_id : '',
          blocked: 'false',
        },
      });
    }

    // Add remaining base topology edges
    for (const be of snapshot.base_edges) {
      const k = `${be.src}->${be.dst}`;
      if (overlayKeys.has(k)) continue;
      const isBlocked =
        isolated.has(be.src) ||
        isolated.has(be.dst) ||
        blockedEdges.has(k) ||
        (be.requires_account !== null && lockedAccounts.has(be.requires_account));
      elements.push({
        group: 'edges',
        data: {
          id: `base-${k}-${be.port}`,
          source: be.src,
          target: be.dst,
          kind: 'base',
          label: '',
          blocked: isBlocked ? 'true' : 'false',
        },
      });
    }

    cy.elements().remove();
    cy.add(elements);
    cy.fit(undefined, FIT_PADDING);
    const z = cy.zoom();
    if (containerRef.current) {
      containerRef.current.dataset.zoom = z.toFixed(3);
      containerRef.current.dataset.nodePx = (NODE_FONT_SIZE * z).toFixed(1);
      containerRef.current.dataset.edgePx = (EDGE_FONT_SIZE * z).toFixed(1);
    }
  }, [snapshot]);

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

      {/* Crisp legend distinguishing solid observed vs dashed possible */}
      <div className="absolute bottom-3 left-3 bg-slate-900/90 border border-slate-700/80 rounded-lg px-3 py-2 text-[11px] text-slate-300 space-y-1.5 backdrop-blur">
        <div className="font-semibold text-slate-200 uppercase tracking-wider text-[10px]">
          Graph Legend
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-7 h-0 border-t-[3px] border-solid border-rose-500" />
          <span>Observed attack (solid)</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-7 h-0 border-t-2 border-dashed border-amber-400" />
          <span>Possible next step (dashed)</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-3 h-3 rounded-full bg-rose-950 border-2 border-rose-500" />
          <span>Compromised host [!]</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="inline-block w-3 h-3 bg-amber-950 border-2 border-amber-400 rotate-45" />
          <span>Crown jewel (student-db) ★</span>
        </div>
      </div>

      {/* Empty state hint */}
      {snapshot && snapshot.replay_status === 'idle' && snapshot.alerts.length === 0 && (
        <div className="absolute top-3 left-3 bg-slate-900/90 border border-cyan-500/30 rounded-lg px-3 py-1.5 text-xs text-cyan-200">
          Click <strong className="text-white">Start</strong> to stream the 90-second lab replay.
        </div>
      )}
    </div>
  );
}
