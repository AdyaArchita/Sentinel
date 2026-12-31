import { useState } from 'react';
import { BellOff, CheckCircle2, ChevronDown, ChevronRight, FileText } from 'lucide-react';
import type { Alert, SnapshotResponse } from '../types/sentinel';

interface IncidentTimelineProps {
  snapshot: SnapshotResponse | null;
  summarySource: string | null;
  onDismiss: (alertId: string) => unknown;
  onGenerateSummary: () => void;
}

const MITRE_PLAIN_NAMES: Record<string, string> = {
  T1046: 'Port Scan',
  'T1110.001': 'Password Guessing',
  T1110: 'Brute Force',
  'T1021.002': 'Lateral Movement (SMB)',
  'T1021.004': 'Lateral Movement (SSH)',
  'T1021.001': 'Lateral Movement (RDP)',
  T1021: 'Remote Service Access',
  T1048: 'Data Exfiltration',
  T1498: 'Denial of Service',
};

const formatDataOrigin = (origin: Alert['data_origin']) =>
  origin === 'dataset_heldout' ? 'Held-out dataset replay' : 'Simulated lab event';

function AlertRow({
  alert,
  onDismiss,
  standalone = false,
  mergedLayers,
}: {
  alert: Alert;
  onDismiss: (id: string) => unknown;
  standalone?: boolean;
  mergedLayers?: string[];
}) {
  const [open, setOpen] = useState(false);
  const dismissed = alert.status === 'false_positive';

  return (
    <div
      className={`rounded-lg border p-2.5 text-xs transition ${
        dismissed
          ? 'bg-slate-900/40 border-slate-800 opacity-55'
          : standalone
            ? 'bg-amber-950/20 border-amber-500/35'
            : 'bg-slate-900/90 border-slate-700/80'
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <button
          onClick={() => setOpen((v) => !v)}
          className="text-left flex items-start gap-1.5 flex-1 min-w-0"
        >
          {open ? (
            <ChevronDown className="w-3.5 h-3.5 text-slate-400 mt-0.5 shrink-0" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-slate-400 mt-0.5 shrink-0" />
          )}
          <div className="min-w-0">
            <div className="font-semibold text-slate-100 leading-snug"><span className="font-normal text-slate-400 tabular-nums mr-2">{alert.sim_time_sec.toFixed(0)} s</span>{alert.title}</div>
            <div className="flex flex-wrap items-center gap-1.5 mt-1">
              <span
                className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                  mergedLayers && mergedLayers.length > 1
                    ? 'bg-purple-500/20 text-purple-200 border border-purple-500/30'
                    : alert.layer === 'ml'
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/30'
                      : 'bg-indigo-500/20 text-indigo-200 border border-indigo-500/30'
                }`}
              >
                {mergedLayers && mergedLayers.length > 1
                  ? mergedLayers.join(' + ').toUpperCase()
                  : alert.layer === 'ml'
                    ? 'ML'
                    : 'RULE'}
              </span>
              {alert.mitre_id && (
                <span className="px-1.5 py-0.5 rounded text-[10px] bg-rose-500/20 text-rose-200 border border-rose-500/30">
                  {MITRE_PLAIN_NAMES[alert.mitre_id] ?? alert.mitre_name ?? 'Technique'} ({alert.mitre_id})
                </span>
              )}
              <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300">
                {formatDataOrigin(alert.data_origin)}
              </span>
              <span className="text-[10px] text-slate-400 font-mono">
                {alert.confidence !== null
                  ? `model score for this flow: ${Math.round(alert.confidence * 100)}%`
                  : 'rule-based (no model score)'}
              </span>
            </div>
          </div>
        </button>

        {!dismissed ? (
          <button
            onClick={() => onDismiss(alert.alert_id)}
            title="Mark as false positive"
            className="shrink-0 inline-flex items-center gap-1 px-2 py-1 rounded text-[10px] bg-slate-800 hover:bg-amber-900/60 border border-slate-700 hover:border-amber-500/50 text-slate-300 hover:text-amber-100 transition"
          >
            <BellOff className="w-3 h-3" /> Not a threat
          </button>
        ) : (
          <span className="shrink-0 inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] text-emerald-300">
            <CheckCircle2 className="w-3 h-3" /> Dismissed
          </span>
        )}
      </div>

      {open && (
        <div className="mt-2 pt-2 border-t border-slate-800 space-y-1.5 text-[11px] text-slate-300 pl-5">
          <p>{alert.explanation}</p>
          {alert.shap_features.length > 0 && (
            <div className="bg-slate-950/70 rounded p-2 border border-cyan-900/60 space-y-1">
              <div className="text-[10px] font-semibold text-cyan-300">Why the model flagged it</div>
              {alert.shap_features.map((sf, idx) => (
                <div key={idx} className="text-[10px] text-slate-300">
                  • {sf.plain_english}
                </div>
              ))}
            </div>
          )}
          <pre className="bg-slate-950/80 p-2 rounded text-[10px] text-slate-400 overflow-x-auto">
            {JSON.stringify(alert.raw_evidence, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}

export function IncidentTimeline({
  snapshot,
  summarySource,
  onDismiss,
  onGenerateSummary,
}: IncidentTimelineProps) {
  const [showRawGroups, setShowRawGroups] = useState(false);
  const inc = snapshot?.incident;
  const alertMap = new Map<string, Alert>((snapshot?.alerts ?? []).map((a) => [a.alert_id, a]));
  const grouped = snapshot?.grouped_alerts ?? [];

  const stages = inc?.stages ?? [];
  const standaloneAlerts = (inc?.standalone_alert_ids ?? [])
    .map((id) => alertMap.get(id))
    .filter((a): a is Alert => Boolean(a));

  const dismissedAlerts = (inc?.dismissed_alert_ids ?? [])
    .map((id) => alertMap.get(id))
    .filter((a): a is Alert => Boolean(a));

  return (
    <aside className="w-[310px] xl:w-[330px] 2xl:w-[360px] shrink-0 border-l border-slate-800 bg-slate-950 flex flex-col h-full overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
        <div>
          <h2 className="text-xs font-bold text-slate-200">
            What happened
          </h2>
          <p className="text-[11px] text-slate-400">
            {stages.length} linked {stages.length === 1 ? 'step' : 'steps'}, {standaloneAlerts.length} unrelated {standaloneAlerts.length === 1 ? 'alert' : 'alerts'}
          </p>
        </div>
        <button
          onClick={onGenerateSummary}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] text-cyan-200"
        >
          <FileText className="w-3 h-3" /> Summary
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {inc?.summary && (
          <div className="rounded-lg border border-cyan-500/30 bg-cyan-950/20 p-2.5 text-[11px] text-cyan-100 leading-relaxed">
            <div className="text-[10px] font-semibold text-cyan-300 mb-1">
              Summary ({summarySource ?? 'evidence-grounded'})
            </div>
            {inc.summary}
          </div>
        )}

        {/* Alert-to-step breakdown keeping raw (src_host, detector) groups accessible */}
        {grouped.length > 0 && (
          <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-2 space-y-1.5">
            <div className="flex items-center justify-between text-[10px] gap-2">
              <span className="font-semibold text-slate-400">
                {snapshot?.alerts.length ?? 0}{' '}
                {(snapshot?.alerts.length ?? 0) === 1 ? 'alert' : 'alerts'} → {stages.length} linked{' '}
                {stages.length === 1 ? 'step' : 'steps'}, {standaloneAlerts.length} unrelated
                {dismissedAlerts.length > 0 ? `, ${dismissedAlerts.length} dismissed` : ''}
              </span>
              <button
                onClick={() => setShowRawGroups((v) => !v)}
                className="text-cyan-300 hover:text-cyan-200 underline shrink-0"
              >
                {showRawGroups ? 'Hide' : 'Details'}
              </button>
            </div>
            {showRawGroups && (
              <div className="text-[10px] text-slate-400 border-t border-slate-800/80 pt-1">
                {grouped.length} detector {grouped.length === 1 ? 'group' : 'groups'} (by host &amp; detector); matching ML + rule alerts merge into one step.
              </div>
            )}
            {showRawGroups &&
              grouped.map((g) => (
                <div
                  key={g.group_key}
                  className="text-[10px] text-slate-300 flex items-center justify-between gap-2 border-t border-slate-800/80 pt-1"
                >
                  <span className="truncate">
                    <strong className="text-slate-100">{g.src_host}</strong> · {g.detector}
                  </span>
                  <span className="shrink-0 font-mono text-slate-400">
                    ×{g.count} ({g.first_seen_sec.toFixed(0)}–{g.last_seen_sec.toFixed(0)}s)
                  </span>
                </div>
              ))}
          </section>
        )}

        {/* Linked Attack Chain (duplicate T1046 port scans merged into 1 stage) */}
        <section className="space-y-2">
          <div className="text-[10px] font-bold text-slate-400">
            Attack steps, oldest first
          </div>
          {stages.length === 0 ? (
            <div className="text-xs text-slate-500 italic py-3">
              No linked attack stages yet.
            </div>
          ) : (
            stages.map((s) => {
              const stageAlerts = s.alert_ids
                .map((id) => alertMap.get(id))
                .filter((a): a is Alert => Boolean(a));
              const primary = stageAlerts[0];
              if (!primary) return null;
              const layers = Array.from(new Set(stageAlerts.map((a) => a.layer)));
              return (
                <AlertRow
                  key={s.alert_ids.join('+')}
                  alert={primary}
                  mergedLayers={layers}
                  onDismiss={async () => { for (const id of s.alert_ids) await onDismiss(id); }}
                />
              );
            })
          )}
        </section>

        {/* Standalone Alerts (e.g., Nightly Backup) */}
        {standaloneAlerts.length > 0 && (
          <section className="space-y-2 pt-2 border-t border-slate-800">
            <div className="text-[10px] font-bold text-amber-300">
              Not part of this attack
            </div>
            {standaloneAlerts.map((a) => (
              <AlertRow key={a.alert_id} alert={a} onDismiss={onDismiss} standalone />
            ))}
          </section>
        )}

        {/* Dismissed as false positives */}
        {dismissedAlerts.length > 0 && (
          <section className="space-y-2 pt-2 border-t border-slate-800">
            <div className="text-[10px] font-bold text-slate-500">
              Dismissed False Positives ({dismissedAlerts.length})
            </div>
            {dismissedAlerts.map((a) => (
              <AlertRow key={a.alert_id} alert={a} onDismiss={onDismiss} />
            ))}
          </section>
        )}
      </div>
    </aside>
  );
}
