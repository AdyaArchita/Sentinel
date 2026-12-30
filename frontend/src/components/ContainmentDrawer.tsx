import { CheckCircle2, Layers, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { SnapshotResponse } from '../types/sentinel';

interface ContainmentDrawerProps {
  snapshot: SnapshotResponse | null;
  onApprove: (optionId: string) => void;
}

export function ContainmentDrawer({ snapshot, onApprove }: ContainmentDrawerProps) {
  const inc = snapshot?.incident;
  const options = inc?.containment_options ?? [];

  return (
    <section className="h-[272px] shrink-0 border-t border-slate-800 bg-slate-950 flex flex-col">
      <div className="px-4 py-2 border-b border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-200">
            Containment Planner — Reachable Asset Value Reduced vs Work Disrupted
          </h2>
          {inc && inc.compromised_hosts.length > 0 && (
            <span className="text-[11px] text-slate-400">
              Simulating from compromised hosts: <strong className="text-rose-300">{inc.compromised_hosts.join(', ')}</strong>
            </span>
          )}
        </div>
        {inc && inc.applied_actions.length > 0 && (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950 border border-emerald-500/40 text-emerald-300 text-[11px] font-semibold">
            <CheckCircle2 className="w-3 h-3" /> {inc.applied_actions.length} action(s) applied
          </span>
        )}
      </div>

      <div className="flex-1 overflow-x-auto overflow-y-hidden p-3 flex gap-3 items-stretch">
        {options.length === 0 ? (
          <div className="flex-1 flex items-center justify-center text-xs text-slate-500">
            No compromised host yet — containment options appear automatically once reachability to student-db is assessed.
          </div>
        ) : (
          options.map((opt) => {
            const safe = !opt.crown_jewel_reachable_after;
            return (
              <div
                key={opt.option_id}
                className={`${opt.recommended ? 'w-[500px]' : 'w-[285px]'} h-full shrink-0 rounded-lg border p-2.5 flex flex-col min-h-0 transition ${
                  opt.applied
                    ? 'bg-emerald-950/30 border-emerald-500'
                    : opt.recommended
                      ? 'bg-emerald-950/20 border-emerald-500/70 ring-1 ring-emerald-500/30'
                      : safe
                        ? 'bg-slate-900 border-slate-700'
                        : 'bg-rose-950/15 border-rose-900/80'
                }`}
              >
                <div className="flex-1 min-h-0 flex flex-col gap-1.5 overflow-hidden">
                  <div className="flex items-center justify-between gap-2 shrink-0">
                    <span
                      className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                        opt.applied
                          ? 'bg-emerald-500/25 text-emerald-200'
                          : opt.recommended
                            ? 'bg-emerald-500/20 text-emerald-300'
                            : safe
                              ? 'bg-slate-800 text-slate-300'
                              : 'bg-rose-500/20 text-rose-300'
                      }`}
                    >
                      {opt.is_combination ? (
                        <Layers className="w-3 h-3" />
                      ) : safe ? (
                        <ShieldCheck className="w-3 h-3" />
                      ) : (
                        <ShieldAlert className="w-3 h-3" />
                      )}
                      {opt.applied
                        ? 'APPLIED'
                        : opt.recommended
                          ? 'RECOMMENDED'
                          : safe
                            ? 'CUTS PATH'
                            : 'DB STILL AT RISK'}
                    </span>
                    <span className="text-[10px] font-mono text-slate-400">
                      {opt.assets_still_reachable}/{opt.total_assets} reach
                    </span>
                  </div>

                  <div className="text-xs font-semibold text-white leading-snug shrink-0">
                    {opt.label}
                  </div>

                  {!opt.applied && (
                    <>
                      <div className="grid grid-cols-2 gap-1.5 text-[11px] shrink-0">
                        <div className="bg-slate-950/70 rounded px-2 py-1 border border-slate-800">
                          <div className="text-[9px] text-slate-400 uppercase leading-tight">Reachable asset value reduced</div>
                          <div className="font-bold text-cyan-300">{opt.risk_removed_pct.toFixed(1)}%</div>
                        </div>
                        <div className="bg-slate-950/70 rounded px-2 py-1 border border-slate-800">
                          <div className="text-[9px] text-slate-400 uppercase">Disruption</div>
                          <div className="font-bold text-amber-300">{opt.disruption_score.toFixed(1)}</div>
                        </div>
                      </div>

                      <div className="text-[10px] text-slate-400 leading-tight line-clamp-2 shrink-0">
                        Breaks:{' '}
                        {opt.broken_services.length > 0
                          ? opt.broken_services.map((s) => s.service).join(', ')
                          : 'None'}
                      </div>
                    </>
                  )}
                  {opt.recommendation_reason && (opt.recommended || opt.applied) && (
                    <div className="text-[10px] text-emerald-300/95 leading-snug">
                      {opt.recommendation_reason}
                    </div>
                  )}
                </div>

                <button
                  disabled={opt.applied}
                  onClick={() => onApprove(opt.option_id)}
                  className={`mt-2 shrink-0 w-full py-1.5 rounded text-xs font-semibold transition ${
                    opt.applied
                      ? 'bg-emerald-900/50 text-emerald-300 cursor-default'
                      : opt.recommended
                        ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
                        : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700'
                  }`}
                >
                  {opt.applied ? 'Approved & Applied' : 'Approve'}
                </button>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
