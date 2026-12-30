import { useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Layers,
  ShieldAlert,
  ShieldCheck,
  Undo2,
  X,
} from 'lucide-react';
import type { ContainmentOption, SnapshotResponse } from '../types/sentinel';

interface ContainmentDrawerProps {
  snapshot: SnapshotResponse | null;
  onApprove: (optionId: string) => Promise<string | null>;
  onUndo: () => void;
  onPause: () => void;
  onResume: () => void;
  onHoverOption: (opt: ContainmentOption | null) => void;
}

export function ContainmentDrawer({
  snapshot,
  onApprove,
  onUndo,
  onPause,
  onResume,
  onHoverOption,
}: ContainmentDrawerProps) {
  const [showMore, setShowMore] = useState(false);
  const [pendingOption, setPendingOption] = useState<ContainmentOption | null>(null);
  const [approveError, setApproveError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [wasRunning, setWasRunning] = useState(false);

  const inc = snapshot?.incident;
  const options = inc?.containment_options ?? [];
  const topOptions = options.slice(0, 3);
  const extraOptions = options.slice(3);
  const visibleOptions = showMore ? options : topOptions;

  const openApproveDialog = (opt: ContainmentOption) => {
    const running = snapshot?.replay_status === 'running';
    setWasRunning(running);
    setApproveError(null);
    if (running) {
      onPause();
    }
    setPendingOption(opt);
  };

  const cancelApproveDialog = () => {
    setPendingOption(null);
    setApproveError(null);
    if (wasRunning) {
      onResume();
    }
    setWasRunning(false);
  };

  const confirmApprove = async () => {
    if (!pendingOption) return;
    setSubmitting(true);
    setApproveError(null);
    const err = await onApprove(pendingOption.option_id);
    setSubmitting(false);
    if (err) {
      setApproveError(err);
      return;
    }
    setPendingOption(null);
    onHoverOption(null);
    if (wasRunning) {
      onResume();
    }
    setWasRunning(false);
  };

  return (
    <>
      <section
        className={`${showMore ? 'h-[380px]' : 'h-[268px]'} shrink-0 border-t border-slate-800 bg-slate-950 flex flex-col transition-all`}
      >
        <div className="px-4 py-2 border-b border-slate-800 flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-200 truncate">
              Containment Planner — Exposure Reduced vs Work Disrupted
            </h2>
            {inc && inc.compromised_hosts.length > 0 && (
              <span className="hidden lg:inline text-[11px] text-slate-400 shrink-0">
                From compromised:{' '}
                <strong className="text-rose-300">{inc.compromised_hosts.join(', ')}</strong>
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {inc && inc.applied_actions.length > 0 && (
              <>
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950 border border-emerald-500/40 text-emerald-300 text-[11px] font-semibold">
                  <CheckCircle2 className="w-3 h-3" /> {inc.applied_actions.length} applied
                </span>
                <button
                  onClick={onUndo}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-600 text-slate-200 text-[11px] font-medium transition"
                >
                  <Undo2 className="w-3 h-3" /> Undo
                </button>
              </>
            )}
            {extraOptions.length > 0 && (
              <button
                onClick={() => setShowMore((v) => !v)}
                className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-200 text-[11px] font-medium transition"
              >
                {showMore ? <ChevronDown className="w-3 h-3" /> : <ChevronUp className="w-3 h-3" />}
                {showMore ? 'Top 3 only' : `More options (${extraOptions.length})`}
              </button>
            )}
          </div>
        </div>

        <div className={`flex-1 min-h-0 p-3 ${showMore ? 'overflow-y-auto' : 'overflow-hidden'}`}>
          {options.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-500">
              No compromised host yet — containment options appear automatically once reachability is assessed.
            </div>
          ) : (
            <div className={`grid grid-cols-3 gap-3 ${showMore ? 'auto-rows-[210px]' : 'h-full'}`}>
              {visibleOptions.map((opt) => {
                const safe = opt.protects_db && opt.stops_exfiltration;
                return (
                  <div
                    key={opt.option_id}
                    onMouseEnter={() => onHoverOption(opt)}
                    onMouseLeave={() => onHoverOption(null)}
                    className={`h-full rounded-lg border p-2.5 flex flex-col min-h-0 transition ${
                      opt.applied
                        ? 'bg-emerald-950/30 border-emerald-500'
                        : opt.recommended
                          ? 'bg-emerald-950/20 border-emerald-500/70 ring-1 ring-emerald-500/30'
                          : safe
                            ? 'bg-slate-900 border-slate-700 hover:border-cyan-500/60'
                            : 'bg-rose-950/15 border-rose-900/80 hover:border-rose-500/60'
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
                                : opt.protects_db
                                  ? 'bg-slate-800 text-slate-200'
                                  : 'bg-rose-500/20 text-rose-300'
                          }`}
                        >
                          {opt.is_combination ? (
                            <Layers className="w-3 h-3" />
                          ) : opt.protects_db ? (
                            <ShieldCheck className="w-3 h-3" />
                          ) : (
                            <ShieldAlert className="w-3 h-3" />
                          )}
                          {opt.applied
                            ? 'APPLIED'
                            : opt.recommended
                              ? 'RECOMMENDED'
                              : opt.protects_db
                                ? 'PROTECTS DB'
                                : 'DB AT RISK'}
                        </span>
                        <span className="text-[10px] text-slate-400">
                          {opt.assets_still_reachable} of {opt.total_assets} hosts reachable
                        </span>
                      </div>

                      <div className="text-xs font-semibold text-white leading-snug line-clamp-2 shrink-0">
                        {opt.label}
                      </div>

                      {!opt.applied && (
                        <>
                          <div className="flex flex-wrap gap-1 shrink-0">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                                opt.protects_db
                                  ? 'bg-emerald-950 text-emerald-300 border border-emerald-700/60'
                                  : 'bg-rose-950 text-rose-300 border border-rose-700/60'
                              }`}
                            >
                              {opt.protects_db ? '✓ Protects DB' : '✗ DB reachable'}
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                                opt.stops_exfiltration
                                  ? 'bg-emerald-950 text-emerald-300 border border-emerald-700/60'
                                  : 'bg-amber-950 text-amber-300 border border-amber-700/60'
                              }`}
                            >
                              {opt.stops_exfiltration ? '✓ Stops data leak' : '✗ Leak still open'}
                            </span>
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                                opt.cuts_inbound
                                  ? 'bg-emerald-950 text-emerald-300 border border-emerald-700/60'
                                  : 'bg-amber-950 text-amber-300 border border-amber-700/60'
                              }`}
                            >
                              {opt.cuts_inbound ? '✓ Cuts inbound' : '✗ Inbound open'}
                            </span>
                          </div>

                          <div className="grid grid-cols-2 gap-1.5 text-[11px] shrink-0">
                            <div className="bg-slate-950/70 rounded px-2 py-1 border border-slate-800">
                              <div className="text-[9px] text-slate-400 uppercase">Exposure reduced</div>
                              <div className="font-bold text-cyan-300">{opt.risk_removed_pct.toFixed(0)}%</div>
                            </div>
                            <div className="bg-slate-950/70 rounded px-2 py-1 border border-slate-800">
                              <div className="text-[9px] text-slate-400 uppercase">Work disrupted</div>
                              <div className="font-bold text-amber-300">{opt.disruption_score.toFixed(1)}</div>
                            </div>
                          </div>

                          <div className="text-[10px] text-slate-400 leading-tight line-clamp-1 shrink-0">
                            Disrupts:{' '}
                            {opt.broken_services.length > 0
                              ? opt.broken_services.map((s) => s.service).join(', ')
                              : 'None'}
                          </div>
                        </>
                      )}
                      {opt.applied && opt.recommendation_reason && (
                        <div className="text-[11px] text-emerald-300/90 leading-snug">
                          {opt.recommendation_reason}
                        </div>
                      )}
                    </div>

                    <button
                      disabled={opt.applied}
                      onClick={() => openApproveDialog(opt)}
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
              })}
            </div>
          )}
        </div>
      </section>

      {/* Confirmation modal with Before / After */}
      {pendingOption && inc && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-4 shadow-2xl space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-wider text-cyan-300">
                  Confirm Simulated Action
                </div>
                <h3 className="text-sm font-bold text-white mt-0.5">{pendingOption.label}</h3>
              </div>
              <button
                onClick={cancelApproveDialog}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="rounded-lg border border-slate-700 bg-slate-950 p-2.5 space-y-1">
                <div className="text-[10px] font-bold uppercase text-slate-400">Before</div>
                <div>
                  DB: {inc.crown_jewel_reachable ? <span className="text-rose-300 font-semibold">At risk</span> : <span className="text-emerald-300 font-semibold">Protected</span>}
                </div>
                <div>
                  Exposure reduced: <span className="text-slate-300">0%</span>
                </div>
              </div>
              <div className="rounded-lg border border-cyan-700/60 bg-cyan-950/30 p-2.5 space-y-1">
                <div className="text-[10px] font-bold uppercase text-cyan-300">After</div>
                <div>
                  DB:{' '}
                  {pendingOption.protects_db ? (
                    <span className="text-emerald-300 font-semibold">Protected</span>
                  ) : (
                    <span className="text-rose-300 font-semibold">Still reachable</span>
                  )}
                </div>
                <div>
                  Data leak:{' '}
                  {pendingOption.stops_exfiltration ? (
                    <span className="text-emerald-300 font-semibold">Stopped</span>
                  ) : (
                    <span className="text-amber-300 font-semibold">Still open</span>
                  )}
                </div>
                <div>
                  Hosts reachable: <span className="text-white font-semibold">{pendingOption.assets_still_reachable} of {pendingOption.total_assets}</span>
                </div>
                <div>
                  Exposure reduced: <span className="text-cyan-300 font-semibold">{pendingOption.risk_removed_pct.toFixed(0)}%</span>
                </div>
              </div>
            </div>

            <div className="text-xs text-slate-300">
              <strong>Work disrupted ({pendingOption.disruption_score.toFixed(1)}):</strong>{' '}
              {pendingOption.broken_services.length > 0
                ? pendingOption.broken_services.map((s) => s.service).join(', ')
                : 'No legitimate services broken'}
            </div>

            {approveError && (
              <div className="rounded-lg border border-rose-500/60 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
                Could not apply action: {approveError}
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                disabled={submitting}
                onClick={cancelApproveDialog}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                disabled={submitting}
                onClick={confirmApprove}
                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white disabled:opacity-50"
              >
                {submitting ? 'Applying...' : 'Apply & Re-simulate'}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
