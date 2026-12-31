import { useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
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
  const appliedOptions = options.filter((o) => o.applied);
  const candidateOptions = options.filter((o) => !o.applied);
  const topCandidates = candidateOptions.slice(0, 3);
  const extraCandidates = candidateOptions.slice(3);
  const visibleCandidates = showMore ? candidateOptions : topCandidates;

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
            <h2 className="text-xs font-bold text-slate-200 truncate">
              Ways to stop it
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
            {extraCandidates.length > 0 && (
              <button
                onClick={() => setShowMore((v) => !v)}
                className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-200 text-[11px] font-medium transition"
              >
                {showMore ? <ChevronDown className="w-3 h-3" /> : <ChevronUp className="w-3 h-3" />}
                {showMore ? 'Top 3 only' : `More options (${extraCandidates.length})`}
              </button>
            )}
          </div>
        </div>

        <div className="flex-1 min-h-0 px-3 py-2 overflow-y-auto overflow-x-auto">
          {options.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-400 text-center px-6">
              {inc && inc.status_sentence.startsWith('Crown jewel already compromised')
                ? 'Crown jewel already compromised — no protective DB plan available.'
                : inc && inc.status_sentence === 'Already contained, no action needed'
                  ? 'Already contained, no action needed.'
                  : inc && inc.active_alert_ids.length > 0
                    ? 'No containment offered yet: alerts are suspicious, unconfirmed. Sentinel only recommends containment once a host is confirmed compromised.'
                    : 'No compromised host yet — containment options appear automatically once reachability is assessed.'}
            </div>
          ) : (
            <table className="w-full text-[11px] xl:text-xs text-left tabular-nums table-fixed">
              <thead className="text-slate-400 border-b border-slate-700">
                <tr>
                  <th className="font-medium py-1 pr-2 w-[40%] xl:w-[44%]">Action</th>
                  <th className="font-medium py-1 pr-2 w-[9%]">Database</th>
                  <th className="font-medium py-1 pr-2 w-[13%]">Data leak</th>
                  <th className="font-medium py-1 pr-2 w-[6%]">Way in</th>
                  <th className="font-medium py-1 pr-2 w-[8%]">Hosts reachable</th>
                  <th className="font-medium py-1 pr-2 w-[8%]">Exposure cut</th>
                  <th className="font-medium py-1 pr-2 w-[8%]">Disruption</th>
                  <th className="font-medium py-1 pr-1 w-[8%]"></th>
                </tr>
              </thead>
              <tbody>
                {appliedOptions.length > 0 && inc && (() => {
                  const combined = appliedOptions[0];
                  const combinedAllGoalsMet =
                    combined.protects_db && combined.stops_exfiltration && combined.cuts_inbound;
                  return (
                    <tr key="applied-plan-combined" className="border-b border-slate-700 align-top bg-emerald-950">
                      <td className="py-2 px-2 break-words">
                        <div className="font-semibold text-xs xl:text-sm flex flex-wrap items-center gap-1.5">
                          <span>
                            Applied plan ({appliedOptions.length}{' '}
                            {appliedOptions.length === 1 ? 'action' : 'actions'})
                          </span>
                          {combinedAllGoalsMet && (
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-900/70 text-emerald-200 border border-emerald-600/50">
                              Containment goals met
                            </span>
                          )}
                        </div>
                        <ul className="mt-1 space-y-0.5 text-[11px] text-slate-300 list-disc pl-4">
                          {appliedOptions.map((ao) => (
                            <li key={ao.option_id}>{ao.label}</li>
                          ))}
                        </ul>
                        {combinedAllGoalsMet && combined.reachable_host_ids.length > 0 && (
                          <div className="text-[11px] text-slate-300 mt-1">
                            Compromised or still reachable: {combined.reachable_host_ids.join(', ')}
                          </div>
                        )}
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          Combined result across all applied actions.
                        </div>
                      </td>
                      {[
                        [combined.protects_db, 'Protected', 'Reachable'],
                        [combined.stops_exfiltration, 'Exfiltration path: Blocked', 'Exfiltration path: Open'],
                        [combined.cuts_inbound, 'Closed', 'Open'],
                      ].map(([ok, yes, no], i) => (
                        <td
                          key={i}
                          className={`py-2 pr-2 break-words ${ok ? 'text-emerald-300' : 'text-rose-300 font-semibold'}`}
                        >
                          {ok ? yes : no}
                        </td>
                      ))}
                      <td className="py-2 pr-2 whitespace-nowrap">
                        {combined.assets_still_reachable} of {combined.total_assets}
                      </td>
                      <td className="py-2 pr-2 whitespace-nowrap text-slate-400" title="Shown on the combined plan only; individual applied actions are non-additive">
                        —
                      </td>
                      <td className="py-2 pr-2 whitespace-nowrap text-slate-400" title="Shown on the combined plan only; individual applied actions are non-additive">
                        —
                      </td>
                      <td className="py-2 pr-1 text-right whitespace-nowrap">
                        <span className="inline-block px-2.5 py-1 border border-slate-500/60 font-medium text-emerald-300 text-[11px]">
                          Applied
                        </span>
                      </td>
                    </tr>
                  );
                })()}
                {visibleCandidates.map((opt) => {
                  const recOpt = candidateOptions.find((o) => o.recommended);
                  const allGoalsMet = opt.protects_db && opt.stops_exfiltration && opt.cuts_inbound;
                  const isHigherExpAlt =
                    !opt.recommended &&
                    opt.recommendation_reason.startsWith('Higher exposure cut');
                  return (
                  <tr key={opt.option_id}
                    onMouseEnter={() => onHoverOption(opt)} onMouseLeave={() => onHoverOption(null)}
                    onFocus={() => onHoverOption(opt)} onBlur={() => onHoverOption(null)}
                    className={`border-b border-slate-800 align-top ${opt.recommended ? 'bg-emerald-950' : 'hover:bg-slate-900'}`}>
                    <td className="py-2 px-2 break-words">
                      <div className="font-semibold text-xs xl:text-sm flex flex-wrap items-center gap-1.5">
                        <span>{opt.label}</span>
                        {allGoalsMet && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-emerald-900/70 text-emerald-200 border border-emerald-600/50">
                            Containment goals met
                          </span>
                        )}
                      </div>
                      <div className="text-slate-400">
                        {opt.recommended
                          ? 'Recommended. '
                          : isHigherExpAlt
                            ? 'Higher exposure cut alternative. '
                            : ''}
                        Breaks: {opt.broken_services.map((x) => x.service).join(', ') || 'nothing'}
                      </div>
                      {allGoalsMet && opt.reachable_host_ids.length > 0 && (
                        <div className="text-[11px] text-slate-300 mt-0.5">
                          Compromised or still reachable: {opt.reachable_host_ids.join(', ')}
                        </div>
                      )}
                      {isHigherExpAlt && recOpt && (
                        <div className="text-[11px] text-amber-200/90 mt-1 border-l-2 border-amber-500/60 pl-2">
                          Disruption: Recommended <strong>{recOpt.disruption_score.toFixed(1)}</strong> vs Isolate-All {opt.disruption_score.toFixed(1)}
                          {' · '}Exposure cut: Recommended <strong>{recOpt.risk_removed_pct.toFixed(0)}%</strong> vs Isolate-All {opt.risk_removed_pct.toFixed(0)}%
                          {recOpt.risk_removed_pct < opt.risk_removed_pct ? ' (more exposed than alternative)' : ''}
                          {' · '}Reach: Recommended <strong>{recOpt.assets_still_reachable}/{recOpt.total_assets}</strong> vs Isolate-All {opt.assets_still_reachable}/{opt.total_assets}
                          {recOpt.assets_still_reachable > opt.assets_still_reachable ? ' (more hosts reachable than alternative)' : ''}
                        </div>
                      )}
                      {opt.recommendation_reason && (
                        <div className="text-slate-300/90 text-[11px] mt-0.5">
                          Why: {opt.recommendation_reason}
                        </div>
                      )}
                    </td>
                    {[[opt.protects_db, 'Protected', 'Reachable'], [opt.stops_exfiltration, 'Exfiltration path: Blocked', 'Exfiltration path: Open'], [opt.cuts_inbound, 'Closed', 'Open']].map(([ok, yes, no], i) => (
                      <td key={i} className={`py-2 pr-2 break-words ${ok ? 'text-emerald-300' : 'text-rose-300 font-semibold'}`}>{ok ? yes : no}</td>
                    ))}
                    <td className="py-2 pr-2 whitespace-nowrap">{opt.assets_still_reachable} of {opt.total_assets}</td>
                    <td className="py-2 pr-2 whitespace-nowrap">{opt.risk_removed_pct.toFixed(0)}%</td>
                    <td className="py-2 pr-2 whitespace-nowrap">{opt.disruption_score.toFixed(1)}</td>
                    <td className="py-2 pr-1 text-right whitespace-nowrap">
                      <button onClick={() => openApproveDialog(opt)}
                        className={`px-2.5 py-1 border border-slate-100 font-medium ${opt.recommended ? 'bg-slate-100 text-white' : ''}`}>
                        Approve
                      </button>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Confirmation modal with Before / After */}
      {pendingOption && inc && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-4 shadow-2xl space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold text-cyan-300">
                  Confirm simulated action
                </div>
                <h3 className="text-sm font-bold text-slate-100 mt-0.5">{pendingOption.label}</h3>
              </div>
              <button
                onClick={cancelApproveDialog}
                className="text-slate-400 hover:text-slate-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="rounded-lg border border-slate-700 bg-slate-950 p-2.5 space-y-1">
                <div className="text-[10px] font-bold text-slate-400">Before</div>
                <div>
                  DB: {inc.crown_jewel_reachable ? <span className="text-rose-300 font-semibold">At risk</span> : <span className="text-emerald-300 font-semibold">Protected</span>}
                </div>
              </div>
              <div className="rounded-lg border border-cyan-700/60 bg-cyan-950/30 p-2.5 space-y-1">
                <div className="text-[10px] font-bold text-cyan-300">After</div>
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
                    <span className="text-emerald-300 font-semibold">Exfiltration path: Blocked</span>
                  ) : (
                    <span className="text-amber-300 font-semibold">Exfiltration path: Open</span>
                  )}
                </div>
                <div>
                  Hosts reachable: <span className="text-slate-100 font-semibold">{pendingOption.assets_still_reachable} of {pendingOption.total_assets}</span>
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
                className="px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-slate-100 disabled:opacity-50"
              >
                {submitting ? 'Applying...' : 'Apply action'}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
