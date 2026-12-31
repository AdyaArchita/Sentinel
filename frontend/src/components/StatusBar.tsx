import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  Pause,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import type { SnapshotResponse } from '../types/sentinel';

interface StatusBarProps {
  snapshot: SnapshotResponse | null;
  connected: boolean;
  onStart: () => void;
  onPause: () => void;
  onReset: () => void;
  onShowModelResults: () => void;
}

export function StatusBar({
  snapshot,
  connected,
  onStart,
  onPause,
  onReset,
  onShowModelResults,
}: StatusBarProps) {
  const inc = snapshot?.incident;
  const status = inc?.status ?? 'monitoring';

  const bannerClasses =
    status === 'contained'
      ? 'bg-emerald-950/70 border-emerald-500/50 text-emerald-200'
      : inc?.crown_jewel_reachable
        ? 'bg-rose-950/70 border-rose-500/60 text-rose-100'
        : 'bg-slate-900 border-slate-700 text-slate-200';

  const StatusIcon =
    status === 'contained'
      ? CheckCircle2
      : inc?.crown_jewel_reachable
        ? ShieldAlert
        : status === 'open'
          ? AlertTriangle
          : Shield;

  const replayStatus = snapshot?.replay_status ?? 'idle';
  const isRunning = replayStatus === 'running';
  const playLabel =
    replayStatus === 'paused'
      ? 'Resume'
      : replayStatus === 'completed'
        ? 'Replay'
        : 'Start';

  return (
    <header className="h-16 shrink-0 border-b border-slate-800 bg-slate-950 px-3 xl:px-4 flex items-center justify-between gap-2 xl:gap-4 min-w-0 overflow-hidden">
      {/* Brand */}
      <div className="flex items-center gap-2 shrink-0">
        <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center">
          <Shield className="w-4 h-4 text-cyan-300" />
        </div>
        <div>
          <div className="text-sm font-bold text-slate-100 leading-tight">Sentinel</div>
          <div className="text-[10px] text-slate-400 leading-tight">
            Lab network incident response
          </div>
        </div>
      </div>

      {/* Prominent status sentence */}
      <div
        className={`flex-1 min-w-0 max-w-xl 2xl:max-w-2xl px-2.5 xl:px-3 py-1.5 xl:py-2 border-l-4 flex items-center gap-2 text-xs xl:text-sm 2xl:text-base font-semibold ${bannerClasses}`}
      >
        <StatusIcon className="w-4 h-4 shrink-0" />
        <span className="leading-snug truncate" title={inc ? inc.status_sentence : undefined}>
          {inc ? inc.status_sentence : 'Connecting to Sentinel engine...'}
        </span>
        {snapshot && (
          <span className="ml-auto text-[11px] xl:text-xs font-normal tabular-nums shrink-0">
            {snapshot.sim_time_sec.toFixed(1)} s, {snapshot.phase}
          </span>
        )}
      </div>

      {/* Controls & Status Badges */}
      <div className="flex items-center gap-1.5 xl:gap-2 shrink-0">
        <button
          onClick={onShowModelResults}
          className={`hidden xl:inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] border transition ${
            snapshot?.ml_model_loaded
              ? 'border-cyan-500/40 bg-cyan-950/60 hover:bg-cyan-900/60 text-cyan-200'
              : 'border-amber-500/40 bg-amber-950/60 hover:bg-amber-900/60 text-amber-200'
          }`}
          title="View model evaluation results (ml/artifacts/eval_report.json)"
        >
          <Cpu className="w-3 h-3" />
          {snapshot?.ml_model_loaded ? 'ML + Rules' : 'Rules Only'}
        </button>

        <span
          className={`w-2 h-2 rounded-full ${connected ? 'bg-emerald-400' : 'bg-rose-500'}`}
          title={connected ? 'WebSocket live' : 'Reconnecting...'}
        />

        {!isRunning ? (
          <button
            onClick={onStart}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-100 hover:bg-slate-200 text-white text-xs font-semibold transition"
          >
            {replayStatus === 'completed' ? (
              <RotateCcw className="w-3.5 h-3.5" />
            ) : (
              <Play className="w-3.5 h-3.5" />
            )}{' '}
            {playLabel}
          </button>
        ) : (
          <button
            onClick={onPause}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-100 hover:bg-slate-200 text-white text-xs font-semibold transition"
          >
            <Pause className="w-3.5 h-3.5" /> Pause
          </button>
        )}

        <button
          onClick={onReset}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition"
        >
          <RotateCcw className="w-3.5 h-3.5" /> Reset
        </button>

        <a
          href="/api/report.md"
          download="sentinel-incident-report.md"
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-xs font-medium transition"
        >
          <Download className="w-3.5 h-3.5" /> Report
        </a>
      </div>
    </header>
  );
}
