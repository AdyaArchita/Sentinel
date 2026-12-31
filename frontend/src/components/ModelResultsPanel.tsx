import { useEffect, useState } from 'react';
import { X } from 'lucide-react';

interface EvalPerClass {
  class: string;
  support: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
}

interface EvalCandidate {
  class_weighting: string;
  val_macro_f1: number;
  trees: number;
}

interface EvalKnownMiss {
  class: string;
  support: number;
  recall: number;
}

interface EvalReport {
  model: string;
  class_weighting: string;
  trees: number;
  dataset: string;
  split_method: string;
  attempted_policy: string;
  feature_count: number;
  train_rows: number;
  val_rows: number;
  test_rows: number;
  macro_f1: number;
  macro_f1_classes_with_20_plus: number;
  overall_benign_fpr: number;
  overall_attack_miss_rate: number;
  as_deployed?: {
    confidence_threshold: number;
    benign_fpr: number;
    attack_miss_rate: number;
  };
  validation_candidates?: EvalCandidate[];
  per_class: EvalPerClass[];
  known_misses: EvalKnownMiss[];
  training_seconds: number;
}

interface ModelResultsPanelProps {
  onClose: () => void;
}

export function ModelResultsPanel({ onClose }: ModelResultsPanelProps) {
  const [report, setReport] = useState<EvalReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/eval')
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as EvalReport;
      })
      .then((data) => {
        if (active) setReport(data);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load evaluation report');
      });
    return () => {
      active = false;
    };
  }, []);

  const fmtPct = (v: number, digits = 2) => `${(v * 100).toFixed(digits)}%`;

  return (
    <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
      <div className="w-full max-w-4xl max-h-[88vh] rounded-xl border border-slate-700 bg-slate-950 shadow-2xl flex flex-col overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-3 shrink-0">
          <div>
            <h2 className="text-sm font-bold text-slate-100">Model evaluation results</h2>
            <p className="text-[11px] text-slate-400">
              Loaded live from <code>ml/artifacts/eval_report.json</code> via <code>/api/eval</code>
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close model results"
            className="text-slate-400 hover:text-slate-100 p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-xs">
          {error && (
            <div className="rounded border border-rose-500/50 bg-rose-950/60 px-3 py-2 text-rose-200">
              Could not load model evaluation report: {error}
            </div>
          )}

          {!report && !error && (
            <div className="text-slate-400 py-8 text-center">Loading evaluation report…</div>
          )}

          {report && (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5">
                  <div className="text-[10px] text-slate-400">Test rows</div>
                  <div className="text-base font-bold text-slate-100 tabular-nums">
                    {report.test_rows.toLocaleString()}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5">
                  <div className="text-[10px] text-slate-400">Benign flows flagged (FPR)</div>
                  <div className="text-base font-bold text-slate-100 tabular-nums">
                    {fmtPct(report.overall_benign_fpr, 2)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5">
                  <div className="text-[10px] text-slate-400">Attacks missed (raw)</div>
                  <div className="text-base font-bold text-slate-100 tabular-nums">
                    {fmtPct(report.overall_attack_miss_rate, 2)}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900 p-2.5">
                  <div className="text-[10px] text-slate-400">
                    {report.as_deployed
                      ? `Missed at ≥${report.as_deployed.confidence_threshold}`
                      : 'Macro F1'}
                  </div>
                  <div className="text-base font-bold text-slate-100 tabular-nums">
                    {report.as_deployed
                      ? fmtPct(report.as_deployed.attack_miss_rate, 2)
                      : report.macro_f1.toFixed(4)}
                  </div>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 space-y-1 text-[11px] text-slate-300">
                <div>
                  <strong className="text-slate-100">Model:</strong> {report.model} ·{' '}
                  {report.trees} trees · class weighting: <code>{report.class_weighting}</code> ·{' '}
                  {report.feature_count} features
                </div>
                <div>
                  <strong className="text-slate-100">Dataset &amp; split:</strong> {report.dataset} ·{' '}
                  {report.split_method} (train {report.train_rows.toLocaleString()}, val{' '}
                  {report.val_rows.toLocaleString()}, test {report.test_rows.toLocaleString()})
                </div>
                <div>
                  <strong className="text-slate-100">Macro F1:</strong> {report.macro_f1.toFixed(4)}{' '}
                  overall · {report.macro_f1_classes_with_20_plus.toFixed(4)} (classes with ≥20 test
                  rows) · training time {report.training_seconds.toFixed(1)} s
                </div>
                <div>
                  <strong className="text-slate-100">Policy:</strong> {report.attempted_policy}
                </div>
              </div>

              {(() => {
                const knownMisses = report.per_class.filter(
                  (c) => c.class !== 'BENIGN' && c.recall < 0.55,
                );
                if (knownMisses.length === 0) return null;
                return (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 p-2.5 text-[11px] text-amber-200">
                    <strong>Known misses (recall &lt; 55%):</strong>{' '}
                    {knownMisses
                      .map((m) => `${m.class} (recall ${m.recall.toFixed(4)}, support ${m.support})`)
                      .join(' · ')}
                  </div>
                );
              })()}

              <div>
                <h3 className="text-[11px] font-bold text-slate-300 mb-1.5">
                  Per-class test metrics
                </h3>
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left tabular-nums text-[11px]">
                    <thead className="bg-slate-900 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="py-1.5 px-2 font-medium">Class</th>
                        <th className="py-1.5 px-2 font-medium text-right">Support</th>
                        <th className="py-1.5 px-2 font-medium text-right">Precision</th>
                        <th className="py-1.5 px-2 font-medium text-right">Recall</th>
                        <th className="py-1.5 px-2 font-medium text-right">F1</th>
                        <th className="py-1.5 px-2 font-medium text-right">FPR</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.per_class.map((row) => (
                        <tr key={row.class} className="border-b border-slate-800/70 last:border-0">
                          <td className="py-1 px-2 text-slate-200 font-medium">{row.class}</td>
                          <td className="py-1 px-2 text-right text-slate-300">
                            {row.support.toLocaleString()}
                          </td>
                          <td className="py-1 px-2 text-right text-slate-300">
                            {row.precision.toFixed(4)}
                          </td>
                          <td className="py-1 px-2 text-right text-slate-300">
                            {row.recall.toFixed(4)}
                          </td>
                          <td className="py-1 px-2 text-right text-slate-300">
                            {row.f1.toFixed(4)}
                          </td>
                          <td className="py-1 px-2 text-right text-slate-300">
                            {row.fpr.toFixed(6)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {report.validation_candidates && report.validation_candidates.length > 0 && (
                <div>
                  <h3 className="text-[11px] font-bold text-slate-300 mb-1.5">
                    Validation candidates (class weighting)
                  </h3>
                  <div className="flex flex-wrap gap-2">
                    {report.validation_candidates.map((c) => (
                      <div
                        key={c.class_weighting}
                        className={`rounded border px-2.5 py-1.5 text-[11px] tabular-nums ${
                          c.class_weighting === report.class_weighting
                            ? 'border-emerald-500/50 bg-emerald-950/40 text-emerald-200'
                            : 'border-slate-800 bg-slate-900 text-slate-300'
                        }`}
                      >
                        <code>{c.class_weighting}</code>: val macro-F1 {c.val_macro_f1.toFixed(4)} ·{' '}
                        {c.trees} trees
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
