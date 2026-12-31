import { useState } from 'react';
import { ContainmentDrawer } from './components/ContainmentDrawer';
import { IncidentTimeline } from './components/IncidentTimeline';
import { ModelResultsPanel } from './components/ModelResultsPanel';
import { NetworkGraph } from './components/NetworkGraph';
import { StatusBar } from './components/StatusBar';
import { useReplay } from './hooks/useReplay';
import type { ContainmentOption } from './types/sentinel';

export default function App() {
  const [previewOption, setPreviewOption] = useState<ContainmentOption | null>(null);
  const [showModelResults, setShowModelResults] = useState(false);
  const {
    snapshot,
    connected,
    summarySource,
    start,
    pause,
    reset,
    dismissAlert,
    approveOption,
    undoAction,
    generateSummary,
  } = useReplay();

  return (
    <div className="h-screen w-full flex flex-col bg-slate-950 text-slate-100 overflow-hidden">
      <StatusBar
        snapshot={snapshot}
        connected={connected}
        onStart={start}
        onPause={pause}
        onReset={reset}
        onShowModelResults={() => setShowModelResults(true)}
      />

      <div className="flex-1 flex min-h-0 overflow-hidden">
        <main className="flex-1 min-w-0 h-full">
          <NetworkGraph snapshot={snapshot} previewOption={previewOption} />
        </main>
        <IncidentTimeline
          snapshot={snapshot}
          summarySource={summarySource}
          onDismiss={dismissAlert}
          onGenerateSummary={generateSummary}
        />
      </div>

      <ContainmentDrawer
        snapshot={snapshot}
        onApprove={approveOption}
        onUndo={undoAction}
        onPause={pause}
        onResume={start}
        onHoverOption={setPreviewOption}
      />

      {showModelResults && (
        <ModelResultsPanel onClose={() => setShowModelResults(false)} />
      )}
    </div>
  );
}
