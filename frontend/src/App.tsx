import { ContainmentDrawer } from './components/ContainmentDrawer';
import { IncidentTimeline } from './components/IncidentTimeline';
import { NetworkGraph } from './components/NetworkGraph';
import { StatusBar } from './components/StatusBar';
import { useReplay } from './hooks/useReplay';

export default function App() {
  const {
    snapshot,
    connected,
    summarySource,
    start,
    pause,
    reset,
    dismissAlert,
    approveOption,
    generateSummary,
  } = useReplay();

  return (
    <div className="h-screen w-screen flex flex-col bg-slate-950 text-slate-100 overflow-hidden">
      <StatusBar
        snapshot={snapshot}
        connected={connected}
        onStart={start}
        onPause={pause}
        onReset={reset}
      />

      <div className="flex-1 flex min-h-0 overflow-hidden">
        <main className="flex-1 min-w-0 h-full">
          <NetworkGraph snapshot={snapshot} />
        </main>
        <IncidentTimeline
          snapshot={snapshot}
          summarySource={summarySource}
          onDismiss={dismissAlert}
          onGenerateSummary={generateSummary}
        />
      </div>

      <ContainmentDrawer snapshot={snapshot} onApprove={approveOption} />
    </div>
  );
}
