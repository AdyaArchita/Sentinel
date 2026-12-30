import { useCallback, useEffect, useRef, useState } from 'react';
import type { SnapshotResponse } from '../types/sentinel';

export function useReplay() {
  const [snapshot, setSnapshot] = useState<SnapshotResponse | null>(null);
  const [connected, setConnected] = useState(false);
  const [summarySource, setSummarySource] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  const fetchSnapshot = useCallback(async () => {
    try {
      const res = await fetch('/api/snapshot');
      if (res.ok) {
        setSnapshot(await res.json());
      }
    } catch {
      // ignore transient startup errors
    }
  }, []);

  useEffect(() => {
    fetchSnapshot();
    let closed = false;
    let retryTimer: number | undefined;

    const connect = () => {
      if (closed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${proto}//${window.location.host}/ws/replay`);
      wsRef.current = ws;

      ws.onopen = () => setConnected(true);
      ws.onmessage = (evt) => {
        try {
          const data = JSON.parse(evt.data);
          if (data && data.incident) {
            setSnapshot(data as SnapshotResponse);
          }
        } catch {
          // ignore malformed pong
        }
      };
      ws.onclose = () => {
        setConnected(false);
        if (!closed) {
          retryTimer = window.setTimeout(connect, 1500);
        }
      };
      ws.onerror = () => ws.close();
    };

    connect();
    return () => {
      closed = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      wsRef.current?.close();
    };
  }, [fetchSnapshot]);

  const post = useCallback(async (url: string) => {
    setBusy(true);
    try {
      const res = await fetch(url, { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        if (data && data.incident) {
          setSnapshot(data as SnapshotResponse);
        }
        return data;
      }
    } finally {
      setBusy(false);
    }
    return null;
  }, []);

  const start = useCallback(() => post('/api/replay/start'), [post]);
  const pause = useCallback(() => post('/api/replay/pause'), [post]);
  const reset = useCallback(async () => {
    setSummarySource(null);
    return post('/api/replay/reset');
  }, [post]);
  const dismissAlert = useCallback((alertId: string) => post(`/api/alerts/${alertId}/dismiss`), [post]);
  const approveOption = useCallback(async (optionId: string): Promise<string | null> => {
    setBusy(true);
    try {
      const res = await fetch(`/api/containment/${optionId}/approve`, { method: 'POST' });
      if (!res.ok) {
        let msg = `Request failed (HTTP ${res.status})`;
        try {
          const body = await res.json();
          if (body?.detail) msg = String(body.detail);
        } catch {
          // keep HTTP status message
        }
        return msg;
      }
      const data = await res.json();
      if (data && data.incident) {
        setSnapshot(data as SnapshotResponse);
      }
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : 'Network error applying action';
    } finally {
      setBusy(false);
    }
  }, []);
  const undoAction = useCallback(() => post('/api/containment/undo'), [post]);

  const generateSummary = useCallback(async () => {
    const res = await post('/api/summary');
    if (res && res.source) {
      setSummarySource(res.source);
    }
  }, [post]);

  return {
    snapshot,
    connected,
    busy,
    summarySource,
    start,
    pause,
    reset,
    dismissAlert,
    approveOption,
    undoAction,
    generateSummary,
  };
}
