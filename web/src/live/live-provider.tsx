/** Connects the live stream to TanStack Query: events carry references, not content, so each event invalidates the queries it affects and they refetch from the API. */
import { useQueryClient, type QueryClient, type QueryKey } from '@tanstack/react-query';
import * as React from 'react';
import { LiveStream, type LiveEvent, type LiveStatus } from './stream';
import { invalidationsFor } from './invalidation';

export const POLL_INTERVAL_MS = 15_000;

type LiveContextValue = {
  status: LiveStatus;
  reconnect: () => void;
  subscribe: (fn: (e: LiveEvent) => void) => () => void;
};

const initialStatus: LiveStatus = {
  state: 'idle',
  lastMessageAt: null,
  lastEventAt: null,
  connectedAt: null,
  disconnectedAt: null,
  failures: 0,
  nextAttemptAt: null,
  cursor: null,
  reason: null,
};

const LiveContext = React.createContext<LiveContextValue>({
  status: initialStatus,
  reconnect: () => undefined,
  subscribe: () => () => undefined,
});

export function applyLiveEvent(client: QueryClient, event: LiveEvent): void {
  for (const key of invalidationsFor(event)) {
    void client.invalidateQueries({ queryKey: key });
  }
}

/** Coalesces invalidations: routine finding updates arrive in bursts at 5-minute event-time bucket boundaries, and one refetch per event would be a storm. */
export class InvalidationBatcher {
  private keys = new Map<string, QueryKey>();
  private timer: ReturnType<typeof setTimeout> | null = null;
  private first = 0;
  constructor(
    private readonly flushFn: (keys: QueryKey[]) => void,
    private readonly debounceMs = 250,
    private readonly maxWaitMs = 1500,
  ) {}
  add(keys: QueryKey[]): void {
    if (this.keys.size === 0) this.first = Date.now();
    for (const k of keys) this.keys.set(JSON.stringify(k), k);
    if (this.timer) clearTimeout(this.timer);
    const wait = Math.max(0, Math.min(this.debounceMs, this.maxWaitMs - (Date.now() - this.first)));
    this.timer = setTimeout(() => this.flush(), wait);
  }
  flush(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const all = [...this.keys.values()];
    this.keys.clear();
    const covered = (k: QueryKey) => all.some((p) => p !== k && p.length < k.length && p.every((seg, i) => JSON.stringify(seg) === JSON.stringify(k[i])));
    const out = all.filter((k) => !covered(k));
    if (out.length) this.flushFn(out);
  }
  cancel(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.keys.clear();
  }
}

export function LiveProvider({
  url = '/v1/events/stream',
  enabled,
  onUnauthorized,
  children,
  streamFactory,
}: {
  url?: string;
  enabled: boolean;
  onUnauthorized: () => void;
  children: React.ReactNode;
  streamFactory?: (opts: ConstructorParameters<typeof LiveStream>[0]) => LiveStream;
}) {
  const client = useQueryClient();
  const [status, setStatus] = React.useState<LiveStatus>(initialStatus);
  const streamRef = React.useRef<LiveStream | null>(null);
  const listeners = React.useRef(new Set<(e: LiveEvent) => void>());
  const unauthorizedRef = React.useRef(onUnauthorized);
  unauthorizedRef.current = onUnauthorized;

  React.useEffect(() => {
    if (!enabled) return;
    const make = streamFactory ?? ((o) => new LiveStream(o));
    const batcher = new InvalidationBatcher((keys) => {
      for (const key of keys) void client.invalidateQueries({ queryKey: key });
    });
    const stream = make({
      url,
      onEvent: (e) => {
        batcher.add(invalidationsFor(e));
        for (const l of listeners.current) l(e);
      },
      onReset: () => {
        void client.invalidateQueries({ type: 'active' });
        void client.invalidateQueries({ type: 'inactive', refetchType: 'none' });
      },
      onReconnect: () => {
        void client.invalidateQueries({ type: 'active' });
      },
      onReady: (_data, { resumed }) => {
        if (resumed) return;
        const readyAt = Date.now();
        void client.invalidateQueries({ type: 'active', predicate: (q) => q.state.dataUpdatedAt < readyAt });
      },
      onStatus: (s) => {
        setStatus(s);
        if (s.state === 'unauthorized') unauthorizedRef.current();
      },
    });
    streamRef.current = stream;
    stream.start();
    const online = () => stream.reconnectNow();
    window.addEventListener('online', online);
    return () => {
      window.removeEventListener('online', online);
      batcher.cancel();
      stream.stop();
      streamRef.current = null;
    };
  }, [enabled, url, client, streamFactory]);

  const polling = enabled && status.state !== 'live' && status.state !== 'idle' && status.state !== 'unauthorized';
  React.useEffect(() => {
    if (!polling) return;
    const t = setInterval(() => {
      if (document.visibilityState === 'hidden') return;
      void client.invalidateQueries({ type: 'active' });
    }, POLL_INTERVAL_MS);
    return () => clearInterval(t);
  }, [polling, client]);

  const subscribe = React.useCallback((fn: (e: LiveEvent) => void) => {
    listeners.current.add(fn);
    return () => {
      listeners.current.delete(fn);
    };
  }, []);
  const reconnect = React.useCallback(() => streamRef.current?.reconnectNow(), []);
  const value = React.useMemo<LiveContextValue>(() => ({ status, reconnect, subscribe }), [status, reconnect, subscribe]);
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}

export function useLive(): LiveContextValue {
  return React.useContext(LiveContext);
}

/** True when data on screen is being kept current (live stream or working poll). */
export function isCurrent(status: LiveStatus): boolean {
  return status.state === 'live' || status.state === 'polling';
}
