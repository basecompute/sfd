/** Live event tail client (`GET /v1/events/tail`, SSE). */
import { SseParser } from '@/live/sse-parser';
import { fetchTransport, type Transport } from '@/live/stream';
import { RingBuffer } from './ring';
import { rowBytes, toRow, type LiveRow } from './rows';

export type TailFilters = {
  sources?: string[];
  kinds?: string[];
  entityType?: string;
  entityId?: string;
  timeliness?: string;
  q?: string;
};

export type TailState = 'idle' | 'connecting' | 'streaming' | 'reconnecting' | 'paused' | 'hidden' | 'unavailable' | 'unauthorized';

/** The latest `status` item (TailStatusView: counts since this connection opened, current rates). */
export type ServerStatus = {
  elapsedSeconds: number | null;
  matched: number | null;
  delivered: number | null;
  dropped: number | null;
  samplingRatio: number | null;
  arrivalRate: number | null;
  totalRate: number | null;
  deliveredRate: number | null;
  at: number;
};

export type TailSnapshot = {
  state: TailState;
  reason: string | null;
  ringVersion: number;
  rows: number;
  bytes: number;
  scrolledOut: number;
  received: number;
  /** Dropped on the client: over the display budget, pending overflow, oversize, duplicates. */
  clientSampled: number;
  oversize: number;
  duplicates: number;
  serverDropped: number;
  serverStatus: ServerStatus | null;
  limits: Record<string, unknown> | null;
  requestedRate: number | null;
  /** Set when the client lowered the requested rate because it could not keep up. */
  autoReduced: string | null;
  displayRate: number;
  lagMs: number;
  openedAt: number;
};

export type Clock = {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(h: unknown): void;
  frame(fn: () => void): void;
};

const defaultClock: Clock = {
  now: () => performance.now(),
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (h) => globalThis.clearTimeout(h as ReturnType<typeof setTimeout>),
  frame: (fn) => (typeof requestAnimationFrame === 'function' ? requestAnimationFrame(() => fn()) : globalThis.setTimeout(fn, 0)),
};

export type TailOptions = {
  url?: string;
  filters?: TailFilters;
  transport?: Transport;
  clock?: Clock;
  capacity?: number;
  maxBytes?: number;
  displayBudget?: number;
  flushIntervalMs?: number;
  maxMessageChars?: number;
  initialRate?: number | null;
  minRate?: number;
  lagThresholdMs?: number;
  longTaskBudgetMs?: number;
  hiddenGraceMs?: number;
  dedupeWindow?: number;
};

const DEFAULTS = {
  url: '/v1/events/tail',
  capacity: 2_000,
  maxBytes: 4 * 1024 * 1024,
  displayBudget: 40,
  flushIntervalMs: 250,
  maxMessageChars: 1_000_000,
  initialRate: null as number | null,
  minRate: 2,
  lagThresholdMs: 1_000,
  longTaskBudgetMs: 1_500,
  hiddenGraceMs: 5_000,
  dedupeWindow: 5_000,
};

class Stop extends Error {}

let tailForbidden = false;
const forbiddenListeners = new Set<() => void>();
export function markTailForbidden(): void {
  if (tailForbidden) return;
  tailForbidden = true;
  for (const l of forbiddenListeners) l();
}
export const tailForbiddenStore = {
  subscribe: (fn: () => void) => {
    forbiddenListeners.add(fn);
    return () => {
      forbiddenListeners.delete(fn);
    };
  },
  get: () => tailForbidden,
  reset: () => {
    tailForbidden = false;
    for (const l of forbiddenListeners) l();
  },
};

export function tailUrl(base: string, f: TailFilters, rate: number | null): string {
  const p = new URLSearchParams();
  for (const s of f.sources ?? []) p.append('source', s);
  for (const k of f.kinds ?? []) p.append('kind', k);
  if (f.entityType && f.entityId) {
    p.set('entity_type', f.entityType);
    p.set('entity_id', f.entityId);
  }
  if (f.timeliness) p.append('timeliness', f.timeliness);
  if (f.q) p.set('q', f.q.slice(0, 100));
  if (rate !== null) p.set('max_rate', String(Math.max(1, Math.round(rate))));
  const qs = p.toString();
  return qs ? `${base}?${qs}` : base;
}

export class LiveTail {
  readonly ring: RingBuffer<LiveRow>;
  private readonly o: Required<Omit<TailOptions, 'filters' | 'transport' | 'clock'>>;
  private readonly transport: Transport;
  private readonly clock: Clock;
  private filters: TailFilters;
  private pending: LiveRow[] = [];
  private flushTimer: unknown = null;
  private flushScheduled = false;
  private flushDueAt = 0;
  private lastFlushAt = 0;
  private abort: AbortController | null = null;
  private generation = 0;
  private retryTimer: unknown = null;
  private hiddenTimer: unknown = null;
  private retryDelay = 1_000;
  private tokens: number;
  private tokenAt: number;
  private seq = 0;
  private recentIds = new Set<string>();
  private recentOrder: string[] = [];
  private droppedBefore = 0;
  private droppedNow = 0;
  private behindCount = 0;
  private longTaskMs: { at: number; ms: number }[] = [];
  private observer: PerformanceObserver | null = null;
  private displayedTimes: number[] = [];
  private listeners = new Set<() => void>();
  private snap: TailSnapshot;
  private disposed = false;

  constructor(options: TailOptions = {}) {
    this.o = { ...DEFAULTS, ...options };
    this.transport = options.transport ?? fetchTransport;
    this.clock = options.clock ?? defaultClock;
    this.filters = options.filters ?? {};
    this.ring = new RingBuffer<LiveRow>(this.o.capacity, this.o.maxBytes);
    this.tokens = this.o.displayBudget;
    this.tokenAt = this.clock.now();
    this.snap = {
      state: 'idle',
      reason: null,
      ringVersion: 0,
      rows: 0,
      bytes: 0,
      scrolledOut: 0,
      received: 0,
      clientSampled: 0,
      oversize: 0,
      duplicates: 0,
      serverDropped: 0,
      serverStatus: null,
      limits: null,
      requestedRate: this.o.initialRate,
      autoReduced: null,
      displayRate: 0,
      lagMs: 0,
      openedAt: this.clock.now(),
    };
    this.observeLongTasks();
  }

  subscribe = (fn: () => void): (() => void) => {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };

  getSnapshot = (): TailSnapshot => this.snap;

  private update(patch: Partial<TailSnapshot>): void {
    this.snap = { ...this.snap, ...patch };
    for (const l of this.listeners) l();
  }

  start(): void {
    if (this.disposed) return;
    this.clearRetry();
    this.update({ state: 'connecting', reason: null });
    void this.connect();
  }

  pause(reason = 'Paused by you.'): void {
    this.stopStream();
    if (this.pending.length) {
      if (this.flushTimer !== null) this.clock.clearTimeout(this.flushTimer);
      this.flushTimer = null;
      this.flush();
    }
    this.update({ state: 'paused', reason });
  }

  resume(): void {
    this.update({ autoReduced: this.snap.autoReduced });
    this.start();
  }

  setFilters(f: TailFilters): void {
    this.filters = f;
    this.pending = [];
    this.ring.clear();
    this.recentIds.clear();
    this.recentOrder = [];
    this.update({ ringVersion: this.ring.version, rows: 0, bytes: 0 });
    if (this.snap.state !== 'paused' && this.snap.state !== 'hidden') this.start();
  }

  setHidden(hidden: boolean): void {
    if (hidden) {
      if (this.hiddenTimer !== null || this.snap.state === 'paused') return;
      this.hiddenTimer = this.clock.setTimeout(() => {
        this.hiddenTimer = null;
        this.stopStream();
        this.update({ state: 'hidden', reason: 'Stopped while the tab was in the background.' });
      }, this.o.hiddenGraceMs);
    } else {
      if (this.hiddenTimer !== null) {
        this.clock.clearTimeout(this.hiddenTimer);
        this.hiddenTimer = null;
      }
      if (this.snap.state === 'hidden') this.start();
    }
  }

  dispose(): void {
    this.disposed = true;
    this.stopStream();
    if (this.hiddenTimer !== null) this.clock.clearTimeout(this.hiddenTimer);
    if (this.flushTimer !== null) this.clock.clearTimeout(this.flushTimer);
    this.observer?.disconnect();
    this.pending = [];
    this.ring.clear();
    this.listeners.clear();
  }

  private stopStream(): void {
    this.generation++;
    this.abort?.abort(new Stop('stopped'));
    this.abort = null;
    this.clearRetry();
  }

  private clearRetry(): void {
    if (this.retryTimer !== null) this.clock.clearTimeout(this.retryTimer);
    this.retryTimer = null;
  }

  get connected(): boolean {
    return this.abort !== null;
  }

  private async connect(): Promise<void> {
    if (this.disposed) return;
    this.stopStream();
    this.droppedBefore += this.droppedNow;
    this.droppedNow = 0;
    const gen = this.generation;
    const ctrl = new AbortController();
    this.abort = ctrl;
    const parser = new SseParser(
      {
        onMessage: (m) => {
          if (gen === this.generation) this.onMessage(m.event, m.data);
        },
        onOversize: () => {
          if (gen === this.generation) this.snap.oversize++;
        },
      },
      this.o.maxMessageChars,
    );
    try {
      const res = await this.transport({ url: tailUrl(this.o.url, this.filters, this.snap.requestedRate), lastEventId: null, signal: ctrl.signal });
      if (gen !== this.generation) return;
      if (res.status === 401) {
        this.abort = null;
        this.update({ state: 'unauthorized', reason: 'Your session has ended.' });
        return;
      }
      if (res.status === 403) {
        this.abort = null;
        markTailForbidden();
        this.update({ state: 'unavailable', reason: 'This server does not let your role open the live view (it is configured per deployment). Ask an administrator if you need it.' });
        return;
      }
      if ([404, 405, 501].includes(res.status)) {
        this.abort = null;
        this.update({ state: 'unavailable', reason: 'This server does not offer the live view.' });
        return;
      }
      if (res.status === 429) {
        this.abort = null;
        this.update({ state: 'paused', reason: 'Too many live views are open: the server allows two per person at a time (for example, this view is open in other tabs or windows). Close one, then resume.' });
        return;
      }
      if (res.status < 200 || res.status >= 300 || !res.contentType?.startsWith('text/event-stream')) throw new Error(`HTTP ${String(res.status)}`);
      this.retryDelay = 1_000;
      this.update({ state: 'streaming', reason: null });
      for await (const chunk of res.body) {
        if (gen !== this.generation) return;
        parser.push(chunk);
      }
      throw new Error('closed');
    } catch (err) {
      if (gen !== this.generation || err instanceof Stop || ctrl.signal.reason instanceof Stop) return;
      this.abort = null;
      this.update({ state: 'reconnecting', reason: 'Connection lost; reconnecting with a fresh backfill.' });
      this.retryTimer = this.clock.setTimeout(() => {
        this.retryTimer = null;
        if (!this.disposed) void this.connect();
      }, this.retryDelay);
      this.retryDelay = Math.min(30_000, this.retryDelay * 2);
    }
  }

  private onMessage(event: string, data: string): void {
    if (event === 'heartbeat' || event === 'ping') return;
    let payload: unknown;
    try {
      payload = JSON.parse(data);
    } catch {
      return;
    }
    const o = payload && typeof payload === 'object' ? (payload as Record<string, unknown>) : {};
    const n = (k: string) => (typeof o[k] === 'number' && Number.isFinite(o[k]) ? o[k] : null);
    if (event === 'ready') {
      const limits = (o.limits && typeof o.limits === 'object' ? o.limits : {}) as Record<string, unknown>;
      const max = typeof limits.max_events_per_second === 'number' ? limits.max_events_per_second : null;
      const requested = this.snap.requestedRate;
      this.update({ limits: o, requestedRate: max !== null && (requested === null || requested > max) ? max : requested });
      return;
    }
    if (event === 'status') {
      const matched = n('matched');
      const delivered = n('delivered');
      const notDelivered = matched !== null && delivered !== null ? Math.max(0, matched - delivered) : (n('dropped') ?? 0);
      this.droppedNow = Math.max(this.droppedNow, notDelivered);
      this.update({
        serverStatus: {
          elapsedSeconds: n('elapsed_seconds'),
          matched,
          delivered,
          dropped: n('dropped'),
          samplingRatio: n('sampling_ratio'),
          arrivalRate: n('source_rate_per_second'),
          totalRate: n('source_total_rate_per_second'),
          deliveredRate: n('delivered_rate_per_second'),
          at: this.clock.now(),
        },
        serverDropped: this.droppedBefore + this.droppedNow,
      });
      return;
    }
    if (event !== 'events' && event !== 'backfill') return;
    if (!Array.isArray(o.items)) return;
    const now = this.clock.now();
    for (const raw of o.items as unknown[]) this.receive(raw, now);
    this.scheduleFlush();
  }

  private receive(raw: unknown, now: number): void {
    this.snap.received++;
    const id = raw && typeof raw === 'object' ? (raw as Record<string, unknown>).event_id : undefined;
    if (typeof id === 'string' && id.length <= 200) {
      if (this.recentIds.has(id)) {
        this.snap.duplicates++;
        return;
      }
      this.recentIds.add(id);
      this.recentOrder.push(id);
      if (this.recentOrder.length > this.o.dedupeWindow) this.recentIds.delete(this.recentOrder.shift()!);
    }
    const elapsed = (now - this.tokenAt) / 1000;
    this.tokenAt = now;
    this.tokens = Math.min(this.o.displayBudget, this.tokens + elapsed * this.o.displayBudget);
    if (this.tokens < 1) {
      this.snap.clientSampled++;
      return;
    }
    this.tokens -= 1;
    if (this.pending.length >= this.o.displayBudget * 2) {
      this.pending.shift();
      this.snap.clientSampled++;
    }
    this.pending.push(toRow(raw, this.seq++, now));
  }

  private scheduleFlush(): void {
    if (this.flushScheduled) return;
    this.flushScheduled = true;
    const wait = Math.max(0, this.lastFlushAt + this.o.flushIntervalMs - this.clock.now());
    this.flushDueAt = this.clock.now() + wait;
    this.flushTimer = this.clock.setTimeout(() => {
      this.flushTimer = null;
      this.clock.frame(() => this.flush());
    }, wait);
  }

  flush(): void {
    this.flushScheduled = false;
    if (this.disposed) return;
    const now = this.clock.now();
    this.lastFlushAt = now;
    let lag = Math.max(0, now - this.flushDueAt - 50);
    for (const r of this.pending) {
      lag = Math.max(lag, now - r.receivedAt);
      this.ring.push(r, rowBytes(r));
      this.displayedTimes.push(now);
    }
    this.pending = [];
    const cutoff = now - 5_000;
    while (this.displayedTimes.length && this.displayedTimes[0]! < cutoff) this.displayedTimes.shift();
    this.update({
      ringVersion: this.ring.version,
      rows: this.ring.size,
      bytes: this.ring.bytes,
      scrolledOut: this.ring.evicted,
      displayRate: this.displayedTimes.length / 5,
      lagMs: lag,
    });
    this.checkOverload(lag, now);
  }

  private observeLongTasks(): void {
    if (typeof PerformanceObserver === 'undefined') return;
    try {
      if (!PerformanceObserver.supportedEntryTypes.includes('longtask')) return;
      this.observer = new PerformanceObserver((list) => {
        const now = this.clock.now();
        for (const e of list.getEntries()) this.longTaskMs.push({ at: now, ms: e.duration });
        while (this.longTaskMs.length > 200) this.longTaskMs.shift();
      });
      this.observer.observe({ type: 'longtask', buffered: false });
    } catch {
      this.observer = null;
    }
  }

  reportLongTask(ms: number): void {
    this.longTaskMs.push({ at: this.clock.now(), ms });
  }

  private checkOverload(lag: number, now: number): void {
    if (this.snap.state !== 'streaming') return;
    const recentLong = this.longTaskMs.filter((t) => t.at >= now - 5_000).reduce((n, t) => n + t.ms, 0);
    const behind = lag > this.o.lagThresholdMs || recentLong > this.o.longTaskBudgetMs;
    this.behindCount = behind ? this.behindCount + 1 : 0;
    if (this.behindCount < 3) return;
    this.behindCount = 0;
    this.longTaskMs = [];
    const current = this.snap.requestedRate ?? 20;
    if (current <= this.o.minRate) {
      this.pause('Paused automatically: this browser could not keep up even at the lowest rate. Resume when you are ready, or narrow the filters.');
      return;
    }
    const next = Math.max(this.o.minRate, Math.floor(current / 2));
    this.update({
      requestedRate: next,
      autoReduced: `This browser fell behind, so the requested rate was lowered from ${String(current)} to ${String(next)} events per second.`,
    });
    void this.connect();
  }
}
