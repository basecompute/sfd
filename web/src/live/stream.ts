/** Live update client for `GET /v1/events/stream`. */

import { SseParser, type SseMessage } from './sse-parser';

export type ConnectionState =
  | 'idle'
  | 'connecting'
  | 'live'
  | 'reconnecting'
  | 'polling'
  | 'offline'
  | 'unauthorized';

export type LiveStatus = {
  state: ConnectionState;
  lastMessageAt: number | null;
  lastEventAt: number | null;
  connectedAt: number | null;
  disconnectedAt: number | null;
  failures: number;
  nextAttemptAt: number | null;
  cursor: string | null;
  reason: string | null;
};

export type LiveEvent = {
  type: string;
  id: string | null;
  sequence: number | null;
  data: unknown;
};

export type TransportResponse = {
  status: number;
  contentType: string | null;
  body: AsyncIterable<string>;
};

export type Transport = (request: {
  url: string;
  lastEventId: string | null;
  signal: AbortSignal;
}) => Promise<TransportResponse>;

export type Scheduler = {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  random(): number;
};

export type LiveStreamOptions = {
  url: string;
  transport?: Transport;
  scheduler?: Scheduler;
  /** Event names that are heartbeats rather than data (comment lines always are). */
  heartbeatEvents?: readonly string[];
  resetEvents?: readonly string[];
  readyEvents?: readonly string[];
  heartbeatTimeoutMs?: number;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  /** Failures before the state reads `offline` rather than `reconnecting`. */
  offlineAfterFailures?: number;
  dedupeWindow?: number;
  initialCursor?: string | null;
  onEvent: (event: LiveEvent) => void;
  onReset: (event: LiveEvent) => void;
  onStatus?: (status: LiveStatus) => void;
  onReconnect?: () => void;
  onReady?: (data: unknown, info: { resumed: boolean }) => void;
};

const defaultScheduler: Scheduler = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (h) => globalThis.clearTimeout(h as ReturnType<typeof setTimeout>),
  random: () => Math.random(),
};

/** `fetch`-based transport; same-origin cookies, `Last-Event-ID` for resume. */
export const fetchTransport: Transport = async ({ url, lastEventId, signal }) => {
  const headers: Record<string, string> = { Accept: 'text/event-stream', 'Cache-Control': 'no-cache' };
  if (lastEventId) headers['Last-Event-ID'] = lastEventId;
  const res = await fetch(url, { headers, credentials: 'same-origin', signal, cache: 'no-store' });
  const body = res.body;
  async function* chunks(): AsyncIterable<string> {
    if (!body) return;
    const reader = body.pipeThrough(new TextDecoderStream()).getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        if (value) yield value;
      }
    } finally {
      reader.releaseLock();
    }
  }
  return { status: res.status, contentType: res.headers.get('content-type'), body: chunks() };
};

class StreamUnavailable extends Error {}
class Unauthorized extends Error {}
class HeartbeatTimeout extends Error {}

export function sequenceOf(id: string | null, data: unknown): number | null {
  if (id !== null && /^\d{1,15}$/.test(id)) return Number(id);
  if (data && typeof data === 'object') {
    const seq = (data as Record<string, unknown>).sequence ?? (data as Record<string, unknown>).seq;
    if (typeof seq === 'number' && Number.isSafeInteger(seq)) return seq;
  }
  return null;
}

function positionField(data: unknown, key: string): string | null {
  if (!data || typeof data !== 'object') return null;
  const v = (data as Record<string, unknown>)[key];
  if (typeof v === 'string' && v !== '') return v;
  if (typeof v === 'number' && Number.isSafeInteger(v)) return String(v);
  return null;
}

function numberField(data: unknown, key: string): number | null {
  if (!data || typeof data !== 'object') return null;
  const v = (data as Record<string, unknown>)[key];
  return typeof v === 'number' && Number.isSafeInteger(v) ? v : null;
}

export class LiveStream {
  private readonly opts: Required<
    Omit<LiveStreamOptions, 'onStatus' | 'onReconnect' | 'onReady' | 'initialCursor'>
  > &
    Pick<LiveStreamOptions, 'onStatus' | 'onReconnect' | 'onReady'>;
  private status: LiveStatus;
  private abort: AbortController | null = null;
  private retryTimer: unknown = null;
  private watchdog: unknown = null;
  private running = false;
  private generation = 0;
  private lastSequence: number | null = null;
  private recentIds: string[] = [];
  private recentIdSet = new Set<string>();
  private serverRetryMs: number | null = null;
  private everLive = false;
  private resumed = false;
  private serverHeartbeatTimeoutMs: number | null = null;

  constructor(options: LiveStreamOptions) {
    this.opts = {
      transport: fetchTransport,
      scheduler: defaultScheduler,
      heartbeatEvents: ['heartbeat', 'ping'],
      resetEvents: ['reset'],
      readyEvents: ['ready'],
      heartbeatTimeoutMs: 45_000,
      initialBackoffMs: 1_000,
      maxBackoffMs: 30_000,
      offlineAfterFailures: 3,
      dedupeWindow: 2_000,
      ...options,
    };
    this.status = {
      state: 'idle',
      lastMessageAt: null,
      lastEventAt: null,
      connectedAt: null,
      disconnectedAt: null,
      failures: 0,
      nextAttemptAt: null,
      cursor: options.initialCursor ?? null,
      reason: null,
    };
    if (this.status.cursor) this.lastSequence = sequenceOf(this.status.cursor, null);
  }

  getStatus(): LiveStatus {
    return this.status;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.setStatus({ state: 'connecting', reason: null });
    void this.connect();
  }

  stop(): void {
    this.running = false;
    this.generation++;
    this.abort?.abort();
    this.abort = null;
    this.clearTimers();
    this.setStatus({ state: 'idle', nextAttemptAt: null });
  }

  reconnectNow(): void {
    if (!this.running) {
      this.start();
      return;
    }
    if (this.status.state === 'live' || this.status.state === 'connecting') return;
    this.clearTimers();
    void this.connect();
  }

  private clearTimers(): void {
    const s = this.opts.scheduler;
    if (this.retryTimer !== null) s.clearTimeout(this.retryTimer);
    if (this.watchdog !== null) s.clearTimeout(this.watchdog);
    this.retryTimer = null;
    this.watchdog = null;
  }

  private setStatus(patch: Partial<LiveStatus>): void {
    this.status = { ...this.status, ...patch };
    this.opts.onStatus?.(this.status);
  }

  private armWatchdog(gen: number, controller: AbortController): void {
    const s = this.opts.scheduler;
    if (this.watchdog !== null) s.clearTimeout(this.watchdog);
    this.watchdog = s.setTimeout(() => {
      if (gen !== this.generation) return;
      controller.abort(new HeartbeatTimeout('No heartbeat received'));
    }, this.serverHeartbeatTimeoutMs ?? this.opts.heartbeatTimeoutMs);
  }

  private async connect(): Promise<void> {
    const gen = ++this.generation;
    const controller = new AbortController();
    this.abort = controller;
    const s = this.opts.scheduler;
    let reachedLive = false;
    const parser = new SseParser({
      onComment: () => {
        /* heartbeat comment: bytes already counted */
      },
      onMessage: (m) => this.handleMessage(m),
    });
    try {
      this.armWatchdog(gen, controller);
      this.resumed = this.status.cursor !== null;
      const res = await this.opts.transport({
        url: this.opts.url,
        lastEventId: this.status.cursor,
        signal: controller.signal,
      });
      if (gen !== this.generation) return;
      if (res.status === 401) throw new Unauthorized('Session expired');
      if ([404, 405, 501].includes(res.status)) {
        throw new StreamUnavailable(`Live stream not offered (HTTP ${res.status})`);
      }
      if (res.status < 200 || res.status >= 300) {
        throw new Error(`Live stream refused (HTTP ${res.status})`);
      }
      if (!res.contentType?.toLowerCase().startsWith('text/event-stream')) {
        throw new StreamUnavailable('Live stream returned an unexpected content type');
      }
      const now = s.now();
      reachedLive = true;
      const wasLost = this.everLive && this.status.disconnectedAt !== null;
      this.everLive = true;
      this.setStatus({
        state: 'live',
        connectedAt: now,
        lastMessageAt: now,
        disconnectedAt: null,
        failures: 0,
        nextAttemptAt: null,
        reason: null,
      });
      if (wasLost) this.opts.onReconnect?.();
      this.armWatchdog(gen, controller);
      for await (const chunk of res.body) {
        if (gen !== this.generation) return;
        this.setStatus({ lastMessageAt: s.now() });
        this.armWatchdog(gen, controller);
        parser.push(chunk);
      }
      if (gen !== this.generation) return;
      throw new Error('Live stream closed by the server');
    } catch (err) {
      if (gen !== this.generation || !this.running) return;
      parser.reset();
      if (this.watchdog !== null) s.clearTimeout(this.watchdog);
      this.watchdog = null;
      const reason: unknown = controller.signal.aborted ? (controller.signal.reason as unknown) : err;
      this.handleFailure(reason, reachedLive);
    }
  }

  private handleFailure(err: unknown, reachedLive: boolean): void {
    const s = this.opts.scheduler;
    const now = s.now();
    const disconnectedAt = this.status.disconnectedAt ?? now;
    if (err instanceof Unauthorized) {
      this.running = false;
      this.setStatus({ state: 'unauthorized', disconnectedAt, reason: err.message, nextAttemptAt: null });
      return;
    }
    const failures = reachedLive ? 1 : this.status.failures + 1;
    const unavailable = err instanceof StreamUnavailable;
    const base = this.serverRetryMs ?? this.opts.initialBackoffMs;
    const cap = this.opts.maxBackoffMs;
    const exp = Math.min(cap, base * 2 ** Math.min(failures - 1, 16));
    // Full jitter, but never less than half the base so a flapping server is not hammered.
    const delay = unavailable ? cap : Math.max(base / 2, Math.round(s.random() * exp));
    let state: ConnectionState;
    if (unavailable) state = 'polling';
    else if (failures >= this.opts.offlineAfterFailures) state = 'offline';
    else state = 'reconnecting';
    const reason =
      err instanceof HeartbeatTimeout
        ? 'No heartbeat from the server'
        : err instanceof Error
          ? err.name === 'TypeError'
            ? 'Server unreachable'
            : err.message
          : 'Connection lost';
    this.setStatus({ state, failures, disconnectedAt, nextAttemptAt: now + delay, reason, connectedAt: null });
    this.retryTimer = s.setTimeout(() => {
      this.retryTimer = null;
      if (this.running) void this.connect();
    }, delay);
  }

  private handleMessage(m: SseMessage): void {
    if (m.retry !== null) this.serverRetryMs = m.retry;
    if (this.opts.heartbeatEvents.includes(m.event)) {
      try {
        const at = m.data ? positionField(JSON.parse(m.data), 'cursor') : null;
        if (at !== null && !/^\d{1,15}$/.test(at)) this.setStatus({ cursor: at });
      } catch {
        // Not JSON: a plain liveness signal.
      }
      return;
    }
    let data: unknown = m.data;
    if (m.data !== '') {
      try {
        data = JSON.parse(m.data);
      } catch {
        data = m.data;
      }
    }

    if (this.opts.readyEvents.includes(m.event)) {
      const hb = numberField(data, 'heartbeat_seconds');
      if (hb !== null && hb > 0) {
        this.serverHeartbeatTimeoutMs = Math.max(15_000, hb * 3_000);
      }
      if (!this.resumed) {
        const cursor = positionField(data, 'cursor') ?? positionField(data, 'head');
        if (cursor !== null) {
          this.lastSequence = sequenceOf(cursor, null);
          this.setStatus({ cursor });
        }
      }
      this.opts.onReady?.(data, { resumed: this.resumed });
      return;
    }

    const sequence = sequenceOf(m.id, data);
    const event: LiveEvent = { type: m.event, id: m.id, sequence, data };

    if (this.opts.resetEvents.includes(m.event)) {
      const head = m.id !== null && m.id !== '' ? m.id : (positionField(data, 'head') ?? positionField(data, 'cursor'));
      this.lastSequence = head !== null ? sequenceOf(head, null) : null;
      this.recentIds = [];
      this.recentIdSet.clear();
      this.setStatus({ cursor: head, lastEventAt: this.opts.scheduler.now() });
      this.opts.onReset(event);
      return;
    }

    if (sequence !== null) {
      if (this.lastSequence !== null && sequence <= this.lastSequence) return;
      this.lastSequence = sequence;
    } else if (m.id !== null && m.id !== '') {
      if (this.recentIdSet.has(m.id)) return;
      this.recentIds.push(m.id);
      this.recentIdSet.add(m.id);
      if (this.recentIds.length > this.opts.dedupeWindow) {
        const old = this.recentIds.shift();
        if (old !== undefined) this.recentIdSet.delete(old);
      }
    }
    this.setStatus({
      cursor: m.id !== null && m.id !== '' ? m.id : this.status.cursor,
      lastEventAt: this.opts.scheduler.now(),
    });
    this.opts.onEvent(event);
  }
}
