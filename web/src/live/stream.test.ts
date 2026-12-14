import { describe, expect, it, vi } from 'vitest';
import { SseParser, type SseMessage } from './sse-parser';
import { LiveStream, type LiveEvent, type LiveStatus, type Scheduler, type Transport } from './stream';

type Pending = { resolve: (chunk: IteratorResult<string>) => void; reject: (err: unknown) => void };

class FakeConnection {
  private queue: string[] = [];
  private waiting: Pending | null = null;
  private closed = false;
  constructor(
    readonly lastEventId: string | null,
    readonly signal: AbortSignal,
  ) {
    signal.addEventListener('abort', () => {
      const w = this.waiting;
      this.waiting = null;
      w?.reject(signal.reason ?? new Error('aborted'));
    });
  }
  send(chunk: string): void {
    if (this.waiting) {
      const w = this.waiting;
      this.waiting = null;
      w.resolve({ value: chunk, done: false });
    } else this.queue.push(chunk);
  }
  event(type: string, id: string | null, data: unknown): void {
    this.send(`${id !== null ? `id: ${id}\n` : ''}event: ${type}\ndata: ${JSON.stringify(data)}\n\n`);
  }
  close(): void {
    this.closed = true;
    if (this.waiting) {
      const w = this.waiting;
      this.waiting = null;
      w.resolve({ value: undefined, done: true });
    }
  }
  body(): AsyncIterable<string> {
    return {
      [Symbol.asyncIterator]: () => ({
        next: () => {
          if (this.signal.aborted) return Promise.reject(this.signal.reason);
          const next = this.queue.shift();
          if (next !== undefined) return Promise.resolve({ value: next, done: false });
          if (this.closed) return Promise.resolve({ value: undefined, done: true });
          return new Promise<IteratorResult<string>>((resolve, reject) => {
            this.waiting = { resolve, reject };
          });
        },
      }),
    };
  }
}

type Behaviour = { kind: 'stream' } | { kind: 'status'; status: number; contentType?: string } | { kind: 'network-error' };

class FakeEventSourceServer {
  connections: FakeConnection[] = [];
  behaviours: Behaviour[] = [];
  transport: Transport = async ({ lastEventId, signal }) => {
    const b = this.behaviours.shift() ?? { kind: 'stream' };
    if (b.kind === 'network-error') throw new TypeError('Failed to fetch');
    const conn = new FakeConnection(lastEventId, signal);
    this.connections.push(conn);
    if (b.kind === 'status') {
      conn.close();
      return { status: b.status, contentType: b.contentType ?? 'application/json', body: conn.body() };
    }
    return { status: 200, contentType: 'text/event-stream; charset=utf-8', body: conn.body() };
  };
  get last(): FakeConnection {
    const c = this.connections.at(-1);
    if (!c) throw new Error('no connection');
    return c;
  }
}

class FakeScheduler implements Scheduler {
  t = 1_000_000;
  timers = new Map<number, { at: number; fn: () => void }>();
  private nextId = 1;
  now = () => this.t;
  random = () => 1;
  setTimeout = (fn: () => void, ms: number) => {
    const id = this.nextId++;
    this.timers.set(id, { at: this.t + ms, fn });
    return id;
  };
  clearTimeout = (h: unknown) => {
    this.timers.delete(h as number);
  };
  async advance(ms: number): Promise<void> {
    const target = this.t + ms;
    for (;;) {
      await flush();
      const due = [...this.timers.entries()].filter(([, v]) => v.at <= target).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      this.timers.delete(due[0]);
      this.t = due[1].at;
      due[1].fn();
    }
    this.t = target;
    await flush();
  }
}

async function flush(): Promise<void> {
  for (let i = 0; i < 20; i++) await Promise.resolve();
}

function setup(overrides: Partial<ConstructorParameters<typeof LiveStream>[0]> = {}) {
  const server = new FakeEventSourceServer();
  const scheduler = new FakeScheduler();
  const events: LiveEvent[] = [];
  const resets: LiveEvent[] = [];
  const statuses: LiveStatus[] = [];
  const onReconnect = vi.fn();
  const stream = new LiveStream({
    url: '/v1/events/stream',
    transport: server.transport,
    scheduler,
    heartbeatTimeoutMs: 30_000,
    initialBackoffMs: 1_000,
    maxBackoffMs: 30_000,
    onEvent: (e) => events.push(e),
    onReset: (e) => resets.push(e),
    onStatus: (s) => statuses.push(s),
    onReconnect,
    ...overrides,
  });
  return { server, scheduler, events, resets, statuses, stream, onReconnect };
}

describe('SseParser', () => {
  it('parses fields, multi-line data, comments and chunk boundaries', () => {
    const messages: SseMessage[] = [];
    const comments: string[] = [];
    const p = new SseParser({ onMessage: (m) => messages.push(m), onComment: (c) => comments.push(c) });
    p.push('\uFEFF: hello\r\nid: 7\nevent: finding.updated\nda');
    p.push('ta: {"a":1}\ndata: second\r');
    p.push('\n\nretry: 2500\ndata: x\n\n');
    expect(comments).toEqual(['hello']);
    expect(messages).toEqual([
      { event: 'finding.updated', data: '{"a":1}\nsecond', id: '7', retry: null },
      { event: 'message', data: 'x', id: null, retry: 2500 },
    ]);
  });

  it('ignores a message that was cut off by a reset', () => {
    const messages: SseMessage[] = [];
    const p = new SseParser({ onMessage: (m) => messages.push(m) });
    p.push('id: 1\ndata: partial');
    p.reset();
    p.push('\n\n');
    expect(messages).toEqual([]);
  });
});

describe('LiveStream', () => {
  it('goes live, delivers parsed events and tracks the cursor', async () => {
    const { server, stream, events, scheduler } = setup();
    stream.start();
    await flush();
    expect(stream.getStatus().state).toBe('live');
    server.last.event('finding.created', '1', { finding_id: 'fnd_1' });
    await scheduler.advance(0);
    expect(events).toEqual([{ type: 'finding.created', id: '1', sequence: 1, data: { finding_id: 'fnd_1' } }]);
    expect(stream.getStatus().cursor).toBe('1');
    stream.stop();
  });

  it('reconnects with backoff and resumes from the last event id', async () => {
    const { server, stream, scheduler, onReconnect } = setup();
    stream.start();
    await flush();
    server.last.event('finding.created', '41', {});
    server.last.event('finding.updated', '42', {});
    await flush();
    server.last.close();
    await flush();
    const s = stream.getStatus();
    expect(s.state).toBe('reconnecting');
    expect(s.disconnectedAt).toBe(scheduler.t);
    expect(s.nextAttemptAt).not.toBeNull();
    await scheduler.advance(1_000);
    expect(server.connections).toHaveLength(2);
    expect(server.last.lastEventId).toBe('42');
    expect(stream.getStatus().state).toBe('live');
    expect(stream.getStatus().disconnectedAt).toBeNull();
    expect(onReconnect).toHaveBeenCalledTimes(1);
    stream.stop();
  });

  it('drops duplicate and out-of-order events by sequence across reconnects', async () => {
    const { server, stream, scheduler, events } = setup();
    stream.start();
    await flush();
    server.last.event('finding.updated', '10', { finding_id: 'a' });
    server.last.event('finding.updated', '11', { finding_id: 'b' });
    await flush();
    server.last.close();
    await scheduler.advance(1_000);
    server.last.event('finding.updated', '10', { finding_id: 'a' });
    server.last.event('finding.updated', '11', { finding_id: 'b' });
    server.last.event('finding.updated', '12', { finding_id: 'c' });
    await flush();
    expect(events.map((e) => e.id)).toEqual(['10', '11', '12']);
    stream.stop();
  });

  it('de-duplicates non-numeric ids within a window', async () => {
    const { server, stream, events } = setup();
    stream.start();
    await flush();
    server.last.event('x', 'abc', {});
    server.last.event('x', 'abc', {});
    server.last.event('x', 'def', {});
    await flush();
    expect(events.map((e) => e.id)).toEqual(['abc', 'def']);
    stream.stop();
  });

  it('handles reset: hands the event to onReset, adopts the new cursor and accepts restarted sequences', async () => {
    const { server, stream, events, resets } = setup({ initialCursor: '500' });
    stream.start();
    await flush();
    expect(server.last.lastEventId).toBe('500');
    server.last.event('reset', '3', { reason: 'cursor_expired' });
    server.last.event('finding.created', '4', {});
    await flush();
    expect(resets).toHaveLength(1);
    expect(resets[0]?.data).toEqual({ reason: 'cursor_expired' });
    expect(events.map((e) => e.id)).toEqual(['4']);
    expect(stream.getStatus().cursor).toBe('4');
    stream.stop();
  });

  it('treats missing heartbeats as a dead connection and reconnects', async () => {
    const { server, stream, scheduler } = setup();
    stream.start();
    await flush();
    await scheduler.advance(20_000);
    server.last.send(': heartbeat\n\n');
    await scheduler.advance(20_000);
    expect(stream.getStatus().state).toBe('live');
    await scheduler.advance(10_001);
    expect(stream.getStatus().state).toBe('reconnecting');
    expect(stream.getStatus().reason).toMatch(/heartbeat/i);
    await scheduler.advance(1_000);
    expect(server.connections).toHaveLength(2);
    expect(stream.getStatus().state).toBe('live');
    stream.stop();
  });

  it('heartbeat events do not reach the consumer but keep the connection alive', async () => {
    const { server, stream, scheduler, events } = setup();
    stream.start();
    await flush();
    for (let i = 0; i < 5; i++) {
      await scheduler.advance(25_000);
      server.last.event('heartbeat', null, { at: i });
    }
    await flush();
    expect(events).toEqual([]);
    expect(stream.getStatus().state).toBe('live');
    expect(server.connections).toHaveLength(1);
    stream.stop();
  });

  it('reports offline after repeated network failures, with growing capped backoff', async () => {
    const { server, stream, scheduler } = setup();
    server.behaviours = [{ kind: 'network-error' }, { kind: 'network-error' }, { kind: 'network-error' }, { kind: 'network-error' }];
    stream.start();
    await flush();
    expect(stream.getStatus().state).toBe('reconnecting');
    expect(stream.getStatus().reason).toBe('Server unreachable');
    const firstDisconnect = stream.getStatus().disconnectedAt;
    await scheduler.advance(1_000);
    expect(stream.getStatus().nextAttemptAt! - scheduler.t).toBe(2_000);
    await scheduler.advance(2_000);
    expect(stream.getStatus().state).toBe('offline');
    expect(stream.getStatus().nextAttemptAt! - scheduler.t).toBe(4_000);
    expect(stream.getStatus().disconnectedAt).toBe(firstDisconnect);
    await scheduler.advance(4_000);
    await scheduler.advance(8_000);
    expect(stream.getStatus().state).toBe('live');
    stream.stop();
  });

  it('falls back to polling when the stream is not offered', async () => {
    const { server, stream } = setup();
    server.behaviours = [{ kind: 'status', status: 404 }];
    stream.start();
    await flush();
    expect(stream.getStatus().state).toBe('polling');
    stream.stop();
  });

  it('falls back to polling when the response is not an event stream', async () => {
    const { server, stream } = setup();
    server.behaviours = [{ kind: 'status', status: 200, contentType: 'text/html' }];
    stream.start();
    await flush();
    expect(stream.getStatus().state).toBe('polling');
    stream.stop();
  });

  it('stops and reports unauthorized on 401', async () => {
    const { server, stream, scheduler } = setup();
    server.behaviours = [{ kind: 'status', status: 401 }];
    stream.start();
    await flush();
    expect(stream.getStatus().state).toBe('unauthorized');
    await scheduler.advance(60_000);
    expect(server.connections).toHaveLength(1);
  });

  it('honours the server retry interval', async () => {
    const { server, stream, scheduler } = setup();
    stream.start();
    await flush();
    server.last.send('retry: 5000\n\n');
    await flush();
    server.last.close();
    await flush();
    expect(stream.getStatus().nextAttemptAt! - scheduler.t).toBe(5_000);
    stream.stop();
  });

  it('ready: adopts the head as cursor on a fresh connection and the announced heartbeat interval', async () => {
    const onReady = vi.fn();
    const { server, stream, scheduler, events } = setup({ onReady });
    stream.start();
    await flush();
    server.last.event('ready', null, { cursor: 120, head: 120, heartbeat_seconds: 20 });
    await flush();
    expect(onReady).toHaveBeenCalledWith({ cursor: 120, head: 120, heartbeat_seconds: 20 }, { resumed: false });
    expect(events).toEqual([]);
    expect(stream.getStatus().cursor).toBe('120');
    server.last.event('change', '120', {});
    server.last.event('change', '121', {});
    await flush();
    expect(events.map((e) => e.id)).toEqual(['121']);
    await scheduler.advance(59_000);
    expect(stream.getStatus().state).toBe('live');
    await scheduler.advance(1_001);
    expect(stream.getStatus().state).toBe('reconnecting');
    await scheduler.advance(1_000);
    server.last.event('ready', null, { cursor: 121, head: 125, heartbeat_seconds: 20 });
    await flush();
    expect(onReady).toHaveBeenLastCalledWith(expect.anything(), { resumed: true });
    expect(server.last.lastEventId).toBe('121');
    stream.stop();
  });

  it('opaque positions: adopts the ready cursor, the heartbeat cursor and a reset cursor, and resumes with them', async () => {
    const { server, stream, scheduler, events, resets } = setup();
    stream.start();
    await flush();
    server.last.event('ready', null, { cursor: 'pos_A9x', head: 'pos_A9x', heartbeat_seconds: 20 });
    server.last.event('change', 'pos_B1y', { kind: 'finding.updated', subject_type: 'finding', subject_id: 'fnd_1', cursor: 'pos_B1y' });
    server.last.event('heartbeat', null, { at: '2026-12-14T00:00:00Z', cursor: 'pos_C2z' });
    await flush();
    expect(events.filter((e) => e.type === 'change').map((e) => e.id)).toEqual(['pos_B1y']);
    server.last.close();
    await scheduler.advance(1_000);
    await flush();
    expect(server.last.lastEventId).toBe('pos_C2z');
    server.last.event('reset', null, { reason: 'cursor_invalid', cursor: 'pos_D3w' });
    await flush();
    expect(resets).toHaveLength(1);
    server.last.close();
    await scheduler.advance(2_000);
    await flush();
    expect(server.last.lastEventId).toBe('pos_D3w');
    stream.stop();
  });

  it('reset without an SSE id continues from the head it announces', async () => {
    const { server, stream, events, resets } = setup({ initialCursor: '10' });
    stream.start();
    await flush();
    server.last.event('reset', null, { reason: 'history_unavailable', cursor: 10, oldest_retained: 50, head: 80 });
    server.last.event('change', '80', {});
    server.last.event('change', '81', {});
    await flush();
    expect(resets).toHaveLength(1);
    expect(events.map((e) => e.id)).toEqual(['81']);
    stream.stop();
  });

  it('ignores late events from a connection it has abandoned', async () => {
    const { server, stream, scheduler, events } = setup();
    stream.start();
    await flush();
    const first = server.last;
    first.close();
    await scheduler.advance(1_000);
    first.event('finding.created', '99', {});
    await flush();
    expect(events).toEqual([]);
    stream.stop();
  });
});
