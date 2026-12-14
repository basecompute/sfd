import { describe, expect, it } from 'vitest';
import type { Transport } from '@/live/stream';
import { RingBuffer } from './ring';
import { rowText, stripAnsi, toRow, BOUNDS } from './rows';
import { LiveTail, tailUrl, type Clock } from './tail';
import { samplingText } from './view';

describe('RingBuffer', () => {
  it('is bounded by count and accounts for evictions', () => {
    const r = new RingBuffer<number>(3, 1_000);
    for (let i = 0; i < 10; i++) r.push(i, 10);
    expect(r.size).toBe(3);
    expect([r.at(0), r.at(1), r.at(2)]).toEqual([7, 8, 9]);
    expect(r.evicted).toBe(7);
    expect(r.appended).toBe(10);
    expect(r.bytes).toBe(30);
    expect(r.at(3)).toBeUndefined();
    expect(r.seqAt(0)).toBe(7);
  });

  it('is bounded by bytes, evicting as many old rows as needed', () => {
    const r = new RingBuffer<string>(100, 100);
    r.push('a', 40);
    r.push('b', 40);
    r.push('c', 50);
    expect(r.size).toBe(2);
    expect(r.bytes).toBe(90);
    r.push('d', 95);
    expect(r.size).toBe(1);
    expect(r.at(0)).toBe('d');
    expect(r.evicted).toBe(3);
    expect(r.push('huge', 101)).toBe(0);
    expect(r.size).toBe(1);
  });

  it('releases references when cleared', () => {
    const r = new RingBuffer<object>(2, 100);
    r.push({}, 1);
    r.clear();
    expect(r.size).toBe(0);
    expect(r.bytes).toBe(0);
  });
});

describe('row normalisation', () => {
  it('bounds every field and strips ANSI escapes', () => {
    const row = toRow({ source_id: 'x'.repeat(10_000), kind: '\u001b[31mred\u001b[0m', attributes: { a: 'A'.repeat(2_000_000) }, original_size_bytes: 2_000_000 }, 1, 0);
    expect(row.source.length).toBeLessThanOrEqual(BOUNDS.field);
    expect(row.kind).toBe('red');
    expect(row.full.length).toBeLessThanOrEqual(BOUNDS.full);
    expect(row.preview.length).toBeLessThanOrEqual(BOUNDS.preview);
    expect(row.truncated).toBe(true);
    expect(stripAnsi('\u001b]0;title\u0007ok')).toBe('ok');
  });
});

class FakeClock implements Clock {
  t = 0;
  private timers = new Map<number, { at: number; fn: () => void }>();
  private id = 1;
  frames: (() => void)[] = [];
  now = () => this.t;
  setTimeout = (fn: () => void, ms: number) => {
    const id = this.id++;
    this.timers.set(id, { at: this.t + ms, fn });
    return id;
  };
  clearTimeout = (h: unknown) => {
    this.timers.delete(h as number);
  };
  frame = (fn: () => void) => {
    this.frames.push(fn);
  };
  async advance(ms: number) {
    const end = this.t + ms;
    for (;;) {
      await drain();
      const due = [...this.timers.entries()].filter(([, v]) => v.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      this.timers.delete(due[0]);
      this.t = due[1].at;
      due[1].fn();
      const f = this.frames.splice(0);
      for (const x of f) x();
    }
    this.t = end;
    const f = this.frames.splice(0);
    for (const x of f) x();
    await drain();
  }
}

const drain = () => new Promise<void>((r) => globalThis.setTimeout(r, 0));

function fakeSource() {
  const urls: string[] = [];
  let push: ((s: string) => void) | null = null;
  const closed: boolean[] = [];
  const transport: Transport = async ({ url, signal }) => {
    urls.push(url);
    const idx = closed.length;
    closed.push(false);
    const queue: string[] = [];
    let wake: (() => void) | null = null;
    push = (s) => {
      queue.push(s);
      wake?.();
    };
    signal.addEventListener('abort', () => {
      closed[idx] = true;
      wake?.();
    });
    async function* body() {
      for (;;) {
        if (signal.aborted) throw signal.reason;
        const next = queue.shift();
        if (next !== undefined) {
          yield next;
          continue;
        }
        await new Promise<void>((r) => (wake = r));
      }
    }
    return { status: 200, contentType: 'text/event-stream', body: body() };
  };
  const events = (n: number, start = 0, extra: object = {}) =>
    `event: events\ndata: ${JSON.stringify({ backfill: false, items: Array.from({ length: n }, (_, k) => ({ event_id: `e${String(start + k)}`, kind: 'k', source_id: 's', attributes: 'x', ...extra })) })}\n\n`;
  return { transport, urls, closed, send: (s: string) => push?.(s), events };
}

const status = (o: { delivered?: number; dropped?: number; [k: string]: unknown }) => {
  const delivered = o.delivered ?? 0;
  const dropped = o.dropped ?? 0;
  const body = { at: '2026-01-01T00:00:00Z', elapsed_seconds: 1, matched: delivered + dropped, offered: delivered + dropped, delivered, dropped, dropped_upstream: 0, dropped_rate_limit: dropped, withheld: 0, sampling_ratio: 1, source_rate_per_second: null, source_rate_interval_seconds: null, source_total_rate_per_second: null, delivered_rate_per_second: 0, ...o };
  return `event: status\ndata: ${JSON.stringify(body)}\n\n`;
};

async function setup(opts: Partial<ConstructorParameters<typeof LiveTail>[0]> = {}) {
  const clock = new FakeClock();
  const src = fakeSource();
  const tail = new LiveTail({ transport: src.transport, clock, capacity: 100, maxBytes: 1_000_000, displayBudget: 20, flushIntervalMs: 250, ...opts });
  let renders = 0;
  tail.subscribe(() => renders++);
  tail.start();
  await clock.advance(0);
  return { clock, src, tail, renders: () => renders };
}

describe('LiveTail', () => {
  it('sends filters and the requested rate to the server', () => {
    expect(tailUrl('/v1/events/tail', { sources: ['a', 'b'], kinds: ['net.'], q: 'x'.repeat(500) }, 150)).toBe(`/v1/events/tail?source=a&source=b&kind=net.&q=${'x'.repeat(100)}&max_rate=150`);
    expect(tailUrl('/v1/events/tail', {}, null)).toBe('/v1/events/tail');
  });

  it('batches: many messages produce at most one flush per interval', async () => {
    const { clock, src, tail, renders } = await setup();
    const before = renders();
    for (let i = 0; i < 10; i++) src.send(src.events(1, i));
    await clock.advance(0);
    expect(tail.ring.size).toBe(0);
    await clock.advance(250);
    expect(tail.ring.size).toBe(10);
    expect(renders() - before).toBeLessThanOrEqual(2);
    tail.dispose();
  });

  it('samples on the client over the display budget and says how many it dropped', async () => {
    const { clock, src, tail } = await setup();
    src.send(src.events(500));
    await clock.advance(250);
    const s = tail.getSnapshot();
    expect(tail.ring.size).toBeLessThanOrEqual(40);
    expect(s.clientSampled).toBeGreaterThanOrEqual(460);
    expect(s.received).toBe(500);
    tail.dispose();
  });

  it('honest sampling: the banner adds server drops, client sampling and oversize', async () => {
    const { clock, src, tail } = await setup();
    src.send(status({ delivered: 200, dropped: 82_000, sampling_ratio: 0.005, source_rate_per_second: 4200 }));
    src.send(src.events(100));
    await clock.advance(5_000);
    const text = samplingText(tail.getSnapshot());
    expect(text).toMatch(/^Showing a sample: about 4,200 events per second arriving, /);
    expect(text).toContain(`${(82_000 + tail.getSnapshot().clientSampled).toLocaleString()} not shown since you opened this view`);
    tail.dispose();
  });

  it('status totals are per connection: the banner sums them across reconnects', async () => {
    const { clock, src, tail } = await setup();
    src.send(status({ dropped: 100 }));
    src.send(status({ dropped: 150 }));
    await clock.advance(0);
    expect(tail.getSnapshot().serverDropped).toBe(150);
    tail.pause();
    tail.resume();
    await clock.advance(0);
    src.send(status({ dropped: 30, source_rate_per_second: 12.5 }));
    await clock.advance(0);
    expect(tail.getSnapshot().serverDropped).toBe(180);
    expect(tail.getSnapshot().serverStatus?.arrivalRate).toBe(12.5);
    tail.dispose();
  });

  it('banner: measuring until the first rate; with a filter it also states the total rate', async () => {
    const { clock, src, tail } = await setup();
    src.send(status({ delivered: 10, dropped: 5 }));
    await clock.advance(0);
    expect(samplingText(tail.getSnapshot())).toMatch(/^Showing a sample: arrival rate still being measured, /);
    src.send(status({ delivered: 20, dropped: 980, source_rate_per_second: 1000, source_total_rate_per_second: 4200 }));
    await clock.advance(0);
    expect(samplingText(tail.getSnapshot(), true)).toMatch(/of about 1,000 matching events per second shown, 4,200 per second arriving in total at these sources, 980 not shown/);
    expect(samplingText(tail.getSnapshot(), false)).toMatch(/^Showing a sample: about 1,000 events per second arriving, /);
    tail.dispose();
  });

  it('truncated events: the preview is inert text, never parsed, with the original size', () => {
    const r = toRow({ event_id: 'e', source_id: 's', kind: 'k', entities: [], attributes: null, attributes_preview: '{"blob":"xxxx', attributes_truncated: true, original_size_bytes: 6144 }, 1, 0);
    expect(r.full).toBe('{"blob":"xxxx');
    expect(r.truncated).toBe(true);
    expect(r.originalSize).toBe(6144);
  });

  it('has no withheld state: events above the clearance never arrive, so a row always shows its content', () => {
    const r = toRow({ event_id: 'e', source_id: 's', kind: 'k', entities: [{ type: 'host', id: 'h1' }], classification: 'internal', attributes: { a: 'visible' }, attributes_withheld: { reason: 'above_clearance', message: 'm' }, original_size_bytes: 512 }, 1, 0);
    expect(r.full).toContain('visible');
    expect('withheld' in r).toBe(false);
    expect(r.entities).toBe('host:h1');
    expect(rowText(r)).not.toContain('withheld');
  });

  it('discards oversized messages without parsing or buffering them', async () => {
    const { clock, src, tail } = await setup({ maxMessageChars: 10_000 });
    src.send(src.events(1, 0, { attributes: 'Y'.repeat(50_000) }));
    src.send(src.events(1, 1));
    await clock.advance(250);
    expect(tail.getSnapshot().oversize).toBe(1);
    expect(tail.ring.size).toBe(1);
    tail.dispose();
  });

  it('de-duplicates a fresh backfill after a reconnect', async () => {
    const { clock, src, tail } = await setup();
    src.send(src.events(5));
    await clock.advance(250);
    tail.pause();
    tail.resume();
    await clock.advance(0);
    src.send(src.events(5));
    await clock.advance(250);
    expect(tail.ring.size).toBe(5);
    expect(tail.getSnapshot().duplicates).toBe(5);
    tail.dispose();
  });

  it('falls behind: lowers the requested rate, then pauses with a reason at the minimum', async () => {
    const { clock, src, tail } = await setup({ initialRate: 40, minRate: 10 });
    src.send(`event: ready\ndata: ${JSON.stringify({ limits: { max_events_per_second: 20, max_bytes_per_second: 65536, max_attribute_bytes: 2048 } })}\n\n`);
    await clock.advance(0);
    expect(tail.getSnapshot().requestedRate).toBe(20);
    for (let round = 0; round < 6; round++) {
      for (let k = 0; k < 3; k++) {
        tail.reportLongTask(800);
        src.send(src.events(1, round * 10 + k));
        await clock.advance(300);
      }
    }
    const s = tail.getSnapshot();
    expect(src.urls.map((u) => new URL(u, 'http://x').searchParams.get('max_rate'))).toEqual(['40', '10']);
    expect(s.autoReduced).toMatch(/lowered from 20 to 10/);
    expect(s.state).toBe('paused');
    expect(s.reason).toMatch(/could not keep up/);
    tail.dispose();
  });

  it('stops when hidden after a grace period, resumes on return, and closes on dispose', async () => {
    const { clock, src, tail } = await setup({ hiddenGraceMs: 5_000 });
    tail.setHidden(true);
    await clock.advance(4_000);
    expect(tail.connected).toBe(true);
    await clock.advance(1_500);
    expect(tail.getSnapshot().state).toBe('hidden');
    expect(src.closed[0]).toBe(true);
    tail.setHidden(false);
    await clock.advance(0);
    expect(tail.getSnapshot().state).toBe('streaming');
    expect(src.urls).toHaveLength(2);
    tail.dispose();
    expect(src.closed[1]).toBe(true);
    expect(tail.connected).toBe(false);
  });

  it('memory stays bounded under a sustained flood', async () => {
    const { clock, src, tail } = await setup({ displayBudget: 1_000, capacity: 200, maxBytes: 200_000 });
    for (let i = 0; i < 200; i++) {
      src.send(src.events(100, i * 100, { attributes: 'z'.repeat(2_000) }));
      await clock.advance(250);
    }
    expect(tail.ring.size).toBeLessThanOrEqual(200);
    expect(tail.ring.bytes).toBeLessThanOrEqual(200_000);
    expect(tail.getSnapshot().scrolledOut).toBeGreaterThan(0);
    tail.dispose();
  });
});
