/** The live events view: a bounded, virtualised, sampled window onto incoming telemetry. */
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDownToLine, BookOpen, CircleCheck, Copy, Info, Loader, Pause, Play, Radio, RefreshCw, TriangleAlert, Unplug, X, type LucideIcon } from 'lucide-react';
import * as React from 'react';
import { ClassificationBadge } from '@/components/indicators';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { badgeVariants, type Tone } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { CardHead, cardSurface } from '@/components/ui/card';
import { ToolbarSearch } from '@/components/ui/toolbar';
import { ExternalLinks, useExternalLinks, type LinkContext } from '@/features/external-links';
import { cn } from '@/lib/utils';
import { rowText, type LiveRow } from './rows';
import { LiveTail, type TailFilters, type TailOptions, type TailSnapshot } from './tail';

const ROW_HEIGHT = 32;
const HEADER_HEIGHT = 36;
const QUICK_FILTER_MAX = 100;

function fmtSize(bytes: number): string {
  return bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} kB` : `${String(bytes)} B`;
}

function fmtInt(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '—';
  return Math.round(n).toLocaleString();
}

export function useLiveTail(filters: TailFilters, options: Omit<TailOptions, 'filters'> = {}) {
  const [tail] = React.useState(() => new LiveTail({ ...options, filters }));
  const snap = React.useSyncExternalStore(tail.subscribe, tail.getSnapshot, tail.getSnapshot);
  const key = JSON.stringify(filters);
  const first = React.useRef(true);
  React.useEffect(() => {
    tail.start();
    const onVis = () => tail.setHidden(document.visibilityState === 'hidden');
    document.addEventListener('visibilitychange', onVis);
    return () => {
      document.removeEventListener('visibilitychange', onVis);
      tail.dispose();
    };
  }, [tail]);
  React.useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    tail.setFilters(JSON.parse(key) as TailFilters);
  }, [tail, key]);
  return { tail, snap };
}

function rateText(r: number): string {
  return r > 0 && r < 10 ? r.toFixed(1) : fmtInt(r);
}

/** The honest sampling line, from the server's status items (TailStatusView) plus what this browser sampled or discarded itself. */
export function samplingText(s: TailSnapshot, filtered = false): string | null {
  const notShown = s.serverDropped + s.clientSampled + s.oversize;
  const st = s.serverStatus;
  const sampled = notShown > 0 || (st?.samplingRatio !== null && st?.samplingRatio !== undefined && st.samplingRatio < 1);
  if (!sampled) return null;
  const arriving = st?.arrivalRate ?? null;
  const total = st?.totalRate ?? null;
  const shown = rateText(s.displayRate);
  const tail = `${fmtInt(notShown)} not shown since you opened this view.`;
  if (arriving === null) return `Showing a sample: arrival rate still being measured, ${shown} per second shown, ${tail}`;
  if (filtered && total !== null) {
    return `Showing a sample: ${shown} of about ${rateText(arriving)} matching events per second shown, ${rateText(total)} per second arriving in total at these sources, ${tail}`;
  }
  return `Showing a sample: about ${rateText(arriving)} events per second arriving, ${shown} per second shown, ${tail}`;
}

export function LiveEventsView({
  filters,
  options,
  compact,
  search,
}: {
  filters: TailFilters;
  options?: Omit<TailOptions, 'filters'>;
  compact?: boolean;
  /**
   * The page's own search, when it has one: its box (in the page's filter row) hides rows already shown as you type,
   * and the page also asks the server for only matching events once typing pauses. The stream bar then has no box of its own.
   */
  search?: { value: string; onChange: (value: string) => void };
}) {
  const { tail, snap } = useLiveTail(filters, options);
  const minute = Math.floor(Date.now() / 60_000);
  const linkContext = React.useMemo<LinkContext>(
    () => ({
      source_id: filters.sources?.length === 1 ? filters.sources[0] : null,
      entity_type: filters.entityType ?? null,
      entity_id: filters.entityId ?? null,
      from: new Date((minute - 15) * 60_000).toISOString(),
      to: new Date((minute + 1) * 60_000).toISOString(),
    }),
    [filters.sources, filters.entityType, filters.entityId, minute],
  );
  const toolLinks = useExternalLinks(linkContext);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const [following, setFollowing] = React.useState(true);
  const appendedAtPause = React.useRef(0);
  const [expanded, setExpanded] = React.useState<LiveRow | null>(null);
  const [ownQuick, setOwnQuick] = React.useState('');
  const quick = search ? search.value : ownQuick;
  const setQuick = search ? search.onChange : setOwnQuick;
  const [copied, setCopied] = React.useState(false);
  const [readMode, setReadMode] = React.useState(false);

  const indices = React.useMemo(() => {
    const q = quick.trim().toLowerCase();
    if (!q) return null;
    const out: number[] = [];
    for (let i = 0; i < tail.ring.size; i++) {
      const r = tail.ring.at(i);
      if (r && (r.preview.toLowerCase().includes(q) || r.kind.toLowerCase().includes(q) || r.source.toLowerCase().includes(q) || r.entities.toLowerCase().includes(q))) out.push(i);
    }
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the ring is mutated in place; ringVersion marks each flush
  }, [quick, snap.ringVersion, tail]);
  const count = indices ? indices.length : snap.rows;
  const rowAt = React.useCallback((i: number) => tail.ring.at(indices ? (indices[i] ?? -1) : i), [tail, indices]);

  const virtualizer = useVirtualizer({ count, getScrollElement: () => scrollRef.current, estimateSize: () => ROW_HEIGHT, overscan: 8, scrollMargin: HEADER_HEIGHT });

  // The row the reader is looking at, by sequence number, so evictions never move it.
  const anchor = React.useRef<{ seq: number; offset: number } | null>(null);
  const [readingLost, setReadingLost] = React.useState(false);
  const captureAnchor = () => {
    const el = scrollRef.current;
    if (!el) return;
    const idx = Math.floor(el.scrollTop / ROW_HEIGHT);
    const r = rowAt(idx);
    anchor.current = r ? { seq: r.seq, offset: el.scrollTop - idx * ROW_HEIGHT } : null;
  };

  // Follow mode sticks to the newest row after each flush; otherwise the anchored row stays put.
  React.useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    if (following) {
      if (count > 0) virtualizer.scrollToIndex(count - 1, { align: 'end' });
      return;
    }
    const a = anchor.current;
    if (!a) return;
    let lo = 0;
    let hi = count;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((rowAt(mid)?.seq ?? Number.POSITIVE_INFINITY) < a.seq) lo = mid + 1;
      else hi = mid;
    }
    if (rowAt(lo)?.seq === a.seq) {
      const top = lo * ROW_HEIGHT + a.offset;
      if (Math.abs(el.scrollTop - top) >= 1) el.scrollTop = top;
    } else {
      setReadingLost(true);
      anchor.current = rowAt(lo) ? { seq: rowAt(lo)!.seq, offset: 0 } : null;
      el.scrollTop = 0;
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs once per flush
  }, [snap.ringVersion, following, count, virtualizer]);

  const onScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < ROW_HEIGHT * 1.5;
    if (!atBottom && following) {
      appendedAtPause.current = tail.ring.appended;
      setFollowing(false);
    } else if (atBottom && !following && tail.ring.appended === appendedAtPause.current) {
      setFollowing(true);
    }
    if (!following || !atBottom) captureAnchor();
  };
  React.useEffect(() => {
    const onSel = () => {
      const sel = document.getSelection();
      if (sel && !sel.isCollapsed && scrollRef.current?.contains(sel.anchorNode)) {
        if (following) {
          appendedAtPause.current = tail.ring.appended;
          captureAnchor();
          setFollowing(false);
        }
      }
    };
    document.addEventListener('selectionchange', onSel);
    return () => document.removeEventListener('selectionchange', onSel);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- captureAnchor reads refs only
  }, [following, tail]);

  const newSincePause = following ? 0 : Math.max(0, tail.ring.appended - appendedAtPause.current);
  const paused = snap.state === 'paused' || snap.state === 'hidden';
  React.useEffect(() => {
    if (!paused) setReadMode(false);
  }, [paused]);
  const streaming = snap.state === 'streaming' || snap.state === 'connecting' || snap.state === 'reconnecting';
  const filtered = Boolean(filters.sources?.length || filters.kinds?.length || filters.entityId || filters.timeliness || filters.q);
  const sampling = samplingText(snap, filtered);
  const reduceMotion = typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  return (
    <section
      aria-label="Live events"
      className="space-y-3"
      data-testid="live-events"
      data-state={snap.state}
      data-rows={snap.rows}
      data-received={snap.received}
      data-client-sampled={snap.clientSampled}
      data-server-dropped={snap.serverDropped}
      data-oversize={snap.oversize}
      data-requested-rate={snap.requestedRate}
      data-following={following ? 'true' : 'false'}
    >
      <div role="status" aria-live="polite" className="space-y-2 empty:hidden">
        {snap.reason ? (
          <Alert tone={snap.state === 'paused' && /automatically/.test(snap.reason) ? 'danger' : 'neutral'} data-testid="tail-reason">
            <TriangleAlert aria-hidden="true" />
            <span>{snap.reason}</span>
          </Alert>
        ) : null}
        {snap.autoReduced ? (
          <Alert tone="warn" data-testid="tail-reduced">
            <TriangleAlert aria-hidden="true" />
            <span>{snap.autoReduced}</span>
          </Alert>
        ) : null}
      </div>
      <LiveSummary snap={snap} capacity={tail.ring.capacity} />

      {/* One card, like a log explorer: the stream's state and controls in its header bar, the rows beneath. */}
      <div className={cn(cardSurface, 'overflow-hidden')}>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-divider px-3 py-2.5">
          <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg-muted" data-testid="tail-status">
            <StreamState state={snap.state} />
            <span className="tabular-nums">
              {' · '}
              {fmtInt(snap.rows)} rows in view (at most {fmtInt(tail.ring.capacity)}), {fmtInt(snap.scrolledOut)} scrolled out · requested {fmtInt(snap.requestedRate)}/s
            </span>
          </span>
          <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
            {search ? null : (
              <ToolbarSearch
                id="tail-quick"
                label="Filter shown rows"
                placeholder="Filter shown rows"
                value={quick}
                maxLength={QUICK_FILTER_MAX}
                onChange={(e) => setQuick(e.target.value.slice(0, QUICK_FILTER_MAX))}
                className="sm:w-52 lg:w-56"
              />
            )}
            {paused && snap.rows > 0 ? (
              <Button variant="secondary" aria-pressed={readMode} onClick={() => setReadMode((v) => !v)} data-testid="tail-read">
                <BookOpen aria-hidden="true" /> {readMode ? 'Back to the live list' : `Read all ${fmtInt(snap.rows)} paused rows`}
              </Button>
            ) : null}
            <Button
              variant="secondary"
              aria-pressed={following}
              onClick={() => {
                setReadingLost(false);
                anchor.current = null;
                setFollowing(true);
              }}
              data-testid="tail-follow"
            >
              <ArrowDownToLine aria-hidden="true" /> {following ? 'Following newest' : newSincePause ? `${fmtInt(newSincePause)} new: jump to newest` : 'Follow newest'}
            </Button>
            {streaming ? (
              <Button variant="secondary" onClick={() => tail.pause()} data-testid="tail-pause">
                <Pause aria-hidden="true" /> Pause
              </Button>
            ) : (
              <Button onClick={() => tail.resume()} disabled={snap.state === 'unavailable' || snap.state === 'unauthorized'} data-testid="tail-resume">
                <Play aria-hidden="true" /> Resume
              </Button>
            )}
          </div>
        </div>
        {sampling ? (
          <p className="border-b border-warn-border bg-warn-bg px-3 py-2 text-xs text-warn-fg" data-testid="tail-sampling">
            {sampling}
            {snap.serverStatus?.samplingRatio !== null && snap.serverStatus?.samplingRatio !== undefined ? ` The server is sending ${(snap.serverStatus.samplingRatio * 100).toFixed(1)} % of matching events.` : ''}
          </p>
        ) : (
          <p className="border-b border-divider px-3 py-2 text-xs text-fg-subtle" data-testid="tail-sampling">
            {!snap.serverStatus
              ? 'Waiting for the server’s first status report (one interval after opening).'
              : snap.serverStatus.arrivalRate === null
                ? 'Arrival rate: measuring. All events so far are shown.'
                : `About ${rateText(snap.serverStatus.arrivalRate)} matching events per second arriving${filtered && snap.serverStatus.totalRate !== null ? ` (${rateText(snap.serverStatus.totalRate)} per second in total at these sources)` : ''}; all shown so far.`}
          </p>
        )}
        {readingLost && !following ? (
          <p className="border-b border-divider px-3 py-2 text-xs text-warn-fg" data-testid="tail-reading-lost">
            The rows you were reading scrolled out of the buffer (it keeps at most {fmtInt(tail.ring.capacity)} rows); you are now at the oldest row kept.
          </p>
        ) : null}
        {readMode && paused ? (
          <ReadList tail={tail} onClose={() => setReadMode(false)} onSelect={setExpanded} />
        ) : (
          <div
            ref={scrollRef}
            onScroll={onScroll}
            // A scrollable region must be keyboard focusable so it can be scrolled without a mouse.
            // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
            tabIndex={0}
            role="region"
            aria-label="Incoming events, newest last"
            className={cn('relative overflow-auto text-xs focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus', compact ? 'h-80' : 'h-[calc(100vh-22rem)] min-h-96')}
            data-testid="tail-scroll"
          >
            <div aria-hidden="true" className="sticky top-0 z-10 flex h-9 items-center gap-3 border-b border-divider bg-surface px-3 font-medium text-fg-muted">
              <span className="w-44 shrink-0">Event time</span>
              <span className="w-28 shrink-0">Source</span>
              <span className="w-36 shrink-0">Kind</span>
              <span className="w-20 shrink-0">Timeliness</span>
              <span className="w-24 shrink-0">Classification</span>
              <span className="flex-1">Attributes (bounded preview)</span>
            </div>
            {count === 0 ? <EmptyStream state={snap.state} filtering={Boolean(quick.trim())} /> : null}
            <div style={{ height: virtualizer.getTotalSize() }} className="relative w-full">
              {virtualizer.getVirtualItems().map((vi) => {
                const r = rowAt(vi.index);
                if (!r) return null;
                return (
                  <button
                    type="button"
                    key={r.seq}
                    data-row=""
                    onClick={() => setExpanded(r)}
                    className={cn(
                      'absolute left-0 flex w-full items-center gap-3 border-b border-divider px-3 text-left hover:bg-surface-2 focus-visible:bg-selection',
                      expanded?.seq === r.seq && 'bg-selection',
                      !reduceMotion && snap.displayRate < 5 && 'transition-colors',
                    )}
                    style={{ top: vi.start - HEADER_HEIGHT, height: ROW_HEIGHT }}
                    title="Show this event"
                  >
                    <span className="w-44 shrink-0 truncate font-mono text-fg-muted">{r.eventTime}</span>
                    <span className="w-28 shrink-0 truncate">
                      <SafeText value={r.source} expandable={false} max={60} />
                    </span>
                    <span className="w-36 shrink-0 truncate">
                      <SafeText value={r.kind} expandable={false} max={60} />
                    </span>
                    <span className="w-20 shrink-0 truncate text-fg-muted">{r.timeliness || '—'}</span>
                    <span className="w-24 shrink-0 truncate">{r.classification}</span>
                    <span className="min-w-0 flex-1 truncate font-mono">
                      <SafeText value={r.preview} expandable={false} max={400} />
                      {r.truncated ? <span className="ml-1 text-fg-subtle">[truncated{r.originalSize ? `, ${fmtSize(r.originalSize)}` : ''}]</span> : null}
                      {r.loopGuard ? <span className="ml-1 text-fg-subtle">[loop-guarded]</span> : null}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
      {expanded ? (
        <section aria-label="Selected event" className={cardSurface} data-testid="tail-expanded">
          <CardHead
            title={<SafeText value={expanded.kind} mono />}
            description={
              <>
                From <SafeText value={expanded.source} mono /> · event time {expanded.eventTime} · ingested {expanded.ingestTime} · {expanded.timeliness || 'timeliness unknown'}
              </>
            }
            action={
              <>
                <ClassificationBadge value={expanded.classification} />
                <Button
                  variant="secondary"
                  onClick={() => {
                    void navigator.clipboard.writeText(rowText(expanded)).then(() => setCopied(true));
                  }}
                >
                  <Copy aria-hidden="true" /> {copied ? 'Copied as text' : 'Copy as text'}
                </Button>
                <Button variant="ghost" onClick={() => setExpanded(null)}>
                  <X aria-hidden="true" /> Close
                </Button>
              </>
            }
          />
          <div className="space-y-2 px-5 pt-2 pb-5 text-sm">
            {expanded.entities ? (
              <p className="text-xs">
                <span className="text-fg-muted">Entities</span> <SafeText value={expanded.entities} mono max={600} />
              </p>
            ) : null}
            <LongText value={expanded.full} mono label="Event attributes (bounded, untrusted)" max={8000} />
            {expanded.truncated ? (
              <p className="text-xs text-fg-subtle" data-testid="tail-truncated">
                Truncated: this is a prefix of the event’s attributes{expanded.originalSize ? `; the original was ${fmtInt(expanded.originalSize)} bytes` : ''}.
              </p>
            ) : null}
          </div>
        </section>
      ) : null}

      {/* What this view is (and is not), and where the complete data lives: footnotes, as under the findings list. */}
      <div className="space-y-1.5 text-xs text-fg-subtle">
        <p className="flex gap-1.5">
          <Info aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
          <span>
            A live, sampled view for checking that data arrives and is mapped correctly. It is not a search tool, not complete and not evidence
            {toolLinks.length ? ': for the complete data use your own tools (links below).' : ': use your own log tools for that.'} Opening and closing this view is recorded in the audit log.
          </span>
        </p>
        <ExternalLinks lead="The same source and the last 15 minutes in your tools:" context={linkContext} />
      </div>
    </section>
  );
}

const STATE_TEXT: Record<string, string> = {
  streaming: 'Streaming',
  paused: 'Paused',
  hidden: 'Stopped (tab in background)',
  reconnecting: 'Reconnecting',
  connecting: 'Connecting',
};

/** The stream's state as the same badge as the header's live indicator: an icon, a word and a tone. */
const STATE_LOOK: Partial<Record<TailSnapshot['state'], { tone: Tone; icon: LucideIcon; spin?: boolean }>> = {
  streaming: { tone: 'ok', icon: CircleCheck },
  connecting: { tone: 'neutral', icon: Loader, spin: true },
  reconnecting: { tone: 'warn', icon: RefreshCw, spin: true },
  paused: { tone: 'neutral', icon: Pause },
  hidden: { tone: 'neutral', icon: Pause },
};

function StreamState({ state }: { state: TailSnapshot['state'] }) {
  const { tone, icon: Icon, spin } = STATE_LOOK[state] ?? { tone: 'neutral' as Tone, icon: Unplug };
  return (
    <span className={badgeVariants({ tone })}>
      <Icon aria-hidden="true" className={cn(spin && 'animate-spin motion-reduce:animate-none')} />
      {STATE_TEXT[state] ?? 'Not streaming'}
    </span>
  );
}

/** Shown inside the list while it has no rows, so an empty stream says why. */
function EmptyStream({ state, filtering }: { state: TailSnapshot['state']; filtering: boolean }) {
  const text = filtering
    ? 'No row in the buffer matches this filter.'
    : state === 'connecting' || state === 'reconnecting'
      ? 'Connecting to the stream…'
      : state === 'streaming'
        ? 'No events yet. They appear here as they arrive.'
        : state === 'paused' || state === 'hidden'
          ? 'Paused. Resume to see new events.'
          : 'The stream is not available.';
  return (
    <div className="pointer-events-none absolute inset-x-0 top-9 bottom-0 flex flex-col items-center justify-center gap-2 font-sans text-sm text-fg-muted">
      <Radio aria-hidden="true" className="size-5 text-fg-subtle" />
      {text}
    </div>
  );
}

const SUMMARY_EVERY_MS = 15_000;

/** For screen readers: a polite summary of counts and rates at a bounded cadence (at most every 15 seconds, and only when the words change), never one announcement per row. */
function LiveSummary({ snap, capacity }: { snap: TailSnapshot; capacity: number }) {
  const latest = React.useRef(snap);
  latest.current = snap;
  const [text, setText] = React.useState('');
  React.useEffect(() => {
    const make = () => {
      const s = latest.current;
      const state = s.state === 'streaming' ? 'Streaming' : s.state === 'paused' ? 'Paused' : s.state === 'hidden' ? 'Stopped in the background' : 'Not streaming';
      const arriving = s.serverStatus?.arrivalRate;
      return `${state}. ${fmtInt(s.rows)} of at most ${fmtInt(capacity)} rows kept; about ${rateText(s.displayRate)} shown per second${arriving !== null && arriving !== undefined ? `, about ${rateText(arriving)} arriving per second` : ''}; ${fmtInt(s.serverDropped + s.clientSampled + s.oversize)} not shown so far.`;
    };
    setText(make());
    const t = setInterval(() => setText((prev) => {
      const next = make();
      return next === prev ? prev : next;
    }), SUMMARY_EVERY_MS);
    return () => clearInterval(t);
  }, [capacity]);
  React.useEffect(() => {
    setText((prev) => prev.replace(/^[^.]*\./, snap.state === 'streaming' ? 'Streaming.' : snap.state === 'paused' ? 'Paused.' : snap.state === 'hidden' ? 'Stopped in the background.' : 'Not streaming.'));
  }, [snap.state]);
  return (
    <p className="sr-only" role="status" aria-live="polite" data-testid="tail-summary">
      {text}
    </p>
  );
}

function ReadList({ tail, onClose, onSelect }: { tail: LiveTail; onClose: () => void; onSelect: (r: LiveRow) => void }) {
  const rows = React.useMemo(() => {
    const out: LiveRow[] = [];
    for (let i = 0; i < tail.ring.size; i++) {
      const r = tail.ring.at(i);
      if (r) out.push(r);
    }
    return out;
  }, [tail]);
  const headingRef = React.useRef<HTMLHeadingElement>(null);
  React.useEffect(() => headingRef.current?.focus(), []);
  return (
    <section aria-labelledby="tail-read-h" className="max-h-[70vh] overflow-auto p-4" data-testid="tail-read-list">
      <h3 id="tail-read-h" ref={headingRef} tabIndex={-1} className="mb-2 text-sm font-semibold">
        {fmtInt(rows.length)} paused rows, oldest first (a sample, not the complete stream)
      </h3>
      <ol className="space-y-1 font-mono text-xs">
        {rows.map((r) => (
          <li key={r.seq}>
            <button type="button" className="w-full text-left hover:bg-surface-2" onClick={() => onSelect(r)}>
              <span>{r.eventTime}</span> · <SafeText value={r.source} expandable={false} max={60} /> · <SafeText value={r.kind} expandable={false} max={60} /> · {r.timeliness || 'timeliness unknown'} ·{' '}
              {r.classification} ·{' '}
              <SafeText value={r.preview} expandable={false} max={400} />
              {r.truncated ? ' · truncated' : ''}
            </button>
          </li>
        ))}
      </ol>
      <Button variant="secondary" className="mt-2" onClick={onClose}>
        Back to the live list
      </Button>
    </section>
  );
}
