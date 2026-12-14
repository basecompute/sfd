import { QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { invalidationsFor } from '@/live/invalidation';
import { LiveProvider } from '@/live/live-provider';
import type { LiveStatus, LiveStream } from '@/live/stream';
import { DataRegion } from './data-region';
import { AnalysisBadge, analysisNeedsWarning, ConfidenceBadge, SeverityBadge, StatusBadge } from './indicators';

describe('indicators', () => {
  it('never rely on colour alone: every value has an icon and a text label', () => {
    const { container } = render(
      <>
        <SeverityBadge value="critical" />
        <StatusBadge value="false_positive" />
        <AnalysisBadge value="denied" />
        <ConfidenceBadge level="medium" calibrated />
      </>,
    );
    expect(screen.getByText('Critical')).toBeInTheDocument();
    expect(screen.getByText('False positive')).toBeInTheDocument();
    expect(screen.getByText('Analysis denied')).toBeInTheDocument();
    expect(screen.getByText('Medium confidence (calibrated)')).toBeInTheDocument();
    expect(container.querySelectorAll('svg[aria-hidden="true"]').length).toBe(4);
  });

  it('render unknown values generically instead of failing', () => {
    render(
      <>
        <SeverityBadge value="catastrophic" />
        <StatusBadge value="escalated_to_vendor" />
      </>,
    );
    expect(screen.getByText('Severity: Catastrophic')).toBeInTheDocument();
    expect(screen.getByText('Escalated to vendor')).toBeInTheDocument();
  });

  it('treats pending, incomplete, denied and unknown analysis as not cleared', () => {
    expect(['pending', 'incomplete', 'denied', 'something_new'].every(analysisNeedsWarning)).toBe(true);
    expect(analysisNeedsWarning('complete')).toBe(false);
    expect(analysisNeedsWarning('not_requested')).toBe(false);
  });
});

function fakeStream(status: Partial<LiveStatus>) {
  return () =>
    ({
      start: () => undefined,
      stop: () => undefined,
      reconnectNow: () => undefined,
      getStatus: () => status,
    }) as unknown as LiveStream;
}

function Region({ fn }: { fn: () => Promise<string[]> }) {
  const q = useQuery({ queryKey: ['x'], queryFn: fn, retry: false });
  return (
    <DataRegion query={q} label="Things" isEmpty={(d) => d.length === 0} empty={<p>Nothing here.</p>}>
      {(d) => <ul>{d.map((x) => <li key={x}>{x}</li>)}</ul>}
    </DataRegion>
  );
}

function renderRegion(fn: () => Promise<string[]>, status: LiveStatus['state'] = 'live') {
  const client = new QueryClient();
  const factory = vi.fn((opts: { onStatus?: (s: LiveStatus) => void }) => {
    queueMicrotask(() =>
      opts.onStatus?.({ state: status, lastMessageAt: null, lastEventAt: null, connectedAt: null, disconnectedAt: status === 'offline' ? Date.parse('2026-12-12T06:00:00Z') : null, failures: 0, nextAttemptAt: null, cursor: null, reason: null }),
    );
    return fakeStream({ state: status })();
  });
  return render(
    <QueryClientProvider client={client}>
      <LiveProvider enabled onUnauthorized={() => undefined} streamFactory={factory as never}>
        <Region fn={fn} />
      </LiveProvider>
    </QueryClientProvider>,
  );
}

describe('DataRegion', () => {
  it('shows loading, then data with a freshness timestamp', async () => {
    renderRegion(() => Promise.resolve(['a']));
    expect(screen.getByText('Loading Things…')).toBeInTheDocument();
    expect(await screen.findByText('a')).toBeInTheDocument();
    expect(screen.getByText(/Updated/)).toBeInTheDocument();
  });

  it('shows an explicit empty state', async () => {
    renderRegion(() => Promise.resolve([]));
    expect(await screen.findByText('Nothing here.')).toBeInTheDocument();
  });

  it('shows an error with a retry for retryable failures', async () => {
    renderRegion(() => Promise.reject(new ApiError({ kind: 'server', message: 'boom', status: 500 })));
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load Things.');
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });

  it('marks data as not live when the connection is lost', async () => {
    renderRegion(() => Promise.resolve(['a']), 'offline');
    expect(await screen.findByText('a')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/Not live\./)).toBeInTheDocument());
    expect(screen.getByText(/connection lost at/)).toBeInTheDocument();
  });
});

describe('live invalidation', () => {
  it('maps change events to the queries they affect', () => {
    const keys = invalidationsFor({ type: 'change', id: '5', sequence: 5, data: { kind: 'finding.updated', subject_type: 'finding', subject_id: 'fnd_9' } });
    expect(keys).toContainEqual(['findings', 'list']);
    expect(keys).toContainEqual(['findings', 'detail', 'fnd_9']);
    expect(keys).toContainEqual(['overview']);
    expect(invalidationsFor({ type: 'health', id: null, sequence: null, data: {} })).toContainEqual(['health']);
    expect(invalidationsFor({ type: 'change', id: '6', sequence: 6, data: { kind: 'something.new', subject_type: 'novel' } })).toEqual([['overview']]);
  });
  it('handles changes above the clearance: a blank subject id refreshes lists, never a detail keyed by ""', () => {
    const withheld = { reason: 'above_clearance', message: '', classification: 'restricted', clearance: 'internal' };
    const entity = invalidationsFor({ type: 'change', id: '7', sequence: 7, data: { kind: 'entity.updated', subject_type: 'entity', subject_id: '', classification: 'restricted', withheld } });
    expect(entity).toContainEqual(['entities']);
    const finding = invalidationsFor({ type: 'change', id: '8', sequence: 8, data: { kind: 'finding.created', subject_type: 'finding', subject_id: '', classification: 'restricted', withheld } });
    expect(finding).toContainEqual(['findings', 'list']);
    expect(finding.some((k) => k[0] === 'findings' && k[1] === 'detail')).toBe(false);
  });
});
