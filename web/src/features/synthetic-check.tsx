import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { FlaskConical } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { findingDetail } from '@/api/queries';
import { ApiError, describeError } from '@/api/errors';
import * as S from '@/api/schemas';
import { Button } from '@/components/ui/button';
import { useLive } from '@/live/live-provider';
import { SYNTHETIC_TYPE, TestBadge } from './findings/synthetic';

export type SyntheticState =
  | { phase: 'idle' }
  | { phase: 'running'; result: S.SyntheticCheckResult; startedAt: number }
  | { phase: 'found'; result: S.SyntheticCheckResult; finding: S.Finding }
  | { phase: 'timeout'; result: S.SyntheticCheckResult }
  | { phase: 'unsupported'; message: string }
  | { phase: 'error'; error: unknown };

const TIMEOUT_MS = 120_000;

async function findSynthetic(result: S.SyntheticCheckResult): Promise<S.Finding | null> {
  if (result.finding_id) {
    try {
      const d = await call(api.GET('/v1/findings/{id}', { params: { path: { id: result.finding_id } } }), S.FindingDetail);
      return d.finding;
    } catch (e) {
      if (!(e instanceof ApiError && e.kind === 'not_found')) throw e;
    }
  }
  // Synthetic findings are left out of lists unless asked for.
  const page = await call(api.GET('/v1/findings', { params: { query: { include_synthetic: true, type: [SYNTHETIC_TYPE], status: ['open', 'acknowledged', 'investigating', 'resolved'], sort: 'created_desc', limit: 50 } } }), S.FindingPage);
  return page.items.find((f) => f.dedupe_key === result.dedupe_key || f.finding_id === result.finding_id) ?? null;
}

export function useSyntheticCheck() {
  const [state, setState] = React.useState<SyntheticState>({ phase: 'idle' });
  const { subscribe } = useLive();
  const client = useQueryClient();
  const start = useMutation({
    mutationFn: () => call(api.POST('/v1/diagnostics/synthetic-finding', { body: {} }), S.SyntheticCheckResult),
    onSuccess: (result) => setState({ phase: 'running', result, startedAt: Date.now() }),
    onError: (e) => {
      if (e instanceof ApiError && (e.status === 501 || e.code === 'not_supported')) setState({ phase: 'unsupported', message: e.message });
      else setState({ phase: 'error', error: e });
    },
  });

  const running = state.phase === 'running' ? state : null;
  React.useEffect(() => {
    if (!running) return;
    let done = false;
    const check = async () => {
      if (done) return;
      try {
        const f = await findSynthetic(running.result);
        if (f && !done) {
          done = true;
          setState({ phase: 'found', result: running.result, finding: f });
          void client.invalidateQueries({ queryKey: ['findings'] });
        }
      } catch {
        /* keep waiting; the timeout reports failure */
      }
    };
    void check();
    const unsubscribe = subscribe((e) => {
      const d = e.data as { subject_type?: unknown; subject_id?: unknown } | null;
      if (d && d.subject_type === 'finding' && (!running.result.finding_id || d.subject_id === running.result.finding_id)) void check();
    });
    const poll = setInterval(() => void check(), 3000);
    const timeout = setTimeout(() => {
      if (!done) {
        done = true;
        setState({ phase: 'timeout', result: running.result });
      }
    }, Math.max(0, TIMEOUT_MS - (Date.now() - running.startedAt)));
    return () => {
      done = true;
      unsubscribe();
      clearInterval(poll);
      clearTimeout(timeout);
    };
  }, [running, subscribe, client]);

  return { state, run: () => start.mutate(), starting: start.isPending };
}

export function SyntheticCheckPanel({ check, canRun }: { check: ReturnType<typeof useSyntheticCheck>; canRun: boolean }) {
  const { state, run, starting } = check;
  return (
    <div className="space-y-2" data-testid="synthetic-check" data-phase={state.phase}>
      {state.phase === 'idle' || state.phase === 'error' || state.phase === 'timeout' ? (
        canRun ? (
          <Button size="sm" onClick={run} disabled={starting}>
            <FlaskConical aria-hidden="true" /> {starting ? 'Starting…' : state.phase === 'idle' ? 'Run the end-to-end check' : 'Run it again'}
          </Button>
        ) : (
          <p className="text-sm text-fg-muted">An administrator can run this check.</p>
        )
      ) : null}
      <div role="status" aria-live="polite" className="text-sm">
        {state.phase === 'running' ? (
          <p>
            A synthetic event was fed through <code>{state.result.source_id}</code>. Waiting for the synthetic finding to appear (live stream, with polling as a fallback)…
          </p>
        ) : state.phase === 'found' ? (
          <div className="space-y-1">
            <p className="flex flex-wrap items-center gap-2">
              <TestBadge /> The pipeline produced the synthetic finding:{' '}
              <Link to="/findings/$findingId" params={{ findingId: state.finding.finding_id }}>
                open it
              </Link>
            </p>
            <SyntheticResolution findingId={state.finding.finding_id} />
            <p className="text-xs text-fg-muted">
              {state.result.outputs.length
                ? `Outputs receiving a delivery marked as a test: ${state.result.outputs.join(', ')}.`
                : 'No outputs are configured, so nothing was delivered.'}{' '}
              It is left out of the overview and of the inbox (unless you include test findings), and the runtime resolves it when the check completes.
            </p>
          </div>
        ) : state.phase === 'timeout' ? (
          <p className="text-warn-fg">No synthetic finding appeared within two minutes. The event was fed through {state.result.source_id}; check the source and the runtime page.</p>
        ) : state.phase === 'error' ? (
          <p className="text-danger-fg">
            The check could not start: {describeError(state.error).message} {describeError(state.error).detail ?? ''}
          </p>
        ) : null}
      </div>
    </div>
  );
}

function SyntheticResolution({ findingId }: { findingId: string }) {
  const q = useQuery({
    ...findingDetail(findingId),
    refetchInterval: (query) => (query.state.data?.finding.status === 'resolved' ? false : 3000),
  });
  const f = q.data?.finding;
  if (!f) return null;
  return (
    <p className="text-sm" data-testid="synthetic-resolution" data-status={f.status}>
      {f.status === 'resolved'
        ? `Resolved itself${f.updated_at ? ` at ${new Date(f.updated_at).toLocaleTimeString()}` : ''} (revision ${String(f.revision)}). The check is complete.`
        : `Status: ${f.status}. Waiting for the runtime to resolve it once its deliveries complete…`}
    </p>
  );
}
