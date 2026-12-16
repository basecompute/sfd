/** Out-of-process worker detectors, from the administrator health snapshot (`detail.workers`). */
import { ChevronRight, Cpu } from 'lucide-react';
import { z } from 'zod';
import { HealthBadge } from '@/components/indicators';
import { LongText, SafeText } from '@/components/safe-text';
import { Card, CardContent, CardHead, nestedPanel } from '@/components/ui/card';
import { humanize } from '@/lib/text';
import { cn } from '@/lib/utils';

const str = z.string().nullish();
const n = z.number().nullish();
export const WorkerView = z
  .object({
    detector_id: z.string(),
    command: str,
    state: z.string(),
    pid: n,
    generation: n,
    restarts: n,
    calls: n,
    failed_calls: n,
    last_error: str,
    last_exit: str,
    start_error: str,
    version: str,
    sdk: str,
    event_kinds: z.array(z.string()).nullish(),
    sources: z.array(z.string()).nullish(),
    rules: z.array(z.string()).nullish(),
    output_tail: z.array(z.string()).nullish(),
  })
  .loose();
export type WorkerView = z.infer<typeof WorkerView>;

export function workersOf(detail: unknown): WorkerView[] {
  if (!detail || typeof detail !== 'object') return [];
  const raw = (detail as Record<string, unknown>).workers;
  const r = z.array(WorkerView).safeParse(raw);
  return r.success ? r.data : [];
}

const tone: Record<string, string> = { running: 'ok', restarting: 'degraded', stopped: 'disabled', not_started: 'failed' };

export function WorkersCard({ detail }: { detail: unknown }) {
  const workers = workersOf(detail);
  if (workers.length === 0) return null;
  return (
    <Card data-testid="runtime-workers">
      <CardHead icon={Cpu} title="Worker detectors" description={<span data-testid="worker-isolation">Each runs in its own process: process isolation, not a sandbox</span>} />
      <CardContent className="space-y-2">
        <p className="text-xs text-fg-muted">
          A worker cannot touch the daemon&apos;s memory, but it runs with the daemon&apos;s user and can read and reach what that user can. Run only workers
          you trust.
        </p>
        {workers.map((w) => (
          <section key={w.detector_id} className={cn(nestedPanel, 'text-sm')} data-worker={w.detector_id} aria-label={`Worker ${w.detector_id}`}>
            <div className="flex flex-wrap items-center gap-2">
              <SafeText value={w.detector_id} mono max={80} expandable={false} />
              <HealthBadge value={tone[w.state] ?? w.state} label={humanize(w.state)} />
              <span className="text-xs text-fg-muted">
                {w.pid ? `pid ${String(w.pid)} · ` : ''}
                {String(w.restarts ?? 0)} restart{w.restarts === 1 ? '' : 's'} · {String(w.calls ?? 0)} call{w.calls === 1 ? '' : 's'}
                {w.failed_calls ? `, ${String(w.failed_calls)} failed` : ''}
                {w.version ? ` · version ${w.version}` : ''}
                {w.sdk ? ` · SDK ${w.sdk}` : ''}
              </span>
            </div>
            {w.start_error ? (
              <p className="mt-1 text-xs text-danger-fg" data-testid="worker-start-error">
                Did not start: <SafeText value={w.start_error} max={600} />
              </p>
            ) : null}
            {w.last_error ? (
              <p className="mt-1 text-xs text-danger-fg">
                Last error: <SafeText value={w.last_error} max={600} />
              </p>
            ) : null}
            {w.command || w.event_kinds?.length || w.last_exit || w.output_tail?.length ? (
              <details className="group/w mt-2">
                <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-xs font-medium text-fg-muted select-none hover:text-fg [&::-webkit-details-marker]:hidden">
                  <ChevronRight aria-hidden="true" className="size-3.5 transition-transform group-open/w:rotate-90" /> Command, inputs and recent output
                </summary>
                <div className="mt-1.5 space-y-1 pl-4.5">
                  {w.command ? (
                    <p className="text-xs text-fg-muted">
                      Command <SafeText value={w.command} mono max={200} />
                    </p>
                  ) : null}
                  {w.event_kinds?.length ? <p className="text-xs text-fg-muted">Consumes {w.event_kinds.join(', ')}{w.sources?.length ? ` from ${w.sources.join(', ')}` : ' from every source'}</p> : null}
                  {w.last_exit ? (
                    <p className="text-xs text-fg-muted">
                      Last exit: <SafeText value={w.last_exit} max={300} />
                    </p>
                  ) : null}
                  {w.output_tail?.length ? <LongText value={w.output_tail.join('\n')} mono label={`Recent output of ${w.detector_id} (untrusted)`} max={8000} /> : null}
                </div>
              </details>
            ) : null}
          </section>
        ))}
      </CardContent>
    </Card>
  );
}
