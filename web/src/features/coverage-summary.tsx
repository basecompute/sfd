/** Coverage and source state, shown wherever "nothing found" could be misread as "all clear" (spec 15.1: an empty findings inbox must not imply the environment is safe). */
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { EyeOff, Radar, ShieldQuestion } from 'lucide-react';
import { overview } from '@/api/queries';
import { useAccess } from '@/app/auth';
import { FreshnessStamp } from '@/components/data-region';
import { Pill } from '@/components/indicators';
import { Skeleton } from '@/components/ui/skeleton';

export function CoverageSummary({ title }: { title: string }) {
  const access = useAccess();
  const q = useQuery({ ...overview({}), enabled: access.has('overview') });
  const d = q.data;
  const stale = d?.sources.filter((s) => s.stale).length ?? 0;
  const failing = d?.sources.filter((s) => s.failing).length ?? 0;
  const blind = d?.coverage_gaps.filter((g) => g.status === 'blind').length ?? 0;
  const degraded = d?.coverage_gaps.filter((g) => g.status === 'degraded').length ?? 0;
  return (
    <section
      aria-label="Monitoring coverage"
      data-testid="coverage-summary"
      className="rounded-lg border border-warn-border bg-surface px-4 py-3"
    >
      <h2 className="flex items-center gap-2 text-sm font-semibold">
        <ShieldQuestion aria-hidden="true" className="size-4" /> {title}
      </h2>
      <p className="mt-1 text-sm text-fg-muted">
        An empty list is not an all-clear. Findings only come from telemetry that arrives and detectors that can run.
      </p>
      {q.isPending && access.has('overview') ? (
        <Skeleton className="mt-2 h-6 w-2/3" />
      ) : d ? (
        <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
          <Pill
            tone={d.sources.length === 0 ? 'danger' : 'neutral'}
            icon={Radar}
            label={d.sources.length === 0 ? 'No sources reporting' : `${String(d.sources.length)} sources`}
          />
          <Pill tone={stale ? 'warn' : 'ok'} icon={Radar} label={`${String(stale)} stale`} />
          <Pill tone={failing ? 'danger' : 'ok'} icon={Radar} label={`${String(failing)} failing`} />
          {d.coverage_as_of ? (
            <>
              <Pill tone={blind ? 'danger' : 'ok'} icon={EyeOff} label={`${String(blind)} detectors cannot run`} />
              <Pill tone={degraded ? 'warn' : 'ok'} icon={EyeOff} label={`${String(degraded)} degraded`} />
            </>
          ) : (
            <Pill tone="warn" icon={EyeOff} label="Coverage not computed yet" />
          )}
          <FreshnessStamp at={d.generated_at} label="As of" />
        </div>
      ) : (
        <p className="mt-2 text-sm text-warn-fg">Coverage could not be loaded, so it is unknown.</p>
      )}
      <p className="mt-2 text-sm">
        <Link to="/">Review coverage on the overview</Link>
        {access.can('read_sources') ? (
          <>
            {' · '}
            <Link to="/sources">Sources</Link>
          </>
        ) : null}
        {access.can('read_packs') ? (
          <>
            {' · '}
            <Link to="/packs">Packs and monitors</Link>
          </>
        ) : null}
      </p>
    </section>
  );
}
