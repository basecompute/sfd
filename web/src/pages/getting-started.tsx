/** Guided setup checklist. */
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { CircleCheck, CircleDashed, CircleMinus, CircleSlash } from 'lucide-react';
import * as React from 'react';
import { monitors, outputs, overview, packs, sources } from '@/api/queries';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { FreshnessStamp } from '@/components/data-region';
import { PageHeader } from '@/components/page';
import { Button } from '@/components/ui/button';
import { cardSurface } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { CreateResourceDialog, type ResourceKind } from '@/features/create-resource';
import { SyntheticCheckPanel, useSyntheticCheck } from '@/features/synthetic-check';
import { cn } from '@/lib/utils';
import { useConfigRevision } from '@/features/config-revision';

type StepState = 'done' | 'todo' | 'unavailable' | 'optional' | 'loading';

type Step = { id: string; title: string; state: StepState; detail: React.ReactNode; action?: React.ReactNode; alwaysShowAction?: boolean };

function StateIcon({ state }: { state: StepState }) {
  switch (state) {
    case 'done':
      return <CircleCheck aria-hidden="true" className="size-5 text-ok-fg" />;
    case 'todo':
      return <CircleDashed aria-hidden="true" className="size-5 text-warn-fg" />;
    case 'optional':
      return <CircleMinus aria-hidden="true" className="size-5 text-fg-subtle" />;
    case 'unavailable':
      return <CircleSlash aria-hidden="true" className="size-5 text-fg-subtle" />;
    default:
      return <CircleDashed aria-hidden="true" className="size-5 animate-pulse text-fg-subtle" />;
  }
}

const stateText: Record<StepState, string> = {
  done: 'Done',
  todo: 'Not done',
  optional: 'Optional, not done',
  unavailable: 'Not yet available in this build',
  loading: 'In progress…',
};

export function GettingStartedPage() {
  useDocumentTitle('Setup checklist');
  const access = useAccess();
  // `admin` here means "may change configuration" (permission), never a role name.
  const admin = access.can('administer_configuration');
  const src = useQuery({ ...sources(), enabled: access.can('read_sources') && access.has('sources') });
  const pk = useQuery({ ...packs(), enabled: access.can('read_packs') && access.has('packs') });
  const mon = useQuery({ ...monitors(), enabled: access.can('read_packs') && access.has('monitors') });
  const out = useQuery({ ...outputs(), enabled: access.can('read_outputs') && access.has('outputs') });
  const ov = useQuery({ ...overview({}), enabled: access.has('overview') });
  const baseRevision = useConfigRevision();
  const [adding, setAdding] = React.useState<ResourceKind | null>(null);
  const check = useSyntheticCheck();
  const verifyState: StepState =
    check.state.phase === 'found' ? 'done' : check.state.phase === 'unsupported' ? 'unavailable' : check.state.phase === 'running' ? 'loading' : 'todo';

  const sourceList = src.data?.items ?? null;
  const anySource = admin ? (sourceList ? sourceList.length > 0 : null) : ov.data ? ov.data.sources.length > 0 : null;
  const receiving = admin ? (sourceList ? sourceList.some((s) => s.events_accepted > 0 || s.last_event_at) : null) : ov.data ? ov.data.sources.some((s) => s.last_event_at) : null;
  const packEnabled = pk.data ? pk.data.items.some((p) => p.enabled) : ov.data ? ov.data.packs.some((p) => p.enabled) : null;
  const monitorActive = mon.data ? mon.data.items.some((m) => m.state === 'active') : null;
  const anyOutput = out.data ? out.data.items.length > 0 : null;

  const st = (v: boolean | null, missing: StepState = 'todo'): StepState => (v === null ? 'loading' : v ? 'done' : missing);

  const steps: Step[] = [
    { id: 'admin', title: 'Create the initial administrator', state: 'done', detail: 'Done when this deployment was set up.' },
    {
      id: 'source',
      title: 'Connect a source',
      state: st(anySource),
      detail: anySource ? `${String(sourceList?.length ?? ov.data?.sources.length ?? 0)} source(s) configured.` : 'Nothing is monitored until at least one source is connected.',
      action: admin && access.has('sources') ? (
        <span className="flex flex-wrap gap-2">
          <Button onClick={() => setAdding('sources')} disabled={baseRevision === undefined}>
            Add a source
          </Button>
          <Link to="/sources" className="self-center text-sm">
            Sources
          </Link>
        </span>
      ) : undefined,
    },
    {
      id: 'test',
      title: 'Test the source and preview telemetry',
      state: st(receiving),
      detail: receiving ? 'Telemetry is arriving.' : 'No events have arrived yet. Open a source and use “Test and preview” to check connectivity and see redacted sample events.',
      action: admin && sourceList?.[0] ? (
        <Link to="/sources/$sourceId" params={{ sourceId: sourceList[0].id }} className="text-sm">
          Test {sourceList[0].id}
        </Link>
      ) : undefined,
    },
    {
      id: 'inference',
      title: 'Configure an inference provider',
      state: access.has('inference') ? 'todo' : 'unavailable',
      detail: 'Model-assisted analysis arrives in a later phase. Deterministic detection works without it.',
    },
    {
      id: 'pack',
      title: 'Enable a pack or monitor',
      state: st(packEnabled === null && monitorActive === null ? null : Boolean(packEnabled) || Boolean(monitorActive)),
      detail: packEnabled || monitorActive ? 'Detection is enabled. Check the pack coverage for anything that cannot run.' : 'Enable a pack whose required event kinds your sources provide.',
      action: admin ? (
        <Link to="/packs" className="text-sm">
          Packs and monitors
        </Link>
      ) : undefined,
    },
    {
      id: 'output',
      title: 'Configure an output (optional)',
      state: anyOutput === null ? (admin ? 'loading' : 'optional') : anyOutput ? 'done' : 'optional',
      detail: 'Deliver findings to a webhook, chat or incident tool. Without one, findings stay in the dashboard and API.',
      action: admin && access.has('outputs') ? (
        <span className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={() => setAdding('outputs')} disabled={baseRevision === undefined}>
            Add an output
          </Button>
          <Link to="/integrations" className="self-center text-sm">
            Integrations
          </Link>
        </span>
      ) : undefined,
    },
    {
      id: 'verify',
      title: 'Verify an end-to-end synthetic finding',
      state: verifyState,
      detail:
        check.state.phase === 'unsupported' ? (
          <>This runtime cannot run the end-to-end check ({check.state.message}).</>
        ) : (
          'Feeds one clearly marked synthetic event through a real source and waits for the finding it produces. The finding is labelled Test everywhere and left out of the overview and the default inbox.'
        ),
      action: <SyntheticCheckPanel check={check} canRun={access.can('run_synthetic_check')} />,
      alwaysShowAction: true,
    },
  ];
  const remaining = steps.filter((s) => s.state === 'todo').length;

  return (
    // A single-column checklist, left-aligned like every other page and kept to a readable width.
    <div className="w-full max-w-3xl">
      <PageHeader
        title="Setup checklist"
        description={remaining ? `${String(remaining)} required step${remaining === 1 ? '' : 's'} left. Until they are done, an empty findings list says nothing about the environment.` : 'Every available setup step is done.'}
      />
      {ov.data ? (
        <div className="mb-2 flex justify-end">
          <FreshnessStamp at={ov.dataUpdatedAt} label="Checked" />
        </div>
      ) : null}
      {!admin ? <p className="mb-3 text-sm text-fg-muted">An administrator completes these steps; you can see their state.</p> : null}
      <ol className="space-y-3">
        {steps.map((s, i) => (
          <li key={s.id} className={cn('flex gap-3.5 px-5 py-4', cardSurface, s.state === 'todo' && 'ring-1 ring-warn-border')}>
            <StateIcon state={s.state} />
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold">
                {i + 1}. {s.title}
              </h2>
              <p className="text-xs font-medium text-fg-muted">{stateText[s.state]}</p>
              <p className="mt-1 text-sm">{s.detail}</p>
              {s.action && (s.alwaysShowAction ? s.state !== 'unavailable' : s.state !== 'done' && s.state !== 'unavailable') ? <div className="mt-2">{s.action}</div> : null}
            </div>
          </li>
        ))}
      </ol>
      {src.isPending && admin ? <Skeleton className="mt-2 h-4 w-40" /> : null}
      {adding ? <CreateResourceDialog kind={adding} open onClose={() => setAdding(null)} baseRevision={baseRevision} /> : null}
    </div>
  );
}
