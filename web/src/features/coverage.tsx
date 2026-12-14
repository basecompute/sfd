/** Coverage vocabulary. */
import { CircleCheck, CircleHelp, CircleMinus, CircleX, Clock, EyeOff, Hourglass, Radio, Satellite, TriangleAlert } from 'lucide-react';
import { Pill } from '@/components/indicators';
import { humanize } from '@/lib/text';

export function CoverageStatusBadge({ value }: { value: string }) {
  switch (value) {
    case 'full':
      return <Pill tone="ok" icon={CircleCheck} label="Full coverage" />;
    case 'degraded':
      return <Pill tone="warn" icon={TriangleAlert} label="Degraded" title="Required inputs arrive; an optional one is missing or stale" />;
    case 'blind':
      return <Pill tone="danger" icon={EyeOff} label="Cannot run" title="A required input is missing or stale" />;
    case 'disabled':
      return <Pill tone="neutral" icon={CircleMinus} label="Disabled" />;
    case 'unknown':
      return <Pill tone="warn" icon={CircleHelp} label="Coverage unknown" />;
    default:
      return <Pill tone="neutral" icon={CircleHelp} label={humanize(value)} />;
  }
}

/** Arrival state of an event kind. */
export function KindStateBadge({ value }: { value: string }) {
  switch (value) {
    case 'receiving':
      return <Pill tone="ok" icon={Radio} label="Receiving" />;
    case 'stale':
      return <Pill tone="warn" icon={Hourglass} label="Stale" />;
    case 'missing':
      return <Pill tone="danger" icon={CircleX} label="Missing" />;
    default:
      return <Pill tone="neutral" icon={CircleHelp} label={humanize(value)} />;
  }
}

/** Live, scheduled or federated (spec 15.1: "Distinguish live, scheduled and federated sources"). */
export function SourceModeBadge({ mode, quiet }: { mode: string; quiet?: boolean }) {
  if (mode === 'live') return <Pill tone="neutral" icon={Radio} label="Live stream" title="Streamed continuously" quiet={quiet} />;
  if (mode === 'scheduled') return <Pill tone="neutral" icon={Clock} label="Scheduled" title="Pulled on a schedule" quiet={quiet} />;
  if (mode === 'federated') return <Pill tone="neutral" icon={Satellite} label="Federated" title="Queried on demand" quiet={quiet} />;
  return <Pill tone="neutral" icon={Radio} label={humanize(mode)} quiet={quiet} />;
}
