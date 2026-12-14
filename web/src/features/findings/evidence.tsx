/** Evidence rendering. */
import { ExternalLinks } from '@/features/external-links';
import type * as React from 'react';
import { Archive, CircleAlert, CircleCheck, CircleDashed, CircleX, EyeOff, FileQuestion, Hourglass, Lock } from 'lucide-react';
import type * as S from '@/api/schemas';
import { ClassificationBadge, Pill } from '@/components/indicators';
import { Properties } from '@/components/page';
import { LongText, SafeLink, SafeText } from '@/components/safe-text';
import { formatAbsolute } from '@/lib/time';
import { humanize } from '@/lib/text';

export function AvailabilityBadge({ value, expired }: { value: string; expired?: boolean }) {
  const v = expired ? 'expired' : value;
  switch (v) {
    case 'available':
      return <Pill tone="ok" icon={CircleCheck} label="Available" />;
    case 'partial':
      return <Pill tone="warn" icon={CircleDashed} label="Partial" title="Only part of the evidence could be retrieved" />;
    case 'stale':
      return <Pill tone="warn" icon={Hourglass} label="Stale" title="The evidence may no longer reflect the source" />;
    case 'unavailable':
      return <Pill tone="danger" icon={CircleX} label="Unavailable" title="The evidence could not be retrieved" />;
    case 'expired':
      return <Pill tone="danger" icon={Archive} label="Expired" title="The source data passed its retention period" />;
    default:
      return <Pill tone="warn" icon={FileQuestion} label={humanize(v)} />;
  }
}

function referenceText(ref: S.Evidence['reference']): { label: string; value: string | null; uri: string | null } {
  switch (ref.kind) {
    case 'event':
      return { label: 'Event', value: ref.event_id ?? null, uri: null };
    case 'observation':
      return { label: 'Observation', value: ref.observation_id ?? null, uri: null };
    case 'query':
      return { label: `Query (${ref.capability ?? 'unknown capability'})`, value: ref.query ?? null, uri: null };
    case 'external':
      return { label: 'External reference', value: null, uri: ref.uri ?? null };
    default:
      return { label: humanize(ref.kind), value: null, uri: null };
  }
}

function withheldText(w: NonNullable<S.Evidence['excerpt_withheld']>): { icon: typeof Lock; title: string } {
  switch (w.reason) {
    case 'above_clearance':
      return { icon: Lock, title: `Excerpt withheld: classified ${humanize(w.classification).toLowerCase()}, above your clearance (${humanize(w.clearance).toLowerCase()}).` };
    case 'expired':
      return { icon: Archive, title: 'Excerpt no longer available: its retention lapsed or the source data expired. The reference and hash remain.' };
    case 'not_captured':
      return { icon: EyeOff, title: 'No excerpt was captured for this evidence (policy did not allow a snapshot, or the evidence was unavailable).' };
    default:
      return { icon: EyeOff, title: `Excerpt withheld (${humanize(w.reason)}).` };
  }
}

export function EvidenceItem({
  ev,
  citedBy,
  entity,
  range,
}: {
  ev: S.Evidence;
  citedBy: string[];
  entity?: { type: string; id: string } | null;
  range?: { start: string; end: string } | null;
}) {
  const ref = referenceText(ev.reference);
  const state = ev.expired ? 'expired' : ev.availability;
  return (
    <article id={`ev-${ev.evidence_id}`} aria-labelledby={`ev-h-${ev.evidence_id}`} className="scroll-mt-16 rounded-md border border-border bg-surface p-3 target:ring-2 target:ring-focus">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h4 id={`ev-h-${ev.evidence_id}`} className="font-mono text-xs font-semibold">
          <SafeText value={ev.evidence_id} max={80} />
        </h4>
        <div className="flex flex-wrap items-center gap-1.5">
          <AvailabilityBadge value={ev.availability} expired={ev.expired} />
          <ClassificationBadge value={ev.classification} />
        </div>
      </header>
      {state !== 'available' ? (
        <p className="mt-1.5 flex items-start gap-1.5 text-sm text-warn-fg">
          <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          <span>
            {state === 'expired'
              ? `The source data expired${ev.source_expires_at ? ` at ${formatAbsolute(ev.source_expires_at)}` : ''}. The reference and content hash below still identify what was seen.`
              : state === 'unavailable'
                ? 'This evidence could not be retrieved.'
                : state === 'partial'
                  ? 'Only part of this evidence could be retrieved.'
                  : state === 'stale'
                    ? 'This evidence may be out of date relative to its source.'
                    : 'This evidence is in an unrecognised state; treat it as unverified.'}
            {ev.availability_note ? (
              <>
                {' '}
                Note: <SafeText value={ev.availability_note} max={400} />
              </>
            ) : null}
          </span>
        </p>
      ) : null}
      <Properties
        className="mt-2"
        items={[
          ['Source', <SafeText key="s" value={ev.source_id} mono />],
          [
            ref.label,
            ref.uri !== null ? (
              <SafeLink key="r" href={ref.uri} />
            ) : ref.value !== null ? (
              <SafeText key="r" value={ref.value} mono max={300} />
            ) : (
              '—'
            ),
          ],
          ...(ev.time_range ? ([['Time range', `${formatAbsolute(ev.time_range.start)} to ${formatAbsolute(ev.time_range.end)}`]] as [string, string][]) : []),
          ['Retrieved', formatAbsolute(ev.retrieved_at)],
          ...(ev.content_hash ? ([['Content hash', <SafeText key="h" value={ev.content_hash} mono max={80} />]] as [string, React.ReactNode][]) : []),
          ...(ev.source_expires_at && !ev.expired ? ([['Source expires', formatAbsolute(ev.source_expires_at)]] as [string, string][]) : []),
          ...(citedBy.length ? ([['Cited by', citedBy.join(', ')]] as [string, string][]) : []),
        ]}
      />
      <ExternalLinks
        className="mt-2"
        lead="In your tools:"
        context={{ source_id: ev.source_id, from: ev.time_range?.start ?? range?.start ?? null, to: ev.time_range?.end ?? range?.end ?? null, entity_type: entity?.type ?? null, entity_id: entity?.id ?? null }}
      />
      <div className="mt-2">
        {ev.excerpt ? (
          <>
            <p className="mb-1 text-xs font-medium text-fg-muted">
              Excerpt (untrusted telemetry, shown as text){ev.excerpt.truncated ? ' · truncated by the server' : ''}
            </p>
            <LongText value={ev.excerpt.content} mono label={`Excerpt of evidence ${ev.evidence_id}`} />
          </>
        ) : ev.excerpt_withheld ? (
          (() => {
            const w = withheldText(ev.excerpt_withheld);
            return (
              <p className="flex items-start gap-1.5 rounded-md border border-dashed border-border-strong px-2.5 py-2 text-sm text-fg-muted">
                <w.icon aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
                <span>
                  {w.title} <SafeText value={ev.excerpt_withheld.message} max={300} />
                </span>
              </p>
            );
          })()
        ) : (
          <p className="text-sm text-fg-muted">No excerpt is stored for this evidence.</p>
        )}
      </div>
    </article>
  );
}

