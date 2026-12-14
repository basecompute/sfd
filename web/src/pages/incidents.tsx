/** Incidents: list and detail. */
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, ShieldQuestion, Waypoints } from 'lucide-react';
import { ApiError } from '@/api/errors';
import { incident, incidentsInfinite, useCursorRestart } from '@/api/queries';
import type * as S from '@/api/schemas';
import { NotFoundOrNoAccess } from '@/app/route-states';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, EmptyState } from '@/components/data-region';
import { ClassificationBadge, Pill, SeverityBadge, StatusBadge } from '@/components/indicators';
import { PageHeader, Properties } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { LinkReason, spanMinutes } from '@/features/incidents/shared';
import { useDisplay } from '@/features/packs/display';
import { formatAbsolute, formatDuration, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';

function TimeSpan({ first, last }: { first: string; last: string }) {
  const minutes = spanMinutes(first, last);
  return (
    <span data-testid="time-span">
      <time dateTime={first}>{formatAbsolute(first)}</time> to <time dateTime={last}>{formatAbsolute(last)}</time>
      {minutes !== null ? <span className="text-fg-muted"> ({minutes === 0 ? 'under a minute' : formatDuration(minutes * 60)})</span> : null}
    </span>
  );
}

export function IncidentsPage() {
  useDocumentTitle('Incidents');
  const display = useDisplay();
  const now = useNow();
  const options = incidentsInfinite();
  const q = useInfiniteQuery(options);
  useCursorRestart(q.data?.pages, options.queryKey);
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <PageHeader
        title="Incidents"
        description="Open findings that share an entity or an indicator close together in time are linked into an incident. Linking never merges or changes a finding."
      />
      <DataRegion
        query={q}
        label="Incidents"
        isEmpty={() => items.length === 0 && !q.hasNextPage}
        empty={
          <EmptyState icon={Waypoints} title="No incidents.">
            Findings are linked when they share an entity or indicator within the linking window. Incidents above your clearance are not listed.
          </EmptyState>
        }
      >
        {() => (
          <>
            <Table>
              <caption className="sr-only">Incidents, most recent activity first</caption>
              <THead>
                <TR>
                  <TH>Incident</TH>
                  <TH>Severity</TH>
                  <TH className="text-right">Findings</TH>
                  <TH>Packs</TH>
                  <TH>Activity</TH>
                  <TH>Updated</TH>
                </TR>
              </THead>
              <TBody>
                {items.map((i) => (
                  <TR key={i.incident_id} data-incident-id={i.incident_id}>
                    <TD>
                      <Link to="/incidents/$incidentId" params={{ incidentId: i.incident_id }}>
                        <SafeText value={i.incident_id} mono max={44} expandable={false} />
                      </Link>
                      <span className="mt-0.5 block">
                        <ClassificationBadge value={i.classification} />
                      </span>
                    </TD>
                    <TD>
                      <SeverityBadge value={i.severity} />
                    </TD>
                    <TD className="text-right tabular-nums">{i.member_count}</TD>
                    <TD className="text-xs">{i.packs.map((p) => display.packLabel(p)).join(', ') || '—'}</TD>
                    <TD className="text-xs">
                      <TimeSpan first={i.first_activity} last={i.last_activity} />
                    </TD>
                    <TD className="text-xs whitespace-nowrap">
                      <time dateTime={i.updated_at} title={formatAbsolute(i.updated_at)}>
                        {formatRelative(i.updated_at, now)}
                      </time>
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            <p className="mt-2 text-xs text-fg-muted">Severity is the highest among members not marked likely benign.</p>
            {q.hasNextPage ? (
              <Button variant="outline" size="sm" className="mt-2" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
                {q.isFetchingNextPage ? 'Loading…' : 'Load more'}
              </Button>
            ) : null}
          </>
        )}
      </DataRegion>
    </>
  );
}

export function IncidentDetailPage() {
  const { incidentId } = useParams({ from: '/app/incidents/$incidentId' });
  useDocumentTitle('Incident');
  const q = useQuery(incident(incidentId));
  return (
    <>
      <Link to="/incidents" className="mb-2 inline-flex items-center gap-1 text-sm">
        <ArrowLeft aria-hidden="true" className="size-4" /> Incidents
      </Link>
      {q.error instanceof ApiError && q.error.kind === 'not_found' ? (
        <NotFoundOrNoAccess />
      ) : (
        <DataRegion query={q} label="Incident">
          {(d) => <IncidentView d={d} />}
        </DataRegion>
      )}
    </>
  );
}

function IncidentView({ d }: { d: S.IncidentDetail }) {
  const display = useDisplay();
  const i = d.incident;
  const benign = d.members.filter((m) => m.likely_benign).length;
  return (
    <div className="space-y-4">
      <PageHeader
        title={
          <span className="flex flex-wrap items-baseline gap-2">
            Incident <SafeText value={i.incident_id} mono />
          </span>
        }
        meta={
          <>
            <SeverityBadge value={i.severity} />
            <ClassificationBadge value={i.classification} />
          </>
        }
      />
      <Card>
        <CardHeader>
          <CardTitle>What the host can say about it</CardTitle>
        </CardHeader>
        <CardContent>
          <Properties
            items={[
              ['Severity', <span key="s">Highest among members not marked likely benign{benign ? ` (${String(benign)} marked likely benign)` : ''}</span>],
              ['Activity', <TimeSpan key="t" first={i.first_activity} last={i.last_activity} />],
              ['Findings', String(i.member_count)],
              ['Packs', i.packs.map((p) => display.packLabel(p)).join(', ') || '—'],
              ['Created', formatAbsolute(i.created_at)],
              ['Updated', formatAbsolute(i.updated_at)],
            ]}
          />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Member findings</CardTitle>
          <span className="text-xs text-fg-muted">Each finding keeps its own severity, status and evidence</span>
        </CardHeader>
        <CardContent>
          <Table>
            <caption className="sr-only">Member findings and why each was linked</caption>
            <THead>
              <TR>
                <TH>Finding</TH>
                <TH>Severity</TH>
                <TH>Status</TH>
                <TH>Why linked</TH>
                <TH>Activity</TH>
              </TR>
            </THead>
            <TBody>
              {d.members.map((m) => (
                <TR key={m.finding_id} data-finding-id={m.finding_id}>
                  <TD>
                    <Link to="/findings/$findingId" params={{ findingId: m.finding_id }} className="font-medium">
                      {m.title ? <SafeText value={m.title} max={160} expandable={false} /> : display.findingTypeLabel(m.finding_type)}
                    </Link>
                    <span className="block text-xs text-fg-muted">
                      {m.title ? `${display.findingTypeLabel(m.finding_type)} · ` : null}
                      <SafeText value={m.finding_id} mono max={48} expandable={false} /> · {display.packLabel(m.pack_id)}
                    </span>
                  </TD>
                  <TD>
                    <SeverityBadge value={m.severity} />
                  </TD>
                  <TD>
                    <span className="flex flex-wrap items-center gap-1">
                      <StatusBadge value={m.status} />
                      {m.likely_benign ? <Pill tone="low" icon={ShieldQuestion} label="Likely benign" title="A likely-benign mark is in force: this member does not raise the incident's severity" /> : null}
                    </span>
                  </TD>
                  <TD className="text-sm">
                    <LinkReason reason={m.reason} />
                  </TD>
                  <TD className="text-xs">
                    <TimeSpan first={m.first_activity} last={m.last_activity} />
                    <span className="block text-fg-muted">joined {formatAbsolute(m.joined_at)}</span>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
