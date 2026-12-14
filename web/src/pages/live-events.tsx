/** Top-level live events page with the server-side filter set (changing a filter reconnects). */
import { useNavigate, useSearch } from '@tanstack/react-router';
import * as React from 'react';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { NotAvailable, PageHeader } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Input, Label, Select } from '@/components/ui/input';
import { LiveEventsView } from '@/live-events/view';
import type { TailFilters } from '@/live-events/tail';

const list = (s: string | undefined) =>
  (s ?? '')
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean)
    .slice(0, 20);

export function LiveEventsPage() {
  useDocumentTitle('Live events');
  const access = useAccess();
  const canTail = access.has('event_tail') && access.can('open_event_tail');
  const search = useSearch({ from: '/app/live' });
  const navigate = useNavigate({ from: '/live' });
  const [q, setQ] = React.useState(search.q ?? '');
  React.useEffect(() => {
    const t = setTimeout(() => {
      if ((search.q ?? '') !== q.trim()) void navigate({ search: (s) => ({ ...s, q: q.trim() || undefined }), replace: true });
    }, 500);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);
  const filters = React.useMemo<TailFilters>(
    () => ({
      sources: list(search.source),
      kinds: list(search.kind),
      ...(search.entity_type && search.entity_id ? { entityType: search.entity_type, entityId: search.entity_id } : {}),
      ...(search.timeliness ? { timeliness: search.timeliness } : {}),
      ...(search.q ? { q: search.q } : {}),
    }),
    [search],
  );
  if (!canTail) {
    return (
      <>
        <PageHeader title="Live events" />
        <NotAvailable what="The live events view" />
      </>
    );
  }
  const set = (patch: Record<string, string | undefined>) => void navigate({ search: (s) => ({ ...s, ...patch }), replace: true });
  return (
    <>
      <PageHeader title="Live events" description="Incoming telemetry as it arrives, sampled and bounded so the browser stays responsive." />
      <form role="search" aria-label="Filter live events (server side)" className="mb-3 flex flex-wrap items-end gap-2" onSubmit={(e) => e.preventDefault()}>
        <FilterInput id="lv-source" label="Sources (comma separated)" value={search.source} onCommit={(v) => set({ source: v })} />
        <FilterInput id="lv-kind" label="Kinds or prefixes" value={search.kind} onCommit={(v) => set({ kind: v })} />
        <FilterInput id="lv-etype" label="Entity type" value={search.entity_type} onCommit={(v) => set({ entity_type: v })} />
        <FilterInput id="lv-eid" label="Entity id" value={search.entity_id} onCommit={(v) => set({ entity_id: v })} />
        <div className="flex flex-col gap-0.5">
          <Label htmlFor="lv-time">Timeliness</Label>
          <Select id="lv-time" value={search.timeliness ?? ''} onChange={(e) => set({ timeliness: e.target.value || undefined })}>
            <option value="">Any</option>
            <option value="on_time">On time</option>
            <option value="late">Late</option>
          </Select>
        </div>
        <div className="flex min-w-56 flex-1 flex-col gap-0.5">
          <Label htmlFor="lv-q">Contains (server side)</Label>
          <Input id="lv-q" data-page-search="" value={q} maxLength={200} onChange={(e) => setQ(e.target.value.slice(0, 200))} />
        </div>
        <Button variant="ghost" size="sm" onClick={() => void navigate({ search: {}, replace: true })}>
          Clear filters
        </Button>
      </form>
      <LiveEventsView filters={filters} />
    </>
  );
}

function FilterInput({ id, label, value, onCommit }: { id: string; label: string; value: string | undefined; onCommit: (v: string | undefined) => void }) {
  const [v, setV] = React.useState(value ?? '');
  React.useEffect(() => setV(value ?? ''), [value]);
  return (
    <div className="flex flex-col gap-0.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        value={v}
        maxLength={300}
        onChange={(e) => setV(e.target.value)}
        onBlur={() => onCommit(v.trim() || undefined)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') onCommit(v.trim() || undefined);
        }}
        className="w-44"
      />
    </div>
  );
}
