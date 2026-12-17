/** Top-level live events page with the server-side filter set (changing a filter reconnects). */
import { useNavigate, useSearch } from '@tanstack/react-router';
import { Boxes, Clock, Database, Fingerprint, Tag } from 'lucide-react';
import * as React from 'react';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { NotAvailable, PageHeader } from '@/components/page';
import { FilterMenu } from '@/components/ui/filter-menu';
import { ResetButton, Toolbar, ToolbarRow, ToolbarSearch } from '@/components/ui/toolbar';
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
  React.useEffect(() => setQ((cur) => (cur.trim() === (search.q ?? '') ? cur : (search.q ?? ''))), [search.q]);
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
      <PageHeader title="Live events" />
      <Toolbar label="Filter live events (server side)" className="flex-col items-stretch">
        <ToolbarRow className="items-center">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            <FilterMenu
              facets={[
                { id: 'source', label: 'Sources', icon: Database, text: { placeholder: 'Comma separated' }, value: search.source ? [search.source] : undefined, onChange: (v) => set({ source: v?.[0] }), options: [] },
                { id: 'kind', label: 'Kinds or prefixes', icon: Tag, text: { placeholder: 'e.g. dns, conn' }, value: search.kind ? [search.kind] : undefined, onChange: (v) => set({ kind: v?.[0] }), options: [] },
                { id: 'entity_type', label: 'Entity type', icon: Boxes, text: { placeholder: 'e.g. host' }, value: search.entity_type ? [search.entity_type] : undefined, onChange: (v) => set({ entity_type: v?.[0] }), options: [], note: 'Used together with an entity id.' },
                { id: 'entity_id', label: 'Entity id', icon: Fingerprint, text: {}, value: search.entity_id ? [search.entity_id] : undefined, onChange: (v) => set({ entity_id: v?.[0] }), options: [], note: 'Used together with an entity type.' },
                {
                  id: 'timeliness',
                  label: 'Timeliness',
                  icon: Clock,
                  single: true,
                  value: search.timeliness ? [search.timeliness] : undefined,
                  onChange: (v) => set({ timeliness: v?.[0] || undefined }),
                  options: [
                    { value: '', label: 'Any' },
                    { value: 'on_time', label: 'On time' },
                    { value: 'late', label: 'Late' },
                  ],
                },
              ]}
            />
            {Object.values(search).some(Boolean) ? <ResetButton onClick={() => void navigate({ search: {}, replace: true })}>Clear filters</ResetButton> : null}
          </div>
          {/* Hides rows already shown as you type; once typing pauses, the server sends only matching events. */}
          <ToolbarSearch id="lv-q" label="Search events" data-page-search="" value={q} maxLength={100} onChange={(e) => setQ(e.target.value.slice(0, 100))} className="sm:ml-auto" />
        </ToolbarRow>
      </Toolbar>
      <LiveEventsView filters={filters} search={{ value: q, onChange: setQ }} />
    </>
  );
}
