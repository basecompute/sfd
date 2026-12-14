import { useQuery } from '@tanstack/react-query';
import * as React from 'react';
import { packsDisplay } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { humanize } from '@/lib/text';

/** Chart types this build draws; the others of the fixed `PackChartType` list are named only. */
export const SUPPORTED_CHART_TYPES = ['time_series', 'counter', 'table', 'bar'] as const;

/** A pack's display metadata as the API serves it (typed and validated server-side). */
export type PackDisplay = S.PackDisplayMeta;

export const EMPTY_DISPLAY: PackDisplay = { label: '', summary: null, entity_types: {}, filterable_fields: [], summary_metrics: [], charts: [] };

/** Typed display metadata, or the empty one when absent or not understood. */
export function parseDisplay(raw: unknown): PackDisplay {
  const r = S.PackDisplayMeta.safeParse(raw);
  return r.success ? r.data : EMPTY_DISPLAY;
}

export type DisplayLookup = {
  packLabel: (id: string) => string;
  entityTypes: () => [string, string][];
  filterableFields: (packId: string) => string[];
  packs: () => [string, string][];
  entityTypeLabel: (type: string) => string;
  findingTypeLabel: (type: string) => string;
  display: (packId: string) => PackDisplay | null;
};

/** Generic fallbacks: `inference_node` → "Inference node"; `security.suspected_beaconing` → "Suspected beaconing". */
export function genericEntityType(type: string): string {
  return humanize(type);
}
export function genericFindingType(type: string): string {
  const last = type.includes('.') ? type.slice(type.indexOf('.') + 1) : type;
  return humanize(last);
}

export function buildLookup(items: { id: string; display?: unknown }[] | undefined): DisplayLookup {
  const map = new Map<string, PackDisplay>();
  for (const p of items ?? []) map.set(p.id, parseDisplay(p.display));
  const entityLabels = new Map<string, string>();
  const findingLabels = new Map<string, string>();
  for (const d of map.values()) {
    for (const [k, v] of Object.entries(d.entity_types ?? {})) if (!entityLabels.has(k)) entityLabels.set(k, v);
    for (const m of d.summary_metrics ?? []) {
      if (m.finding_type && !findingLabels.has(m.finding_type)) findingLabels.set(m.finding_type, m.label);
    }
  }
  return {
    packLabel: (id) => map.get(id)?.label || (id === 'sfd-test' ? 'SFD self-test' : id),
    entityTypes: () => [...entityLabels.entries()].sort((a, b) => a[1].localeCompare(b[1])),
    filterableFields: (id) => map.get(id)?.filterable_fields ?? [],
    packs: () => [...map.entries()].map(([id, d]) => [id, d.label || id]),
    entityTypeLabel: (t) => entityLabels.get(t) ?? genericEntityType(t),
    findingTypeLabel: (t) => findingLabels.get(t) ?? genericFindingType(t),
    display: (id) => map.get(id) ?? null,
  };
}

const DisplayContext = React.createContext<DisplayLookup>(buildLookup([]));

/** Loads pack display metadata for every role (`GET /v1/packs/display`, viewer-readable). */
export function DisplayProvider({ children }: { children: React.ReactNode }) {
  const access = useAccess();
  const q = useQuery({ ...packsDisplay(), enabled: access.has('packs') || access.has('findings') });
  const value = React.useMemo(() => buildLookup(q.data?.items), [q.data]);
  return <DisplayContext.Provider value={value}>{children}</DisplayContext.Provider>;
}

export function useDisplay(): DisplayLookup {
  return React.useContext(DisplayContext);
}
