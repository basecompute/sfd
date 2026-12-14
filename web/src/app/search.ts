/** URL search-parameter schemas. */
import { z } from 'zod';
import { isTimeRange, type TimeRangeValue } from '@/lib/time';

const list = z
  .union([z.string(), z.array(z.string())])
  .optional()
  .transform((v) => {
    if (v === undefined) return undefined;
    const arr = (Array.isArray(v) ? v : v.split(',')).map((s) => s.trim()).filter(Boolean);
    return arr.length ? Array.from(new Set(arr)).slice(0, 20) : undefined;
  })
  .catch(undefined);

const str = (max = 200) =>
  z
    .string()
    .optional()
    .transform((v) => (v && v.trim() ? v.slice(0, max) : undefined))
    .catch(undefined);

const range = z
  .string()
  .optional()
  .transform((v): TimeRangeValue | 'all' | undefined => (v === 'all' ? 'all' : isTimeRange(v) ? v : undefined))
  .catch(undefined);

/** Default inbox: the findings that still need attention. */
export const ACTIVE_STATUSES = ['open', 'acknowledged', 'investigating'] as const;

export const findingsSearchSchema = z.object({
  q: str(),
  status: list,
  severity: list,
  confidence: list,
  analysis: list,
  pack: list,
  type: list,
  entity_type: str(128),
  entity_id: str(512),
  range,
  sort: z
    .enum(['updated_desc', 'created_desc', 'severity_desc'])
    .optional()
    .catch(undefined),
  test: z.literal('include').optional().catch(undefined),
  external: z.literal('pending').optional().catch(undefined),
  disposition: list,
  priority: list,
});
export type FindingsSearch = z.output<typeof findingsSearchSchema>;

export function effectiveStatuses(search: FindingsSearch): string[] | undefined {
  if (!search.status) return [...ACTIVE_STATUSES];
  if (search.status.includes('all')) return undefined;
  return search.status;
}

export const overviewSearchSchema = z.object({
  range: z
    .string()
    .optional()
    .transform((v): TimeRangeValue | undefined => (isTimeRange(v) ? v : undefined))
    .catch(undefined),
  pack: str(128),
});
export type OverviewSearch = z.output<typeof overviewSearchSchema>;

export const signInSearchSchema = z.object({
  redirect: str(2000),
  reason: z.enum(['expired', 'signed_out']).optional().catch(undefined),
});

export const entitiesSearchSchema = z.object({ type: str(128), q: str(512) });

export const settingsAuditSearchSchema = z.object({ actor: str(), action: str(), target: str() });

export const investigationsSearchSchema = z.object({
  status: str(32),
  waiting: str(32),
  trigger: str(32),
  pack: str(128),
  finding: str(256),
  sampled: z.coerce.boolean().optional().catch(undefined),
  range: z
    .string()
    .optional()
    .transform((v): TimeRangeValue | undefined => (isTimeRange(v) ? v : undefined))
    .catch(undefined),
});

export const liveSearchSchema = z.object({
  source: str(600),
  kind: str(600),
  entity_type: str(128),
  entity_id: str(512),
  timeliness: str(32),
  q: str(200),
});
