/** Cost wording for inference usage and investigation stages: estimates, and never a made-up 0. */
import type * as S from '@/api/schemas';
import { estimate } from './shared';

export type UsageCost = { cost: number | null; priced: number; unpriced: number; unpricedUnknown: boolean };

/** Cost of a group of usage buckets: priced calls are summed (0 means priced at zero); calls with no price are counted, never valued at 0. */
export function usageCost(bs: Pick<S.UsageBucket, 'estimated_cost' | 'priced_calls' | 'unpriced_calls' | 'attempts'>[]): UsageCost {
  let cost: number | null = null;
  let priced = 0;
  let unpriced = 0;
  let unpricedUnknown = false;
  for (const b of bs) {
    if (b.estimated_cost !== null && b.estimated_cost !== undefined) cost = (cost ?? 0) + b.estimated_cost;
    priced += b.priced_calls;
    if (b.unpriced_calls === null || b.unpriced_calls === undefined) {
      if (b.estimated_cost === null || b.estimated_cost === undefined) unpricedUnknown = true;
    } else unpriced += b.unpriced_calls;
  }
  return { cost, priced, unpriced, unpricedUnknown };
}

/** "≈ $0.06 (estimate)", "not priced", or "≈ $0.06 estimated, plus 3 calls not priced". */
export function costText(c: UsageCost): string {
  if (c.cost === null) return c.unpriced > 0 ? `not priced (${String(c.unpriced)} call${c.unpriced === 1 ? '' : 's'})` : 'not priced';
  const base = estimate(c.cost);
  if (c.unpriced > 0) return `${base.replace(' (estimate)', '')} estimated, plus ${String(c.unpriced)} call${c.unpriced === 1 ? '' : 's'} not priced`;
  if (c.unpricedUnknown) return `${base}, plus calls that may not be priced`;
  return base;
}
