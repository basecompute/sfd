import { renderHook, act } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type * as S from '@/api/schemas';
import { useStableOrder } from './stable-order';

const f = (id: string, revision = 1): S.Finding => ({ finding_id: id, revision, title: id, status: 'open' }) as S.Finding;

describe('useStableOrder', () => {
  it('keeps rows in place, counts new ones, flags updates and keeps rows that stopped matching', () => {
    const { result, rerender } = renderHook(({ latest, key, pages }) => useStableOrder(latest, key, pages), {
      initialProps: { latest: [f('a'), f('b'), f('c')] as S.Finding[] | undefined, key: 'v1', pages: 1 },
    });
    expect(result.current.rows.map((r) => r.finding.finding_id)).toEqual(['a', 'b', 'c']);

    rerender({ latest: [f('d'), f('c', 2), f('a')], key: 'v1', pages: 1 });
    expect(result.current.rows.map((r) => r.finding.finding_id)).toEqual(['a', 'b', 'c']);
    expect(result.current.rows.find((r) => r.finding.finding_id === 'c')).toMatchObject({ updated: true, matches: true });
    expect(result.current.rows.find((r) => r.finding.finding_id === 'b')).toMatchObject({ matches: false });
    expect(result.current.newCount).toBe(1);

    act(() => result.current.markSeen('c', 2));
    expect(result.current.rows.find((r) => r.finding.finding_id === 'c')?.updated).toBe(false);

    act(() => result.current.showNew());
    expect(result.current.rows.map((r) => r.finding.finding_id)).toEqual(['d', 'c', 'a']);
    expect(result.current.newCount).toBe(0);
  });

  it('appends the next page at the end and resets on a filter change', () => {
    const { result, rerender } = renderHook(({ latest, key, pages }) => useStableOrder(latest, key, pages), {
      initialProps: { latest: [f('a'), f('b')] as S.Finding[] | undefined, key: 'v1', pages: 1 },
    });
    rerender({ latest: [f('a'), f('b'), f('c'), f('d')], key: 'v1', pages: 2 });
    expect(result.current.rows.map((r) => r.finding.finding_id)).toEqual(['a', 'b', 'c', 'd']);
    expect(result.current.newCount).toBe(0);
    rerender({ latest: [f('x')], key: 'v2', pages: 1 });
    expect(result.current.rows.map((r) => r.finding.finding_id)).toEqual(['x']);
  });
});
