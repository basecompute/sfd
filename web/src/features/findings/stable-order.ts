/** Keeps the inbox order stable under live updates (spec: "new and updated items indicated without reordering under the operator's cursor"). */
import * as React from 'react';
import type * as S from '@/api/schemas';

export type StableRow = {
  finding: S.Finding;
  matches: boolean;
  updated: boolean;
};

export function useStableOrder(latest: S.Finding[] | undefined, viewKey: string, pageCount: number) {
  const [order, setOrder] = React.useState<string[]>([]);
  const [orderKey, setOrderKey] = React.useState<string | null>(null);
  const [baseRev, setBaseRev] = React.useState<Map<string, number>>(() => new Map());
  const [pages, setPages] = React.useState(0);
  const known = React.useRef(new Map<string, S.Finding>());

  const latestById = React.useMemo(() => new Map((latest ?? []).map((f) => [f.finding_id, f])), [latest]);
  React.useEffect(() => {
    for (const f of latest ?? []) known.current.set(f.finding_id, f);
  }, [latest]);

  const reset = React.useCallback(() => {
    if (!latest) return;
    setOrder(latest.map((f) => f.finding_id));
    setBaseRev(new Map(latest.map((f) => [f.finding_id, f.revision])));
    setOrderKey(viewKey);
    setPages(pageCount);
  }, [latest, viewKey, pageCount]);

  React.useEffect(() => {
    if (latest && orderKey !== viewKey) reset();
  }, [latest, orderKey, viewKey, reset]);

  React.useEffect(() => {
    if (!latest || orderKey !== viewKey || pageCount <= pages) return;
    setPages(pageCount);
    setOrder((prev) => {
      const shown = new Set(prev);
      const lastShownIdx = latest.reduce((acc, f, i) => (shown.has(f.finding_id) ? i : acc), -1);
      const appended = latest.slice(lastShownIdx + 1).filter((f) => !shown.has(f.finding_id));
      if (!appended.length) return prev;
      setBaseRev((b) => {
        const n = new Map(b);
        for (const f of appended) n.set(f.finding_id, f.revision);
        return n;
      });
      return [...prev, ...appended.map((f) => f.finding_id)];
    });
  }, [latest, orderKey, viewKey, pageCount, pages]);

  const rows = React.useMemo<StableRow[]>(() => {
    if (orderKey !== viewKey) return [];
    const out: StableRow[] = [];
    for (const id of order) {
      const current = latestById.get(id);
      const finding = current ?? known.current.get(id);
      if (!finding) continue;
      out.push({ finding, matches: current !== undefined, updated: finding.revision > (baseRev.get(id) ?? finding.revision) });
    }
    return out;
  }, [order, latestById, baseRev, orderKey, viewKey]);

  const newCount = React.useMemo(() => {
    if (!latest || orderKey !== viewKey) return 0;
    const shown = new Set(order);
    return latest.filter((f) => !shown.has(f.finding_id)).length;
  }, [latest, order, orderKey, viewKey]);

  const markSeen = React.useCallback((id: string, revision: number) => {
    setBaseRev((b) => {
      if ((b.get(id) ?? -1) >= revision) return b;
      const n = new Map(b);
      n.set(id, revision);
      return n;
    });
  }, []);

  return { rows, newCount, showNew: reset, markSeen, ready: orderKey === viewKey };
}
