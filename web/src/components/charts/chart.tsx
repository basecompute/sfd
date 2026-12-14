/** Accessible, bounded charts. */
import * as React from 'react';
import { useTheme } from '@/app/theme';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { cn } from '@/lib/utils';

export type ChartKind = 'line' | 'bar' | 'stacked-bar';

export type ChartSeries = { name: string; values: (number | null)[]; color?: string };

export type ChartProps = {
  kind: ChartKind;
  categories: string[];
  categoryLabels?: string[];
  series: ChartSeries[];
  summary: string;
  title: string;
  categoryHeader?: string;
  height?: number;
  className?: string;
  formatCategory?: (c: string) => string;
};

function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || '#888';
}

/** Canvas cannot resolve CSS variables: `var(--x)` is looked up from the current theme. */
function resolveColor(c: string | undefined): string | undefined {
  if (!c) return undefined;
  const m = /^var\((--[a-z0-9-]+)\)$/i.exec(c);
  return m?.[1] ? cssVar(m[1]) : c;
}

export function Chart({
  kind,
  categories,
  categoryLabels,
  series,
  summary,
  title,
  categoryHeader = 'Period',
  height = 220,
  className,
  formatCategory,
}: ChartProps) {
  const ref = React.useRef<HTMLDivElement>(null);
  const [showTable, setShowTable] = React.useState(false);
  const tableId = React.useId();
  const { resolved } = useTheme();
  const chartRef = React.useRef<{ dispose: () => void; resize: () => void; setOption: (o: unknown, notMerge?: boolean) => void } | null>(null);
  const [failed, setFailed] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    let observer: ResizeObserver | null = null;
    const el = ref.current;
    if (!el) return;
    import('./echarts')
      .then(({ echarts }) => {
        if (cancelled || !ref.current) return;
        const chart = echarts.init(ref.current, undefined, { renderer: 'canvas' });
        chartRef.current = chart;
        observer = new ResizeObserver(() => chart.resize());
        observer.observe(el);
        setFailed(false);
        el.dispatchEvent(new Event('sfd-chart-ready'));
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
      observer?.disconnect();
      chartRef.current?.dispose();
      chartRef.current = null;
    };
  }, []);

  React.useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const apply = () => {
      const chart = chartRef.current;
      if (!chart) return;
      const fg = cssVar('--fg-muted');
      const grid = cssVar('--border');
      const palette = ['--chart-1', '--chart-2', '--chart-3', '--chart-4', '--chart-5'].map(cssVar);
      const fmt = formatCategory ?? ((c: string) => c);
      chart.setOption(
        {
          animation: !window.matchMedia('(prefers-reduced-motion: reduce)').matches,
          textStyle: { fontFamily: 'system-ui, sans-serif', color: fg },
          color: palette,
          grid: { left: 44, right: 12, top: series.length > 1 ? 30 : 12, bottom: 28 },
          legend: series.length > 1 ? { top: 0, textStyle: { color: fg }, icon: 'roundRect', itemWidth: 10, itemHeight: 10 } : undefined,
          tooltip: { trigger: 'axis', renderMode: 'richText', confine: true },
          xAxis: {
            type: 'category',
            data: categories.map(fmt),
            axisLine: { lineStyle: { color: grid } },
            axisLabel: { color: fg, hideOverlap: true },
            axisTick: { show: false },
          },
          yAxis: {
            type: 'value',
            minInterval: 1,
            axisLabel: { color: fg },
            splitLine: { lineStyle: { color: grid } },
          },
          series: series.map((s, i) => ({
            name: s.name,
            type: kind === 'line' ? 'line' : 'bar',
            stack: kind === 'stacked-bar' ? 'total' : undefined,
            data: s.values,
            showSymbol: false,
            smooth: false,
            barMaxWidth: 18,
            itemStyle: { color: resolveColor(s.color) ?? palette[i % palette.length] },
            lineStyle: { width: 2 },
          })),
        },
        true,
      );
    };
    apply();
    el.addEventListener('sfd-chart-ready', apply);
    return () => el.removeEventListener('sfd-chart-ready', apply);
  }, [kind, categories, series, resolved, formatCategory]);

  const labels = categoryLabels ?? categories.map(formatCategory ?? ((c) => c));
  return (
    <figure className={cn('m-0 min-w-0', className)}>
      <figcaption className="mb-1 text-xs text-fg-muted">{summary}</figcaption>
      {failed ? (
        <p className="text-xs text-fg-subtle">The chart could not be drawn; the data table below has the same values.</p>
      ) : (
        <div ref={ref} role="img" aria-label={`${title}. ${summary}`} className="w-full" data-chart="" style={{ height }} />
      )}
      <button
        type="button"
        className="mt-1 text-xs text-link underline"
        aria-expanded={showTable || failed}
        aria-controls={tableId}
        onClick={() => setShowTable((v) => !v)}
      >
        {showTable ? 'Hide data table' : 'Show data table'}
      </button>
      <div id={tableId} hidden={!(showTable || failed)} className="mt-1">
        <Table>
          <caption className="sr-only">{title}</caption>
          <THead>
            <TR>
              <TH>{categoryHeader}</TH>
              {series.map((s) => (
                <TH key={s.name} className="text-right">
                  {s.name}
                </TH>
              ))}
            </TR>
          </THead>
          <TBody>
            {labels.map((c, i) => (
              <TR key={`${c}-${String(i)}`}>
                <TH scope="row" className="font-normal text-fg">
                  {c}
                </TH>
                {series.map((s) => (
                  <TD key={s.name} className="text-right tabular-nums">
                    {s.values[i] ?? '—'}
                  </TD>
                ))}
              </TR>
            ))}
          </TBody>
        </Table>
      </div>
    </figure>
  );
}
