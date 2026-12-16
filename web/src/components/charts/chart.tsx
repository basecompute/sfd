/** Accessible, bounded charts. */
import { Table as TableIcon } from 'lucide-react';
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
  /** Keep the summary sentence for screen readers only (the card around the chart already says it). */
  summaryHidden?: boolean;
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
  summaryHidden = false,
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
      const muted = cssVar('--fg-muted');
      const subtle = cssVar('--fg-subtle');
      const border = cssVar('--border');
      const split = cssVar('--divider');
      const surface = cssVar('--surface');
      const hover = cssVar('--surface-2');
      const strong = cssVar('--fg');
      const palette = ['--chart-1', '--chart-2', '--chart-3', '--chart-4', '--chart-5'].map(cssVar);
      const fmt = formatCategory ?? ((c: string) => c);
      const stacked = kind === 'stacked-bar';
      const legend = series.length > 1;
      // After shadcn/ui's charts: the legend above the plot, quiet dashed grid lines, no axis lines,
      // bars with rounded tops (only the top segment of a stack is rounded) and a tooltip that lists
      // only the series with a value.
      const topOf = categories.map((_, i) => {
        for (let j = series.length - 1; j >= 0; j--) if ((series[j]?.values[i] ?? 0) > 0) return j;
        return -1;
      });
      const full = categoryLabels ?? categories.map(fmt);
      chart.setOption(
        {
          animation: !window.matchMedia('(prefers-reduced-motion: reduce)').matches,
          textStyle: { fontFamily: 'system-ui, sans-serif', color: muted, fontSize: 12 },
          color: palette,
          grid: { left: 0, right: 4, top: legend ? 40 : 8, bottom: 0, containLabel: true },
          legend: legend ? { top: 0, left: 0, textStyle: { color: muted, fontSize: 12 }, icon: 'roundRect', itemWidth: 10, itemHeight: 10, itemGap: 18, inactiveColor: border } : undefined,
          tooltip: {
            trigger: 'axis',
            renderMode: 'richText',
            confine: true,
            backgroundColor: surface,
            borderColor: border,
            borderWidth: 1,
            borderRadius: 8,
            padding: [10, 12],
            shadowBlur: 16,
            shadowColor: 'rgba(0,0,0,0.12)',
            shadowOffsetY: 4,
            textStyle: { color: strong, fontSize: 12, lineHeight: 20 },
            axisPointer: { type: 'shadow', shadowStyle: { color: hover, opacity: 0.7 } },
            formatter: (raw: unknown) => {
              const params = (Array.isArray(raw) ? raw : [raw]) as { dataIndex: number; seriesName: string; value: unknown; marker: string }[];
              const i = params[0]?.dataIndex ?? 0;
              const rows = params.filter((p) => typeof p.value === 'number' && p.value > 0);
              const total = rows.reduce((n, p) => n + (p.value as number), 0);
              const lines = rows.map((p) => `${p.marker}${p.seriesName}   ${String(p.value)}`);
              return [full[i] ?? '', ...(lines.length ? lines : ['None']), ...(stacked && rows.length > 1 ? [`Total   ${String(total)}`] : [])].join('\n');
            },
          },
          xAxis: {
            type: 'category',
            data: categories.map(fmt),
            axisLine: { show: false },
            axisTick: { show: false },
            axisLabel: { color: subtle, fontSize: 11, hideOverlap: true, margin: 14 },
          },
          yAxis: {
            type: 'value',
            minInterval: 1,
            splitNumber: 4,
            axisLabel: { color: subtle, fontSize: 11, margin: 12 },
            splitLine: { lineStyle: { color: split, type: [4, 4] } },
          },
          series: series.map((s, i) => ({
            name: s.name,
            type: kind === 'line' ? 'line' : 'bar',
            stack: stacked ? 'total' : undefined,
            data: kind === 'line' ? s.values : s.values.map((v, k) => ({ value: v, itemStyle: { borderRadius: !stacked || topOf[k] === i ? [4, 4, 0, 0] : 0 } })),
            showSymbol: false,
            smooth: false,
            barMaxWidth: 16,
            barCategoryGap: '20%',
            emphasis: { disabled: true },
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
  }, [kind, categories, categoryLabels, series, resolved, formatCategory]);

  const labels = categoryLabels ?? categories.map(formatCategory ?? ((c) => c));
  return (
    <figure className={cn('m-0 min-w-0', className)}>
      <figcaption className={summaryHidden ? 'sr-only' : 'mb-3 text-xs text-fg-muted'}>{summary}</figcaption>
      {failed ? (
        <p className="text-xs text-fg-subtle">The chart could not be drawn; the data table below has the same values.</p>
      ) : (
        <div ref={ref} role="img" aria-label={`${title}. ${summary}`} className="w-full" data-chart="" style={{ height }} />
      )}
      <button
        type="button"
        className="mt-3 inline-flex items-center gap-1.5 rounded-md text-xs text-fg-muted hover:text-fg"
        aria-expanded={showTable || failed}
        aria-controls={tableId}
        onClick={() => setShowTable((v) => !v)}
      >
        <TableIcon aria-hidden="true" className="size-3.5" />
        {showTable ? 'Hide data table' : 'Show data table'}
      </button>
      <div id={tableId} hidden={!(showTable || failed)} className="mt-2">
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
