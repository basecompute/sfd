/** Severity, confidence, status, analysis-state, classification and health indicators. */
import {
  Ban,
  BellOff,
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleDot,
  CircleHelp,
  CircleMinus,
  CircleX,
  Eye,
  Gauge,
  Hourglass,
  Info,
  Lock,
  OctagonAlert,
  ScanSearch,
  ShieldX,
  CircleArrowDown,
  TriangleAlert,
  type LucideIcon,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { humanize } from '@/lib/text';

export type Tone = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'ok' | 'warn' | 'danger' | 'neutral';

const toneClass: Record<Tone, string> = {
  critical: 'border-critical-border bg-critical-bg text-critical-fg',
  high: 'border-high-border bg-high-bg text-high-fg',
  medium: 'border-medium-border bg-medium-bg text-medium-fg',
  low: 'border-low-border bg-low-bg text-low-fg',
  info: 'border-info-border bg-info-bg text-info-fg',
  ok: 'border-ok-border bg-ok-bg text-ok-fg',
  warn: 'border-warn-border bg-warn-bg text-warn-fg',
  danger: 'border-danger-border bg-danger-bg text-danger-fg',
  neutral: 'border-neutral-border bg-neutral-bg text-neutral-fg',
};

export function Pill({
  tone,
  icon: Icon,
  label,
  title,
  className,
  quiet,
}: {
  tone: Tone;
  icon: LucideIcon;
  label: string;
  title?: string;
  className?: string;
  quiet?: boolean;
}) {
  return (
    <span
      title={title}
      className={cn(
        'inline-flex max-w-full items-center gap-1 rounded border px-1.5 py-px text-xs font-medium whitespace-nowrap',
        quiet ? 'border-transparent bg-transparent px-0' : toneClass[tone],
        quiet && toneClass[tone].split(' ').find((c) => c.startsWith('text-')),
        className,
      )}
    >
      <Icon aria-hidden="true" className="size-3.5 shrink-0" />
      <span className="truncate">{label}</span>
    </span>
  );
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

const severityMeta: Record<Severity, { icon: LucideIcon; label: string }> = {
  critical: { icon: OctagonAlert, label: 'Critical' },
  high: { icon: TriangleAlert, label: 'High' },
  medium: { icon: CircleAlert, label: 'Medium' },
  low: { icon: CircleArrowDown, label: 'Low' },
  info: { icon: Info, label: 'Info' },
};

export function isSeverity(v: unknown): v is Severity {
  return typeof v === 'string' && (SEVERITIES as readonly string[]).includes(v);
}

export function SeverityBadge({ value, quiet, className }: { value: string; quiet?: boolean; className?: string }) {
  if (!isSeverity(value)) {
    return <Pill tone="neutral" icon={CircleHelp} label={`Severity: ${humanize(value)}`} quiet={quiet} className={className} />;
  }
  const m = severityMeta[value];
  return <Pill tone={value} icon={m.icon} label={m.label} title={`Severity: ${m.label}`} quiet={quiet} className={className} />;
}

export function severityLabel(value: string): string {
  return isSeverity(value) ? severityMeta[value].label : humanize(value);
}

export const CONFIDENCE_LEVELS = ['high', 'medium', 'low'] as const;

export function ConfidenceBadge({
  level,
  calibrated,
  quiet,
  compact,
}: {
  level: string;
  calibrated?: boolean | null;
  quiet?: boolean;
  compact?: boolean;
}) {
  const label = compact ? `${humanize(level)}${calibrated ? ' (cal.)' : ''}` : `${humanize(level)} confidence${calibrated ? ' (calibrated)' : ''}`;
  return (
    <Pill
      tone="neutral"
      icon={Gauge}
      label={label}
      title={calibrated ? 'Calibrated confidence' : 'Uncalibrated confidence: a relative indication, not a probability'}
      quiet={quiet}
    />
  );
}

export const FINDING_STATUSES = [
  'open',
  'acknowledged',
  'investigating',
  'resolved',
  'suppressed',
  'false_positive',
] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

const statusMeta: Record<FindingStatus, { icon: LucideIcon; label: string; tone: Tone }> = {
  open: { icon: CircleDot, label: 'Open', tone: 'warn' },
  acknowledged: { icon: Eye, label: 'Acknowledged', tone: 'low' },
  investigating: { icon: ScanSearch, label: 'Investigating', tone: 'low' },
  resolved: { icon: CircleCheck, label: 'Resolved', tone: 'neutral' },
  suppressed: { icon: BellOff, label: 'Suppressed', tone: 'neutral' },
  false_positive: { icon: Ban, label: 'False positive', tone: 'neutral' },
};

export function statusLabel(value: string): string {
  return (statusMeta as Record<string, { label: string } | undefined>)[value]?.label ?? humanize(value);
}

export function StatusBadge({ value, quiet }: { value: string; quiet?: boolean }) {
  const m = (statusMeta as Record<string, (typeof statusMeta)[FindingStatus] | undefined>)[value];
  if (!m) return <Pill tone="neutral" icon={CircleHelp} label={humanize(value)} quiet={quiet} />;
  return <Pill tone={m.tone} icon={m.icon} label={m.label} title={`Status: ${m.label}`} quiet={quiet} />;
}

export const ANALYSIS_STATES = ['not_requested', 'pending', 'complete', 'incomplete', 'denied'] as const;

const analysisMeta: Record<string, { icon: LucideIcon; label: string; tone: Tone; explain: string }> = {
  not_requested: {
    icon: CircleMinus,
    label: 'Analysis not requested',
    tone: 'neutral',
    explain: 'No model-assisted analysis was requested for this revision; the finding stands on its deterministic evidence.',
  },
  pending: {
    icon: Hourglass,
    label: 'Analysis pending',
    tone: 'warn',
    explain: 'Model-assisted analysis has not finished. Do not treat this finding as cleared or safe.',
  },
  complete: {
    icon: CircleCheck,
    label: 'Analysis complete',
    tone: 'ok',
    explain: 'Model-assisted analysis finished for this revision.',
  },
  incomplete: {
    icon: CircleDashed,
    label: 'Analysis incomplete',
    tone: 'warn',
    explain: 'Analysis stopped before it finished (for example a wait expired). Do not treat this finding as cleared or safe.',
  },
  denied: {
    icon: ShieldX,
    label: 'Analysis denied',
    tone: 'danger',
    explain: 'Policy denied the requested analysis. The finding has not been assessed further. Do not treat it as cleared or safe.',
  },
};

/** True when the analysis state requires an explicit "not cleared" warning. */
export function analysisNeedsWarning(state: string): boolean {
  return state === 'pending' || state === 'incomplete' || state === 'denied' || !(state in analysisMeta);
}

export function analysisExplanation(state: string): string {
  return analysisMeta[state]?.explain ?? 'Unrecognised analysis state. Treat the finding as not cleared.';
}

export function AnalysisBadge({ value, quiet, compact }: { value: string; quiet?: boolean; compact?: boolean }) {
  const m = analysisMeta[value];
  if (!m) return <Pill tone="warn" icon={CircleHelp} label={`Analysis: ${humanize(value)}`} quiet={quiet} />;
  const label = compact ? m.label.replace(/^Analysis /, '').replace(/^not requested$/, 'Not requested').replace(/^./, (c) => c.toUpperCase()) : m.label;
  return <Pill tone={m.tone} icon={m.icon} label={label} title={m.explain} quiet={quiet} />;
}

export function ClassificationBadge({ value }: { value: string | null | undefined }) {
  const v = value ?? 'unknown';
  const label =
    v === 'unknown' ? 'Unclassified (handled as restricted)' : humanize(v);
  const tone: Tone = v === 'restricted' || v === 'unknown' ? 'warn' : v === 'confidential' ? 'medium' : 'neutral';
  return <Pill tone={tone} icon={Lock} label={label} title={`Data classification: ${label}`} />;
}

export type Health = 'ok' | 'degraded' | 'failed' | 'unknown' | 'stale' | 'disabled';

const healthMeta: Record<string, { icon: LucideIcon; label: string; tone: Tone }> = {
  ok: { icon: CircleCheck, label: 'Healthy', tone: 'ok' },
  healthy: { icon: CircleCheck, label: 'Healthy', tone: 'ok' },
  up: { icon: CircleCheck, label: 'Up', tone: 'ok' },
  live: { icon: CircleCheck, label: 'Live', tone: 'ok' },
  degraded: { icon: TriangleAlert, label: 'Degraded', tone: 'warn' },
  stale: { icon: Hourglass, label: 'Stale', tone: 'warn' },
  lagging: { icon: Hourglass, label: 'Lagging', tone: 'warn' },
  failed: { icon: CircleX, label: 'Failed', tone: 'danger' },
  failing: { icon: CircleX, label: 'Failing', tone: 'danger' },
  down: { icon: CircleX, label: 'Down', tone: 'danger' },
  error: { icon: CircleX, label: 'Error', tone: 'danger' },
  unhealthy: { icon: CircleX, label: 'Unhealthy', tone: 'danger' },
  disabled: { icon: CircleMinus, label: 'Disabled', tone: 'neutral' },
  paused: { icon: CircleMinus, label: 'Paused', tone: 'neutral' },
  unknown: { icon: CircleHelp, label: 'Unknown', tone: 'neutral' },
};

export function healthTone(value: string): Tone {
  return healthMeta[value]?.tone ?? 'neutral';
}

export function HealthBadge({ value, label, quiet }: { value: string; label?: string; quiet?: boolean }) {
  const m = healthMeta[value] ?? { icon: CircleHelp, label: humanize(value), tone: 'neutral' as Tone };
  return <Pill tone={m.tone} icon={m.icon} label={label ?? m.label} quiet={quiet} />;
}
