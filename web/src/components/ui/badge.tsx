/**
 * Badge, after shadcn/ui's Badge: the one chip for short labels. Severity, status, health and the
 * rest (components/indicators' Pill) are Badges with an icon and screen-reader text; Alert and the
 * connection indicator take their colours from the same tones.
 *
 * Tones are the meaning tokens in styles.css, one name per meaning everywhere: `info` is the quiet
 * grey of the info severity, `low` the blue of low severity and of in-progress states. `outline`
 * is a chip with no meaning of its own (a count, a tag).
 *
 * Sizes: `sm` (the default) for rows, lists and title blocks; `md` beside 32px controls, as in a
 * card header.
 */
import { cva, type VariantProps } from 'class-variance-authority';
import * as React from 'react';
import { cn } from '@/lib/utils';

export type Tone = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'ok' | 'warn' | 'danger' | 'neutral';

/** Border, background and text for each tone, shared by Badge, Alert and the connection indicator. */
export const toneClass: Record<Tone, string> = {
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

/** Just the text colour of a tone (for a quiet badge, or an icon coloured by meaning). */
export function toneText(tone: Tone): string {
  return toneClass[tone].split(' ').find((c) => c.startsWith('text-')) ?? '';
}

export const badgeVariants = cva(
  'inline-flex w-fit max-w-full shrink-0 items-center gap-1 overflow-hidden rounded-md border font-medium whitespace-nowrap [&>svg]:pointer-events-none [&>svg]:size-3.5 [&>svg]:shrink-0',
  {
    variants: {
      tone: { ...toneClass, outline: 'border-border bg-transparent text-fg-muted' },
      size: {
        sm: 'px-1.5 py-px text-xs',
        md: 'h-7 gap-1.5 px-2.5 text-sm',
      },
    },
    defaultVariants: { tone: 'neutral', size: 'sm' },
  },
);

export type BadgeProps = React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>;

export function Badge({ className, tone, size, ...props }: BadgeProps) {
  return <span data-slot="badge" className={cn(badgeVariants({ tone, size }), className)} {...props} />;
}
