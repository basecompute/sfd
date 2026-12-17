/**
 * Tooltip, styled after shadcn/ui's: a small inverted label shown on hover and keyboard focus.
 * CSS only (no positioning script, nothing inline under the CSP). The tooltip is aria-hidden: the
 * wrapped element must carry the same words for assistive technology (e.g. sr-only text).
 *
 * Used only by the collapsed sidebar, to name its icons: elsewhere icons carry no tooltip. The
 * bubble is display:none until shown, so a hidden tooltip never widens the page.
 */
import * as React from 'react';
import { cn } from '@/lib/utils';

export function Tooltip({
  content,
  children,
  className,
  tipClassName,
}: {
  content: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  /** Extra classes for the tooltip bubble. */
  tipClassName?: string;
}) {
  return (
    <span className={cn('group/tip relative inline-flex', className)}>
      {children}
      <span
        aria-hidden="true"
        className={cn(
          'pointer-events-none absolute z-40 hidden rounded-md bg-fg px-2 py-1 text-xs font-medium whitespace-nowrap text-bg shadow-md group-focus-within/tip:block group-hover/tip:block',
          'top-1/2 left-full ml-1.5 -translate-y-1/2',
          tipClassName,
        )}
      >
        {content}
      </span>
    </span>
  );
}
