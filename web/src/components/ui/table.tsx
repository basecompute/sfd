import * as React from 'react';
import { cn } from '@/lib/utils';
import { cardSurface } from './card';

/**
 * Data tables share the findings list's look: a soft card (framed, for a page's main list), 40px
 * muted headers, rows centred vertically with a hover tint, the first column's link in medium weight
 * (rowLink) and secondary detail in small muted text. Tables inside a card leave framed off.
 */
export function Table({ className, framed, ...props }: React.TableHTMLAttributes<HTMLTableElement> & { framed?: boolean }) {
  return (
    // relative: an sr-only label in a cell is absolutely positioned, and must be clipped here rather than widen the page.
    <div className={cn('relative w-full overflow-x-auto', framed && cardSurface)}>
      <table className={cn('w-full border-collapse text-sm', className)} {...props} />
    </div>
  );
}

/** The primary link in a row (a list's title column), as in the findings list. */
export const rowLink = 'font-medium text-fg no-underline hover:underline';
export function THead({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <thead className={cn('border-b border-divider', className)} {...props} />;
}
export function TBody({ className, ...props }: React.HTMLAttributes<HTMLTableSectionElement>) {
  return <tbody className={cn('[&_tr:last-child]:border-0', className)} {...props} />;
}
export function TR({ className, ...props }: React.HTMLAttributes<HTMLTableRowElement>) {
  return <tr className={cn('border-b border-divider transition-colors hover:bg-surface-2', className)} {...props} />;
}
export function TH({ className, ...props }: React.ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <th
      scope="col"
      className={cn('h-10 px-3 text-left align-middle text-xs font-medium whitespace-nowrap text-fg-muted', className)}
      {...props}
    />
  );
}
export function TD({ className, ...props }: React.TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn('px-3 py-3 align-middle', className)} {...props} />;
}
