/**
 * Tabs: one look for switching views in place (buttons with role="tab", as on a source's page) and
 * for sub-page navigation (links with aria-current, as in Knowledge). Underlined; the bar is the text colour, not a brand colour, since colour is kept for meaning.
 */
import { cn } from '@/lib/utils';

/** The row the tabs sit on, ruled underneath. */
export const tabList = 'flex gap-1 overflow-x-auto border-b border-divider';

/** One tab; `active` is the selected tab or the current page. */
export function tabClass(active: boolean): string {
  return cn(
    '-mb-px inline-flex h-9 shrink-0 cursor-pointer items-center border-b-2 px-3 text-sm whitespace-nowrap no-underline transition-colors',
    active ? 'border-fg font-medium text-fg' : 'border-transparent text-fg-muted hover:text-fg',
  );
}
