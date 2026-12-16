/**
 * Filter toolbars, after shadcn/ui's tasks example: one
 * row of compact 32px controls above a list. A search box first, then filter chips, then a reset
 * button. Every control keeps a programmatic label; the chips show theirs as muted text inside.
 */
import { Search, X } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';
import { Button } from './button';
import { Checkbox } from './input';

/**
 * The bar itself: a search landmark that wraps on narrow screens. A list with view controls and
 * filters uses two ToolbarRows inside it: search, status and sort on the
 * first; "Filter" and the filters in force on the second, so any number of them fills that row
 * without pushing the controls above around.
 */
export function Toolbar({ label, className, children, onSubmit }: { label: string; className?: string; children: React.ReactNode; onSubmit?: () => void }) {
  return (
    <form
      role="search"
      aria-label={label}
      className={cn('mb-4 flex flex-wrap items-center gap-2', className)}
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit?.();
      }}
    >
      {children}
    </form>
  );
}

/** One row of a two-row Toolbar (pass `className="flex-col items-stretch"` to the Toolbar). */
export function ToolbarRow({ className, children }: { className?: string; children: React.ReactNode }) {
  return <div className={cn('flex flex-wrap items-center gap-2', className)}>{children}</div>;
}

const chip =
  'inline-flex h-8 max-w-full items-center rounded-md border border-border-strong bg-surface text-sm shadow-xs transition-colors has-[input:focus-visible]:outline-2 has-[input:focus-visible]:outline-offset-2 has-[input:focus-visible]:outline-focus';

/**
 * The toolbar's search box: a magnifier, "Search" and an accessible name (no visible label, as in
 * shadcn). The page's search box (data-page-search) shows its shortcut as a key cap until
 * something is typed.
 */
export const ToolbarSearch = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement> & { label: string; 'data-page-search'?: string }>(function ToolbarSearch(
  { label, className, placeholder = 'Search', ...props },
  ref,
) {
  const shortcut = props['data-page-search'] !== undefined;
  return (
    <div className={cn(chip, 'group w-full gap-2 px-2.5 sm:w-64 lg:w-72', className)}>
      <Search aria-hidden="true" className="size-4 shrink-0 text-fg-subtle" />
      <input
        ref={ref}
        type="text"
        aria-label={label}
        aria-keyshortcuts={shortcut ? '/' : undefined}
        placeholder={placeholder}
        className="peer h-full min-w-0 flex-1 bg-transparent text-fg outline-none placeholder:text-fg-subtle"
        {...props}
      />
      {shortcut ? <Kbd aria-hidden="true" className="peer-focus:hidden peer-[:not(:placeholder-shown)]:hidden">/</Kbd> : null}
    </div>
  );
});

/** A key cap: the one style for keys everywhere. Pass aria-hidden where the key only decorates a control. */
export function Kbd({ className, ...props }: React.HTMLAttributes<HTMLElement>) {
  return (
    <kbd
      className={cn('inline-flex h-5 min-w-5 shrink-0 items-center justify-center rounded border border-border bg-surface-2 px-1 font-sans text-2xs font-medium whitespace-nowrap text-fg-muted', className)}
      {...props}
    />
  );
}

/** A labelled text filter as a chip: the label in muted text, the value typed beside it. */
export function FilterInput({
  id,
  label,
  className,
  inputClassName,
  ...props
}: React.InputHTMLAttributes<HTMLInputElement> & { id: string; label: string; inputClassName?: string }) {
  return (
    <div className={cn(chip, 'gap-2 pl-2.5', className)}>
      <label htmlFor={id} className="whitespace-nowrap text-fg-muted">
        {label}
      </label>
      <input id={id} type="text" className={cn('h-full w-36 min-w-0 rounded-r-md bg-transparent pr-2.5 text-fg outline-none placeholder:text-fg-subtle', inputClassName)} {...props} />
    </div>
  );
}

/** An on/off filter as a chip with a checkbox; dashed until it is on. */
export function ToggleChip({ checked, onChange, children, className, ...props }: Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type' | 'onChange'> & { checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <label className={cn(chip, 'cursor-pointer gap-2 px-2.5 whitespace-nowrap hover:bg-surface-2', checked ? 'font-medium' : 'border-dashed', className)}>
      <Checkbox checked={checked} onChange={(e) => onChange(e.target.checked)} {...props} />
      {children}
    </label>
  );
}

/** Clears every filter; shown only while one is set. */
export function ResetButton({ onClick, children = 'Reset' }: { onClick: () => void; children?: React.ReactNode }) {
  return (
    <Button variant="ghost" onClick={onClick} className="text-fg-muted">
      {children}
      <X aria-hidden="true" />
    </Button>
  );
}
