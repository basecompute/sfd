/** Non-modal disclosure popover and an action menu. */
import { ChevronDown } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';
import { Button, type ButtonProps } from './ui/button';

function useDismiss(open: boolean, close: () => void, root: React.RefObject<HTMLElement | null>, trigger: React.RefObject<HTMLElement | null>) {
  React.useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (root.current && !root.current.contains(e.target as Node)) close();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        close();
        trigger.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey, true);
    };
  }, [open, close, root, trigger]);
}

export function Popover({
  label,
  children,
  align = 'start',
  buttonProps,
  className,
}: {
  label: React.ReactNode;
  children: React.ReactNode;
  align?: 'start' | 'end';
  buttonProps?: ButtonProps;
  className?: string;
}) {
  const [open, setOpen] = React.useState(false);
  const root = React.useRef<HTMLDivElement>(null);
  const trigger = React.useRef<HTMLButtonElement>(null);
  const id = React.useId();
  const close = React.useCallback(() => setOpen(false), []);
  useDismiss(open, close, root, trigger);
  return (
    <div ref={root} className="relative">
      <Button
        ref={trigger}
        variant="outline"
        size="sm"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
        {...buttonProps}
      >
        {label}
        <ChevronDown aria-hidden="true" />
      </Button>
      <div
        id={id}
        hidden={!open}
        className={cn(
          'absolute top-full z-20 mt-1 min-w-52 rounded-md border border-border bg-surface p-2 shadow-lg',
          align === 'end' ? 'right-0' : 'left-0',
          className,
        )}
      >
        {children}
      </div>
    </div>
  );
}

/** A checkbox group inside a popover, for multi-value filters. */
export function CheckboxFilter({
  label,
  options,
  value,
  onChange,
  note,
}: {
  label: string;
  options: { value: string; label: React.ReactNode }[];
  value: string[] | undefined;
  onChange: (next: string[] | undefined) => void;
  note?: React.ReactNode;
}) {
  const selected = new Set(value ?? []);
  const summary = selected.size === 0 ? 'Any' : selected.size === 1 ? String(options.find((o) => o.value === [...selected][0])?.value ?? [...selected][0]) : `${String(selected.size)} selected`;
  return (
    <Popover
      label={
        <span>
          {label}: <span className={selected.size ? 'font-semibold' : 'font-normal text-fg-muted'}>{summary.replace(/_/g, ' ')}</span>
        </span>
      }
    >
      <fieldset>
        <legend className="mb-1 text-xs font-semibold text-fg-muted">{label}</legend>
        <ul className="space-y-0.5">
          {options.map((o) => (
            <li key={o.value}>
              <label className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-sm hover:bg-surface-2">
                <input
                  type="checkbox"
                  className="size-4 accent-[var(--primary)]"
                  checked={selected.has(o.value)}
                  onChange={(e) => {
                    const next = new Set(selected);
                    if (e.target.checked) next.add(o.value);
                    else next.delete(o.value);
                    onChange(next.size ? [...next] : undefined);
                  }}
                />
                {o.label}
              </label>
            </li>
          ))}
        </ul>
        {note ? <p className="mt-1.5 max-w-60 text-xs text-fg-subtle">{note}</p> : null}
        {selected.size ? (
          <button type="button" className="mt-1.5 text-xs text-link underline" onClick={() => onChange(undefined)}>
            Clear
          </button>
        ) : null}
      </fieldset>
    </Popover>
  );
}

export type MenuItem = { id: string; label: string; onSelect: () => void; disabled?: boolean; destructive?: boolean };

/** Action menu (WAI-ARIA menu button pattern): arrow keys, Home/End, Escape. */
export function Menu({ label, items, buttonProps }: { label: React.ReactNode; items: MenuItem[]; buttonProps?: ButtonProps }) {
  const [open, setOpen] = React.useState(false);
  const root = React.useRef<HTMLDivElement>(null);
  const trigger = React.useRef<HTMLButtonElement>(null);
  const itemRefs = React.useRef<(HTMLButtonElement | null)[]>([]);
  const id = React.useId();
  const close = React.useCallback(() => setOpen(false), []);
  useDismiss(open, close, root, trigger);
  const enabled = items.map((it, i) => (it.disabled ? -1 : i)).filter((i) => i >= 0);
  const focusAt = (i: number) => itemRefs.current[i]?.focus();
  React.useEffect(() => {
    if (open && enabled.length) focusAt(enabled[0]!);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const onKeyDown = (e: React.KeyboardEvent) => {
    const current = itemRefs.current.findIndex((el) => el === document.activeElement);
    const pos = enabled.indexOf(current);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      focusAt(enabled[(pos + 1) % enabled.length]!);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      focusAt(enabled[(pos - 1 + enabled.length) % enabled.length]!);
    } else if (e.key === 'Home') {
      e.preventDefault();
      focusAt(enabled[0]!);
    } else if (e.key === 'End') {
      e.preventDefault();
      focusAt(enabled[enabled.length - 1]!);
    } else if (e.key === 'Tab') {
      close();
    }
  };
  return (
    <div ref={root} className="relative">
      <Button
        ref={trigger}
        variant="outline"
        size="sm"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            setOpen(true);
          }
        }}
        {...buttonProps}
      >
        {label}
      </Button>
      {open ? (
        <div
          id={id}
          role="menu"
          tabIndex={-1}
          onKeyDown={onKeyDown}
          className="absolute top-full right-0 z-20 mt-1 min-w-48 rounded-md border border-border bg-surface p-1 shadow-lg"
        >
          {items.map((it, i) => (
            <button
              key={it.id}
              ref={(el) => {
                itemRefs.current[i] = el;
              }}
              type="button"
              role="menuitem"
              tabIndex={-1}
              disabled={it.disabled}
              aria-disabled={it.disabled}
              onClick={() => {
                close();
                trigger.current?.focus();
                it.onSelect();
              }}
              className={cn(
                'flex w-full items-center rounded px-2 py-1.5 text-left text-sm hover:bg-surface-2 focus:bg-surface-2 disabled:opacity-50',
                it.destructive && 'text-danger-fg',
              )}
            >
              {it.label}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}
