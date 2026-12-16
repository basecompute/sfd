/** Non-modal disclosure popover and an action menu. */
import { ChevronDown, CirclePlus } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';
import { Button, type ButtonProps } from './ui/button';
import { Checkbox } from './ui/input';

export function useDismiss(open: boolean, close: () => void, root: React.RefObject<HTMLElement | null>, trigger: React.RefObject<HTMLElement | null>) {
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
  chevron = true,
}: {
  label: React.ReactNode;
  children: React.ReactNode;
  align?: 'start' | 'end';
  buttonProps?: ButtonProps;
  className?: string;
  chevron?: boolean;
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
        variant="secondary"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
        {...buttonProps}
      >
        {label}
        {chevron ? <ChevronDown aria-hidden="true" /> : null}
      </Button>
      <div
        id={id}
        hidden={!open}
        className={cn(
          'absolute top-full z-40 mt-1.5 min-w-52 rounded-lg border border-border bg-surface p-1 shadow-lg',
          align === 'end' ? 'right-0' : 'left-0',
          className,
        )}
      >
        {children}
      </div>
    </div>
  );
}

/** A checkbox group inside a popover, for multi-value filters: shadcn/ui's faceted filter (dashed trigger, chosen values as badges). */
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
  const chosen = [...selected].map((v) => v.replace(/_/g, ' '));
  return (
    <Popover
      chevron={false}
      // Named explicitly: as flex items, separate label and value spans would be read as "Label : value".
      buttonProps={{ className: 'border-dashed', 'aria-label': `${label}: ${selected.size === 0 ? 'Any' : chosen.length > 2 ? `${String(chosen.length)} selected` : chosen.join(', ')}` }}
      label={
        <span className="flex items-center gap-1.5">
          <CirclePlus aria-hidden="true" className="size-4" />
          {label}
          {selected.size === 0 ? null : (
            <>
              <span aria-hidden="true" className="mx-0.5 h-4 w-px bg-border" />
              {chosen.length > 2 ? (
                <span className="rounded bg-surface-3 px-1 font-normal">{chosen.length} selected</span>
              ) : (
                chosen.map((c, i) => (
                  <span key={c} className="rounded bg-surface-3 px-1 font-normal capitalize">
                    {c}
                    {i < chosen.length - 1 ? <span className="sr-only">, </span> : null}
                  </span>
                ))
              )}
            </>
          )}
        </span>
      }
    >
      <fieldset>
        <legend className="px-2 pt-1.5 pb-1 text-xs font-medium text-fg-muted">{label}</legend>
        <ul className="space-y-0.5">
          {options.map((o) => (
            <li key={o.value}>
              <label className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm hover:bg-surface-2">
                <Checkbox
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
        {note ? <p className="max-w-60 px-2 pt-1.5 pb-1 text-xs text-fg-subtle">{note}</p> : null}
        {selected.size ? (
          <div className="mt-1 border-t border-divider pt-1">
            <button type="button" className="w-full rounded-md px-2 py-1.5 text-center text-sm hover:bg-surface-2" onClick={() => onChange(undefined)}>
              Clear selection
            </button>
          </div>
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
  // The panel is fixed to the window, not the trigger, so a table cell or scroll box that clips its
  // overflow cannot cut it off. It opens upwards near the bottom and follows the trigger when the page scrolls or resizes.
  const [pos, setPos] = React.useState<{ top?: number; bottom?: number; right: number }>({ right: 0 });
  const place = React.useCallback(() => {
    const r = trigger.current?.getBoundingClientRect();
    if (!r) return;
    const room = window.innerHeight - r.bottom;
    const right = window.innerWidth - r.right;
    setPos(room < 40 + items.length * 34 && r.top > room ? { bottom: window.innerHeight - r.top + 4, right } : { top: r.bottom + 4, right });
  }, [items.length]);
  React.useEffect(() => {
    if (!open) return;
    const onScroll = (e: Event) => {
      if (!(e.target instanceof Node && root.current?.contains(e.target))) place();
    };
    window.addEventListener('scroll', onScroll, true);
    window.addEventListener('resize', place);
    return () => {
      window.removeEventListener('scroll', onScroll, true);
      window.removeEventListener('resize', place);
    };
  }, [open, place]);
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
        variant="secondary"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => {
          place();
          setOpen((o) => !o);
        }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            place();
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
          style={pos}
          className="fixed z-40 min-w-48 rounded-lg border border-border bg-surface p-1 shadow-lg"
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
                'flex w-full items-center rounded-md px-2 py-1.5 text-left text-sm whitespace-nowrap outline-none hover:bg-surface-2 focus:bg-surface-2 disabled:opacity-50',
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
