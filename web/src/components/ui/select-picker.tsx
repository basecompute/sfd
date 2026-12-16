/**
 * shadcn/ui's Select look for native <select> elements, ported by hand (Radix is out: it injects
 * styles, which the CSP forbids). The native select stays the real control: it holds the value,
 * carries the label, submits with forms and is what tests and assistive technology address. Only its
 * pop-up is replaced: a pointer press or an opening key on the select shows this listbox instead of
 * the browser's menu. Picking an option sets the select's value and fires its change event, so every
 * caller's onChange works unchanged.
 */
import { Check } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';

type Item = { kind: 'option'; value: string; label: string; disabled: boolean; index: number } | { kind: 'group'; label: string };

function readItems(select: HTMLSelectElement): Item[] {
  const items: Item[] = [];
  let index = 0;
  for (const child of Array.from(select.children)) {
    if (child instanceof HTMLOptGroupElement) {
      items.push({ kind: 'group', label: child.label });
      for (const o of Array.from(child.children)) if (o instanceof HTMLOptionElement) items.push({ kind: 'option', value: o.value, label: o.text, disabled: o.disabled || child.disabled, index: index++ });
    } else if (child instanceof HTMLOptionElement) {
      items.push({ kind: 'option', value: child.value, label: child.text, disabled: child.disabled, index: index++ });
    }
  }
  return items;
}

/** Sets a select's value as a user would, so React (and any other listener) sees a change event. */
function commit(select: HTMLSelectElement, value: string) {
  if (select.value === value) return;
  select.value = value;
  select.dispatchEvent(new Event('change', { bubbles: true }));
}

const OPEN_KEYS = new Set(['ArrowDown', 'ArrowUp', 'Enter', ' ']);

export function useSelectPicker<T extends HTMLElement>(): {
  selectRef: React.RefObject<HTMLSelectElement | null>;
  setSelect: (el: HTMLSelectElement | null) => void;
  anchorRef: React.RefObject<T | null>;
  selectProps: Pick<React.SelectHTMLAttributes<HTMLSelectElement>, 'onMouseDown' | 'onKeyDown' | 'aria-expanded' | 'aria-controls'>;
  listbox: React.ReactNode;
} {
  const selectRef = React.useRef<HTMLSelectElement | null>(null);
  const anchorRef = React.useRef<T | null>(null);
  const listRef = React.useRef<HTMLDivElement | null>(null);
  const id = React.useId();
  const [open, setOpen] = React.useState(false);
  const [items, setItems] = React.useState<Item[]>([]);
  const [active, setActive] = React.useState(-1);
  const [current, setCurrent] = React.useState('');
  const [up, setUp] = React.useState(false);
  const typed = React.useRef({ text: '', at: 0 });

  const options = items.filter((i): i is Extract<Item, { kind: 'option' }> => i.kind === 'option');

  const setSelect = React.useCallback((el: HTMLSelectElement | null) => {
    selectRef.current = el;
  }, []);

  const show = React.useCallback(() => {
    const el = selectRef.current;
    if (!el || el.disabled) return;
    const next = readItems(el);
    setItems(next);
    setCurrent(el.value);
    const sel = next.find((i) => i.kind === 'option' && i.value === el.value);
    setActive(sel && sel.kind === 'option' ? sel.index : 0);
    // Open upwards when the list (up to 18rem) would run past the bottom of the window.
    const r = (anchorRef.current ?? el).getBoundingClientRect();
    setUp(window.innerHeight - r.bottom < 300 && r.top > window.innerHeight - r.bottom);
    setOpen(true);
  }, []);

  const close = React.useCallback((refocus = true) => {
    setOpen(false);
    if (refocus) selectRef.current?.focus();
  }, []);

  const choose = (value: string) => {
    const el = selectRef.current;
    if (el) commit(el, value);
    close();
  };

  React.useEffect(() => {
    if (!open) return;
    listRef.current?.focus();
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!listRef.current?.contains(t) && !anchorRef.current?.contains(t)) close(false);
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [open, close]);

  React.useEffect(() => {
    if (open) document.getElementById(`${id}-o${String(active)}`)?.scrollIntoView({ block: 'nearest' });
  }, [open, active, id]);

  const move = (from: number, step: 1 | -1) => {
    for (let i = from + step; i >= 0 && i < options.length; i += step) if (!options[i]?.disabled) return i;
    return from;
  };

  const onListKey = (e: React.KeyboardEvent) => {
    const stop = () => {
      e.preventDefault();
      e.stopPropagation();
    };
    if (e.key === 'ArrowDown') {
      stop();
      setActive((a) => move(a, 1));
    } else if (e.key === 'ArrowUp') {
      stop();
      setActive((a) => move(a, -1));
    } else if (e.key === 'Home') {
      stop();
      setActive(move(-1, 1));
    } else if (e.key === 'End') {
      stop();
      setActive(move(options.length, -1));
    } else if (e.key === 'Enter' || e.key === ' ') {
      stop();
      const o = options[active];
      if (o && !o.disabled) choose(o.value);
    } else if (e.key === 'Escape') {
      stop();
      close();
    } else if (e.key === 'Tab') close(false);
    else if (e.key.length === 1 && !e.metaKey && !e.ctrlKey && !e.altKey) {
      const now = e.timeStamp;
      typed.current = { text: (now - typed.current.at < 700 ? typed.current.text : '') + e.key.toLowerCase(), at: now };
      const hit = options.find((o) => !o.disabled && o.label.toLowerCase().startsWith(typed.current.text));
      if (hit) setActive(hit.index);
    }
  };

  const selectProps = {
    'aria-expanded': open,
    'aria-controls': open ? `${id}-list` : undefined,
    onMouseDown: (e: React.MouseEvent<HTMLSelectElement>) => {
      if (e.button !== 0) return;
      e.preventDefault();
      e.currentTarget.focus();
      if (open) close();
      else show();
    },
    onKeyDown: (e: React.KeyboardEvent<HTMLSelectElement>) => {
      if (OPEN_KEYS.has(e.key) && !e.altKey && !e.metaKey && !e.ctrlKey) {
        e.preventDefault();
        show();
      }
    },
  };

  const listbox = open ? (
    <div
      ref={listRef}
      id={`${id}-list`}
      role="listbox"
      tabIndex={-1}
      aria-activedescendant={active >= 0 ? `${id}-o${String(active)}` : undefined}
      onKeyDown={onListKey}
      className={cn(
        'absolute left-0 z-40 max-h-72 min-w-full overflow-y-auto rounded-lg border border-border bg-surface p-1 text-sm text-fg shadow-lg outline-none',
        up ? 'bottom-full mb-1' : 'top-full mt-1',
      )}
    >
      {items.map((it, k) =>
        it.kind === 'group' ? (
          <div key={`g${String(k)}`} role="presentation" className="px-2 pt-2 pb-1 text-xs font-medium text-fg-subtle">
            {it.label}
          </div>
        ) : (
          // Options are not focusable: the listbox keeps focus and points at the active one with
          // aria-activedescendant (the WAI-ARIA listbox pattern), and handles the keys itself.
          // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus
          <div
            key={`o${String(it.index)}`}
            id={`${id}-o${String(it.index)}`}
            role="option"
            aria-selected={it.value === current}
            aria-disabled={it.disabled || undefined}
            onMouseMove={() => !it.disabled && setActive(it.index)}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => !it.disabled && choose(it.value)}
            className={cn(
              'relative flex cursor-pointer items-center rounded-md py-1.5 pr-8 pl-2 whitespace-nowrap select-none',
              it.index === active && 'bg-surface-2',
              it.disabled && 'cursor-not-allowed opacity-50',
            )}
          >
            {it.label}
            {it.value === current ? <Check aria-hidden="true" className="absolute right-2 size-4 text-fg-muted" /> : null}
          </div>
        ),
      )}
    </div>
  ) : null;

  return { selectRef, setSelect, anchorRef, selectProps, listbox };
}
