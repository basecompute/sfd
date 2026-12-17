/**
 * One "Filter" button for every facet of a list, as a menu: the menu lists the facets; choosing one shows its values; each facet in force
 * appears beside the button as a chip ("Severity is High, Critical") that reopens it or removes it.
 * On/off options sit at the foot of the menu and get a chip of their own while they are on.
 */
import { Check, ChevronLeft, ChevronRight, ListFilter, X, type LucideIcon } from 'lucide-react';
import * as React from 'react';
import { useDismiss } from '@/components/popover';
import { cn } from '@/lib/utils';
import { Button } from './button';
import { Checkbox } from './input';

export type FilterOption = { value: string; label: React.ReactNode; /** Plain text for the chip, when label is not a string. */ text?: string };

export type FilterFacet = {
  id: string;
  label: string;
  icon: LucideIcon;
  options: FilterOption[];
  value: string[] | undefined;
  onChange: (next: string[] | undefined) => void;
  /** One value at a time (a time range): radio buttons, and the chip reads "Updated: Last 7 days". */
  single?: boolean;
  /** Free text instead of options (value is [text]): a field, applied with Enter or on leaving it. */
  text?: { placeholder?: string };
  note?: React.ReactNode;
};

export type FilterToggle = {
  id: string;
  label: string;
  /** Chip text while it is on; defaults to the label. */
  chip?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  'data-testid'?: string;
};

function optionText(f: FilterFacet, v: string): string {
  const o = f.options.find((x) => x.value === v);
  if (o?.text) return o.text;
  if (typeof o?.label === 'string') return o.label;
  const h = v.replace(/_/g, ' ');
  return h.charAt(0).toUpperCase() + h.slice(1);
}

function summary(f: FilterFacet): string {
  const v = f.value ?? [];
  if (v.length === 0) return 'Any';
  if (f.text) return v[0] ?? '';
  if (v.length > 2) return `${String(v.length)} selected`;
  return v.map((x) => optionText(f, x)).join(', ');
}

const row = 'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm outline-none hover:bg-surface-2 focus-visible:bg-surface-2';

export function FilterMenu({ facets, toggles = [], className }: { facets: FilterFacet[]; toggles?: FilterToggle[]; className?: string }) {
  const [open, setOpen] = React.useState(false);
  const [view, setView] = React.useState<string | null>(null);
  const root = React.useRef<HTMLDivElement>(null);
  const trigger = React.useRef<HTMLButtonElement>(null);
  const panel = React.useRef<HTMLDivElement>(null);
  const returnTo = React.useRef<string | null>(null);
  const id = React.useId();
  const close = React.useCallback(() => {
    setOpen(false);
    setView(null);
  }, []);
  useDismiss(open, close, root, trigger);

  const items = () => Array.from(panel.current?.querySelectorAll<HTMLElement>('[data-filter-item]') ?? []);
  React.useEffect(() => {
    if (!open) return;
    const back = returnTo.current;
    returnTo.current = null;
    const target = back ? panel.current?.querySelector<HTMLElement>(`[data-facet="${back}"]`) : items()[0];
    target?.focus();
  }, [open, view]);

  const openAt = (facet: string | null) => {
    setView(facet);
    setOpen(true);
  };
  const onKeyDown = (e: KeyboardEvent) => {
    const typing = e.target instanceof HTMLInputElement && e.target.type === 'text';
    if (typing && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) return;
    const list = items();
    const at = list.indexOf(document.activeElement as HTMLElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const next = list[(at + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length];
      next?.focus();
    } else if (e.key === 'ArrowLeft' && view) {
      e.preventDefault();
      returnTo.current = view;
      setView(null);
    } else if (e.key === 'ArrowRight' && !view) {
      const facet = (document.activeElement as HTMLElement | null)?.dataset.facet;
      if (facet) {
        e.preventDefault();
        setView(facet);
      }
    }
  };

  // A native listener: the panel is a dialog, which the lint rules keep free of React key handlers.
  const keyHandler = React.useRef(onKeyDown);
  keyHandler.current = onKeyDown;
  React.useEffect(() => {
    const el = panel.current;
    const h = (e: KeyboardEvent) => keyHandler.current(e);
    el?.addEventListener('keydown', h);
    return () => el?.removeEventListener('keydown', h);
  }, []);

  const active = facets.filter((f) => f.value?.length);
  const on = toggles.filter((t) => t.checked);
  const count = active.length + on.length;
  const facet = facets.find((f) => f.id === view);

  return (
    <>
      <div ref={root} className={cn('relative', className)}>
        <Button
          ref={trigger}
          variant="secondary"
          icon={ListFilter}
          aria-expanded={open}
          aria-controls={id}
          onClick={() => (open ? close() : openAt(null))}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown' && !open) {
              e.preventDefault();
              openAt(null);
            }
          }}
        >
          Filter
          {count ? (
            <span className="rounded bg-surface-3 px-1.5 text-xs tabular-nums">
              {count}
              <span className="sr-only"> in force</span>
            </span>
          ) : null}
        </Button>
        <div
          ref={panel}
          id={id}
          hidden={!open}
          role="dialog"
          aria-label="Filters"
          className="absolute top-full left-0 z-40 mt-1.5 w-72 max-w-[calc(100vw-2rem)] rounded-lg border border-border bg-surface p-1 shadow-lg"
        >
          {facet ? (
            <fieldset>
              <legend className="w-full">
                <button
                  type="button"
                  data-filter-item=""
                  className={cn(row, 'font-medium')}
                  onClick={() => {
                    returnTo.current = facet.id;
                    setView(null);
                  }}
                >
                  <ChevronLeft aria-hidden="true" className="size-4 text-fg-subtle" />
                  {facet.label}
                  <span className="sr-only">, back to all filters</span>
                </button>
              </legend>
              <div className="my-1 h-px bg-divider" />
              {facet.text ? (
                <TextFacet
                  facet={facet}
                  onDone={() => {
                    returnTo.current = facet.id;
                    setView(null);
                  }}
                />
              ) : null}
              <ul className="max-h-72 space-y-0.5 overflow-y-auto empty:hidden">
                {facet.options.map((o) => {
                  const checked = (facet.value ?? []).includes(o.value);
                  return (
                    <li key={o.value}>
                      <label className={cn(row, 'cursor-pointer has-[input:focus-visible]:bg-surface-2')}>
                        {facet.single ? (
                          <span className="relative inline-flex size-4 shrink-0">
                            <input
                              type="radio"
                              name={`${id}-${facet.id}`}
                              data-filter-item=""
                              checked={checked}
                              onChange={() => facet.onChange([o.value])}
                              className="peer size-4 cursor-pointer appearance-none rounded-full border border-border-strong bg-surface shadow-xs outline-none checked:border-primary"
                            />
                            <span aria-hidden="true" className="pointer-events-none absolute inset-0 m-auto size-2 rounded-full bg-primary opacity-0 peer-checked:opacity-100" />
                          </span>
                        ) : (
                          <Checkbox
                            data-filter-item=""
                            className="[&>input]:outline-none"
                            checked={checked}
                            onChange={(e) => {
                              const next = new Set(facet.value ?? []);
                              if (e.target.checked) next.add(o.value);
                              else next.delete(o.value);
                              facet.onChange(next.size ? [...next] : undefined);
                            }}
                          />
                        )}
                        <span className="min-w-0 flex-1">{o.label}</span>
                      </label>
                    </li>
                  );
                })}
              </ul>
              {facet.note ? <p className="px-2 pt-1.5 pb-1 text-xs text-fg-subtle">{facet.note}</p> : null}
              {facet.value?.length && !facet.single ? (
                <>
                  <div className="my-1 h-px bg-divider" />
                  <button type="button" data-filter-item="" className={cn(row, 'text-fg-muted')} onClick={() => facet.onChange(undefined)}>
                    <X aria-hidden="true" className="size-4" /> Clear {facet.label.toLowerCase()}
                  </button>
                </>
              ) : null}
            </fieldset>
          ) : (
            <>
              <p className="px-2 pt-1 pb-1 text-xs font-medium text-fg-subtle">Filter by</p>
              <ul className="space-y-0.5">
                {facets.map((f) => (
                  <li key={f.id}>
                    {/* Named explicitly: as flex items, separate label and value spans would be read as "Label : value". */}
                    <button type="button" data-filter-item="" data-facet={f.id} className={row} onClick={() => setView(f.id)} aria-label={`${f.label}: ${summary(f)}`}>
                      <f.icon aria-hidden="true" className="size-4 shrink-0 text-fg-subtle" />
                      <span className="whitespace-nowrap">{f.label}</span>
                      <span className={cn('ml-auto min-w-0 truncate text-xs', f.value?.length ? 'text-fg' : 'text-fg-subtle')}>{summary(f)}</span>
                      <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-fg-subtle" />
                    </button>
                  </li>
                ))}
              </ul>
              {toggles.length ? (
                <>
                  <div className="my-1 h-px bg-divider" />
                  <ul className="space-y-0.5">
                    {toggles.map((t) => (
                      <li key={t.id}>
                        <label className={cn(row, 'cursor-pointer has-[input:focus-visible]:bg-surface-2')}>
                          <Checkbox
                            data-filter-item=""
                            data-testid={t['data-testid']}
                            className="[&>input]:outline-none"
                            checked={t.checked}
                            onChange={(e) => t.onChange(e.target.checked)}
                          />
                          {t.label}
                        </label>
                      </li>
                    ))}
                  </ul>
                </>
              ) : null}
            </>
          )}
        </div>
      </div>
      {active.map((f) => (
        <span key={f.id} className="inline-flex h-8 max-w-full items-center rounded-md border border-border bg-surface text-sm shadow-xs">
          <button
            type="button"
            onClick={() => {
              openAt(f.id);
              trigger.current?.scrollIntoView({ block: 'nearest' });
            }}
            className="flex h-full min-w-0 items-center gap-1.5 rounded-l-md pr-2 pl-2.5 hover:bg-surface-2"
          >
            <f.icon aria-hidden="true" className="size-3.5 shrink-0 text-fg-subtle" />
            <span className="whitespace-nowrap text-fg-muted">{f.label}</span>
            <span className="text-fg-subtle">{f.single || f.text ? ':' : (f.value?.length ?? 0) > 1 ? 'is any of' : 'is'}</span>
            <span className={cn('truncate font-medium', f.text && 'untrusted')}>{summary(f)}</span>
          </button>
          <button
            type="button"
            onClick={() => f.onChange(undefined)}
            aria-label={`Remove the ${f.label.toLowerCase()} filter`}
            className="flex h-full items-center rounded-r-md border-l border-border px-1.5 text-fg-subtle hover:bg-surface-2 hover:text-fg"
          >
            <X aria-hidden="true" className="size-3.5" />
          </button>
        </span>
      ))}
      {on.map((t) => (
        <span key={t.id} className="inline-flex h-8 items-center rounded-md border border-border bg-surface text-sm shadow-xs">
          <span className="flex items-center gap-1.5 pr-2 pl-2.5 whitespace-nowrap">
            <Check aria-hidden="true" className="size-3.5 text-fg-subtle" />
            {t.chip ?? t.label}
          </span>
          <button
            type="button"
            onClick={() => t.onChange(false)}
            aria-label={`Turn off: ${t.label}`}
            className="flex h-full items-center rounded-r-md border-l border-border px-1.5 text-fg-subtle hover:bg-surface-2 hover:text-fg"
          >
            <X aria-hidden="true" className="size-3.5" />
          </button>
        </span>
      ))}
    </>
  );
}

function TextFacet({ facet, onDone }: { facet: FilterFacet; onDone: () => void }) {
  const [v, setV] = React.useState(facet.value?.[0] ?? '');
  const commit = () => {
    const t = v.trim();
    if (t !== (facet.value?.[0] ?? '')) facet.onChange(t ? [t] : undefined);
  };
  return (
    <div className="px-1 pb-1">
      <input
        type="text"
        data-filter-item=""
        aria-label={facet.label}
        value={v}
        maxLength={300}
        placeholder={facet.text?.placeholder}
        onChange={(e) => setV(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            commit();
            onDone();
          }
        }}
        className="h-8 w-full rounded-md border border-border-strong bg-surface px-2.5 text-sm text-fg shadow-xs outline-none placeholder:text-fg-subtle focus-visible:border-fg-subtle"
      />
      <p className="px-1 pt-1.5 text-xs text-fg-subtle">Press Enter to apply.</p>
    </div>
  );
}
