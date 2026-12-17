/**
 * A compact filter chip over a native select: icon, muted label, current value, chevron. The select itself is stretched invisibly over
 * the chip, so mouse, keyboard, screen readers and getByLabel all use the real control; the chip
 * draws the focus ring for it.
 */
import { ChevronDown, type LucideIcon } from 'lucide-react';
import type * as React from 'react';
import { cn } from '@/lib/utils';
import { useSelectPicker } from './select-picker';

export function FilterSelect({
  id,
  label,
  icon: Icon,
  value,
  onChange,
  options,
  className,
  ...selectProps
}: {
  id: string;
  label: string;
  icon?: LucideIcon;
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string }[];
  className?: string;
} & Omit<React.SelectHTMLAttributes<HTMLSelectElement>, 'value' | 'onChange' | 'id'>) {
  const current = options.find((o) => o.value === value)?.label ?? value;
  const picker = useSelectPicker<HTMLDivElement>();
  return (
    <div
      ref={picker.anchorRef}
      className={cn(
        'relative inline-flex h-8 max-w-full items-center gap-1.5 rounded-md border border-border bg-surface px-2.5 text-sm shadow-xs transition-colors hover:bg-surface-2',
        'has-[select:focus-visible]:outline-2 has-[select:focus-visible]:outline-offset-2 has-[select:focus-visible]:outline-focus',
        className,
      )}
    >
      {Icon ? <Icon aria-hidden="true" className="size-4 shrink-0 text-fg-muted" /> : null}
      <label htmlFor={id} className="whitespace-nowrap text-fg-muted">
        {label}
      </label>
      <span aria-hidden="true" className="truncate font-medium text-fg">
        {current}
      </span>
      <ChevronDown aria-hidden="true" className="size-3.5 shrink-0 text-fg-subtle" />
      <select
        ref={picker.setSelect}
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        {...selectProps}
        {...picker.selectProps}
        className="absolute inset-0 size-full cursor-pointer appearance-none rounded-md opacity-0 focus-visible:outline-none"
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      {picker.listbox}
    </div>
  );
}
