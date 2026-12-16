/**
 * Form controls, ported by hand from shadcn/ui (no Radix: the CSP forbids injected styles). Native
 * elements underneath, so labels, keyboard use and the browser's own pickers all keep working; the
 * select's chevron and the checkbox's tick are icons laid over the native control.
 */
import { Check, ChevronDown } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';
import { useSelectPicker } from './select-picker';

const field =
  'w-full min-w-0 rounded-md border border-border-strong bg-surface px-3 text-sm text-fg shadow-xs transition-[color,box-shadow] placeholder:text-fg-subtle focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus disabled:cursor-not-allowed disabled:opacity-50 aria-[invalid=true]:border-danger-fg';

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  function Input({ className, type = 'text', ...props }, ref) {
    return <input ref={ref} type={type} className={cn(field, 'h-8 py-1', className)} {...props} />;
  },
);

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({ className, ...props }, ref) {
    return <textarea ref={ref} className={cn(field, 'min-h-20 py-2', className)} {...props} />;
  },
);

/** shadcn's Select: a native select (the real control) with a quiet chevron and shadcn's option list. */
export const Select = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement>>(
  function Select({ className, ...props }, ref) {
    const picker = useSelectPicker<HTMLSpanElement>();
    const { selectRef } = picker;
    React.useImperativeHandle(ref, () => selectRef.current as HTMLSelectElement, [selectRef]);
    // Sized to its longest option (never clipped), capped at the container width.
    return (
      <span ref={picker.anchorRef} className="relative inline-flex w-fit max-w-full">
        <select ref={picker.setSelect} className={cn(field, 'h-8 w-auto max-w-full cursor-pointer appearance-none pr-8', className)} {...props} {...picker.selectProps} />
        <ChevronDown aria-hidden="true" className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-fg-subtle" />
        {picker.listbox}
      </span>
    );
  },
);

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn('text-sm leading-none font-medium text-fg', className)} {...props} />;
}

/** shadcn's checkbox: a native checkbox restyled, with the tick drawn over it. `className` places the box. */
export function Checkbox({ className, ...props }: Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'>) {
  return (
    <span className={cn('relative inline-flex size-4 shrink-0', className)}>
      <input
        type="checkbox"
        className="peer size-4 cursor-pointer appearance-none rounded-[4px] border border-border-strong bg-surface shadow-xs transition-colors checked:border-primary checked:bg-primary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus disabled:cursor-not-allowed disabled:opacity-50"
        {...props}
      />
      <Check aria-hidden="true" strokeWidth={3} className="pointer-events-none absolute inset-0 m-auto size-3 text-primary-fg opacity-0 peer-checked:opacity-100" />
    </span>
  );
}
