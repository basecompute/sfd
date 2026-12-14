import { cva, type VariantProps } from 'class-variance-authority';
import * as React from 'react';
import { cn } from '@/lib/utils';

const alertVariants = cva('flex gap-2.5 rounded-md border px-3 py-2.5 text-sm [&>svg]:mt-0.5 [&>svg]:size-4 [&>svg]:shrink-0', {
  variants: {
    tone: {
      neutral: 'border-neutral-border bg-neutral-bg text-neutral-fg',
      info: 'border-low-border bg-low-bg text-low-fg',
      ok: 'border-ok-border bg-ok-bg text-ok-fg',
      warn: 'border-warn-border bg-warn-bg text-warn-fg',
      danger: 'border-danger-border bg-danger-bg text-danger-fg',
    },
  },
  defaultVariants: { tone: 'neutral' },
});

export type AlertProps = React.HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>;

export function Alert({ className, tone, ...props }: AlertProps) {
  return <div className={cn(alertVariants({ tone }), className)} {...props} />;
}
