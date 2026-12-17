import { cva, type VariantProps } from 'class-variance-authority';
import * as React from 'react';
import { cn } from '@/lib/utils';
import { toneClass } from './badge';

const alertVariants = cva('flex gap-2.5 rounded-md border px-3 py-2.5 text-sm [&>svg]:mt-0.5 [&>svg]:size-4 [&>svg]:shrink-0', {
  variants: {
    tone: {
      neutral: toneClass.neutral,
      info: toneClass.info,
      ok: toneClass.ok,
      warn: toneClass.warn,
      danger: toneClass.danger,
    },
  },
  defaultVariants: { tone: 'neutral' },
});

/**
 * The heavier box for a change that widens what can leave the deployment (egress widening, in
 * Egress, Configuration and Inference): a 2px danger edge around a title, the list of what widens
 * and the confirmations. Everything else that warns is an Alert.
 */
export const alertStrong = cn(toneClass.danger, 'rounded-md border-2 p-3');

export type AlertProps = React.HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>;

export function Alert({ className, tone, ...props }: AlertProps) {
  return <div className={cn(alertVariants({ tone }), className)} {...props} />;
}
