/**
 * Buttons, after shadcn/ui, in one height (32px) so actions line up with
 * inputs and filter chips everywhere. Hierarchy:
 *  - default: the primary action, Lime in both themes (at most one per view).
 *  - secondary: every other action; bordered and neutral. Toggles show their pressed state.
 *  - ghost: quiet, for low-emphasis actions and toolbar resets.
 *  - destructive: actions that remove, disable or widen something.
 * Pass `icon` for a leading icon where it helps recognition (add, retry, refresh, download…).
 */
import { cva, type VariantProps } from 'class-variance-authority';
import type { LucideIcon } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';

export const buttonVariants = cva(
  'inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-md border border-transparent text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus disabled:pointer-events-none disabled:opacity-50 aria-disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        default: 'border-cta-border bg-cta text-cta-fg shadow-xs hover:bg-cta-hover',
        secondary: 'border-border-strong bg-surface text-fg shadow-xs hover:bg-surface-2 aria-pressed:border-fg-subtle aria-pressed:bg-surface-3',
        ghost: 'text-fg-muted hover:bg-surface-2 hover:text-fg',
        destructive: 'border-danger-border bg-danger-bg text-danger-fg shadow-xs hover:brightness-95',
        link: 'h-auto border-0 px-0 link-text',
      },
      size: {
        default: 'h-8 px-3 has-[>svg]:px-2.5',
        lg: 'h-10 px-5 has-[>svg]:px-4',
        icon: 'size-8',
      },
    },
    defaultVariants: { variant: 'default', size: 'default' },
  },
);

export type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> &
  VariantProps<typeof buttonVariants> & {
    /** A leading icon, drawn decoratively before the label. */
    icon?: LucideIcon;
  };

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant, size, type = 'button', icon: Icon, children, ...props },
  ref,
) {
  return (
    <button ref={ref} type={type} className={cn(buttonVariants({ variant, size }), className)} {...props}>
      {Icon ? <Icon aria-hidden="true" /> : null}
      {children}
    </button>
  );
});
