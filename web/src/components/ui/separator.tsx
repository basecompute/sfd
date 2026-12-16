/** Separator, after shadcn/ui's Separator: the quiet --divider rule, decorative unless `decorative={false}`. */
import { cn } from '@/lib/utils';

export function Separator({
  orientation = 'horizontal',
  decorative = true,
  className,
}: {
  orientation?: 'horizontal' | 'vertical';
  decorative?: boolean;
  className?: string;
}) {
  return (
    <div
      role={decorative ? 'none' : 'separator'}
      aria-orientation={decorative ? undefined : orientation}
      className={cn('shrink-0 bg-divider', orientation === 'horizontal' ? 'h-px w-full' : 'h-4 w-px', className)}
    />
  );
}
