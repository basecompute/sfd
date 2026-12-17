/**
 * The way back from a detail page to its list: a secondary button with a leading arrow, so it reads
 * as an action rather than a line of underlined text.
 */
import { Link, type LinkProps } from '@tanstack/react-router';
import { ArrowLeft } from 'lucide-react';
import type * as React from 'react';
import { buttonVariants } from '@/components/ui/button';
import { cn } from '@/lib/utils';

export function BackLink({ to, children, className }: { to: LinkProps['to']; children: React.ReactNode; className?: string }) {
  return (
    <Link to={to} className={cn(buttonVariants({ variant: 'secondary' }), 'no-underline', className)}>
      <ArrowLeft aria-hidden="true" />
      {children}
    </Link>
  );
}
