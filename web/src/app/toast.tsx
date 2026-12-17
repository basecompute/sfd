/** Minimal, accessible notifications: a polite live region; errors are assertive. */
import { CircleAlert, CircleCheck, Info, X } from 'lucide-react';
import * as React from 'react';
import { cn } from '@/lib/utils';

export type Toast = { id: number; tone: 'ok' | 'danger' | 'info'; title: string; detail?: string };

type Listener = (toasts: Toast[]) => void;
let toasts: Toast[] = [];
let nextId = 1;
const listeners = new Set<Listener>();

function emit() {
  for (const l of listeners) l(toasts);
}

export function toast(t: Omit<Toast, 'id'>, ttlMs = t.tone === 'danger' ? 10_000 : 5_000): void {
  const id = nextId++;
  toasts = [...toasts.slice(-3), { ...t, id }];
  emit();
  setTimeout(() => dismiss(id), ttlMs);
}

export function dismiss(id: number): void {
  toasts = toasts.filter((t) => t.id !== id);
  emit();
}

export function Toaster() {
  const [items, setItems] = React.useState<Toast[]>(toasts);
  React.useEffect(() => {
    listeners.add(setItems);
    return () => {
      listeners.delete(setItems);
    };
  }, []);
  const polite = items.filter((t) => t.tone !== 'danger');
  const assertive = items.filter((t) => t.tone === 'danger');
  return (
    <div className="pointer-events-none fixed right-3 bottom-3 z-50 flex w-[min(24rem,calc(100vw-1.5rem))] flex-col gap-2">
      <div role="status" aria-live="polite" className="flex flex-col gap-2">
        {polite.map((t) => (
          <ToastItem key={t.id} t={t} />
        ))}
      </div>
      <div role="alert" aria-live="assertive" className="flex flex-col gap-2">
        {assertive.map((t) => (
          <ToastItem key={t.id} t={t} />
        ))}
      </div>
    </div>
  );
}

function ToastItem({ t }: { t: Toast }) {
  const Icon = t.tone === 'ok' ? CircleCheck : t.tone === 'danger' ? CircleAlert : Info;
  return (
    <div
      className={cn(
        'pointer-events-auto flex items-start gap-2 rounded-md border px-3 py-2 text-sm shadow-lg',
        t.tone === 'ok' && 'border-border bg-surface text-fg [&>svg]:text-ok-fg',
        t.tone === 'danger' && 'border-danger-border bg-danger-bg text-danger-fg',
        t.tone === 'info' && 'border-border bg-surface text-fg',
      )}
    >
      <Icon aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0 flex-1">
        <p className="font-medium">{t.title}</p>
        {t.detail ? <p className="mt-0.5 text-xs opacity-90">{t.detail}</p> : null}
      </div>
      <button type="button" onClick={() => dismiss(t.id)} aria-label="Dismiss notification" className="rounded-md p-0.5 hover:bg-current/10">
        <X aria-hidden="true" className="size-3.5" />
      </button>
    </div>
  );
}
