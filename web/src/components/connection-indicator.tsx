/** Visible live-connection state for the app header, announced politely on change. */
import { CircleCheck, Loader, RefreshCw, Unplug, Timer } from 'lucide-react';
import { useLive } from '@/live/live-provider';
import { POLL_INTERVAL_MS } from '@/live/live-provider';
import { formatAbsolute, formatClock, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';
import { cn } from '@/lib/utils';

export function ConnectionIndicator({ className }: { className?: string }) {
  const { status, reconnect } = useLive();
  const now = useNow();
  const s = status.state;

  let tone = 'border-neutral-border bg-neutral-bg text-neutral-fg';
  let Icon = Loader;
  let label = 'Connecting';
  let detail = '';
  if (s === 'live') {
    tone = 'border-ok-border bg-ok-bg text-ok-fg';
    Icon = CircleCheck;
    label = 'Live';
    detail = status.lastMessageAt ? `Last heartbeat ${formatRelative(status.lastMessageAt, now)}` : '';
  } else if (s === 'reconnecting') {
    tone = 'border-warn-border bg-warn-bg text-warn-fg';
    Icon = RefreshCw;
    label = 'Reconnecting';
    detail = `Disconnected since ${formatClock(status.disconnectedAt)}`;
  } else if (s === 'offline') {
    tone = 'border-danger-border bg-danger-bg text-danger-fg';
    Icon = Unplug;
    label = 'Disconnected';
    detail = `Since ${formatClock(status.disconnectedAt)}${status.nextAttemptAt ? `; retry ${formatRelative(status.nextAttemptAt, now)}` : ''}`;
  } else if (s === 'polling') {
    tone = 'border-warn-border bg-warn-bg text-warn-fg';
    Icon = Timer;
    label = 'Polling';
    detail = `Live stream unavailable; refreshing every ${Math.round(POLL_INTERVAL_MS / 1000)} s`;
  } else if (s === 'unauthorized') {
    tone = 'border-danger-border bg-danger-bg text-danger-fg';
    Icon = Unplug;
    label = 'Signed out';
  }

  const fullTitle = [
    `Live updates: ${label}.`,
    detail,
    status.reason && s !== 'live' ? `Reason: ${status.reason}.` : '',
    status.disconnectedAt ? `Connection lost at ${formatAbsolute(status.disconnectedAt)}.` : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={cn('flex items-center gap-2', className)} data-connection={s}>
      <span role="status" className="sr-only">
        Live updates: {label}
      </span>
      <span
        title={fullTitle}
        className={cn('inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium', tone)}
      >
        <Icon aria-hidden="true" className={cn('size-3.5', (s === 'connecting' || s === 'reconnecting') && 'animate-spin motion-reduce:animate-none')} />
        <span aria-hidden="true">{label}</span>
        {detail ? <span className="hidden font-normal xl:inline" aria-hidden="true">· {detail}</span> : null}
      </span>
      {s === 'offline' || s === 'reconnecting' ? (
        <button type="button" className="text-xs text-link underline" onClick={reconnect}>
          Retry now
        </button>
      ) : null}
    </div>
  );
}
