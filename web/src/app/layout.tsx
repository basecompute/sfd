/** The authenticated application shell: skip link, banner with live-connection state, primary navigation (hidden per capability and role), main landmark, keyboard shortcuts. */
import { useDemoInfo } from '@/features/demo';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, Outlet, useNavigate, useRouter, useRouterState } from '@tanstack/react-router';
import {
  Activity,
  Blocks,
  BookOpen,
  Boxes,
  BrainCircuit,
  Cable,
  CircleUser,
  Database,
  Inbox,
  Keyboard,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Monitor,
  Moon,
  Radio,
  ScanSearch,
  Settings,
  Sun,
  Waypoints,
  type LucideIcon,
} from 'lucide-react';
import * as React from 'react';
import { api, call, onUnauthorized } from '@/api/client';
import { qk } from '@/api/keys';
import { approvals } from '@/api/queries';
import { ConnectionIndicator } from '@/components/connection-indicator';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { DisplayProvider } from '@/features/packs/display';
import { LiveProvider } from '@/live/live-provider';
import { tailForbiddenStore } from '@/live-events/tail';
import { SafeText } from '@/components/safe-text';
import { cn } from '@/lib/utils';
import { NAV_ITEMS, visibleNav, type AppNavItem } from './nav';
import { AccessProvider, canSeeApprovals, roleLabel, sessionQuery, useAccess } from './auth';
import { SHORTCUTS, useGoShortcuts, useKeys } from './shortcuts';
import { useTheme, type ThemePreference } from './theme';
import { Toaster } from './toast';

type NavItem = AppNavItem & { icon: LucideIcon };

const ICONS: Record<string, LucideIcon> = {
  '/': LayoutDashboard,
  '/findings': Inbox,
  '/incidents': Waypoints,
  '/investigations': ScanSearch,
  '/knowledge': BookOpen,
  '/entities': Boxes,
  '/sources': Database,
  '/packs': Blocks,
  '/integrations': Cable,
  '/inference': BrainCircuit,
  '/live': Radio,
  '/runtime': Activity,
  '/settings': Settings,
};

/** Navigation from capabilities (see app/nav.ts); recomputed whenever the session refreshes. */
export const NAV: NavItem[] = NAV_ITEMS.map((n) => ({ ...n, icon: ICONS[n.to] ?? Blocks }));

export function AppLayout() {
  const { data: session } = useQuery(sessionQuery);
  if (!session) return null;
  return (
    <AccessProvider session={session}>
      <DisplayProvider>
        <Shell />
      </DisplayProvider>
    </AccessProvider>
  );
}

function useSignOutOnExpiry(): () => void {
  const client = useQueryClient();
  const navigate = useNavigate();
  const router = useRouter();
  return React.useCallback(() => {
    const here = router.state.location.href;
    if (router.state.location.pathname === '/sign-in') return;
    client.setQueryData(qk.session, null);
    client.removeQueries({ predicate: (q) => q.queryKey[0] !== qk.session[0] && q.queryKey[0] !== qk.setup[0] });
    tailForbiddenStore.reset();
    void navigate({ to: '/sign-in', search: { redirect: here, reason: 'expired' }, replace: true });
  }, [client, navigate, router]);
}

function Shell() {
  const access = useAccess();
  const navigate = useNavigate();
  const expire = useSignOutOnExpiry();
  const [helpOpen, setHelpOpen] = React.useState(false);
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const mainRef = React.useRef<HTMLElement>(null);
  const first = React.useRef(true);

  React.useEffect(() => {
    onUnauthorized(expire);
    return () => onUnauthorized(null);
  }, [expire]);

  React.useEffect(() => {
    const at = Date.parse(access.session.expires_at);
    if (!Number.isFinite(at)) return;
    const delay = Math.min(Math.max(at - Date.now() + 1000, 1000), 2 ** 31 - 1);
    const t = setTimeout(expire, delay);
    return () => clearTimeout(t);
  }, [access.session.expires_at, expire]);

  React.useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    mainRef.current?.focus({ preventScroll: true });
  }, [pathname]);

  const tailForbidden = React.useSyncExternalStore(tailForbiddenStore.subscribe, tailForbiddenStore.get, tailForbiddenStore.get);
  const visible = visibleNav(NAV, access).filter((i) => !(tailForbidden && i.to === '/live'));
  const approvalsQ = useQuery({ ...approvals(), enabled: canSeeApprovals(access) && access.has('escalations') });
  const pendingApprovals = approvalsQ.data?.items.length ?? 0;
  useGoShortcuts((letter) => {
    if (letter === 'a' && canSeeApprovals(access) && access.has('escalations')) {
      void navigate({ to: '/investigations/approvals' });
      return true;
    }
    const item = visible.find((n) => n.key === letter);
    if (!item) return false;
    void navigate({ to: item.to as '/' });
    return true;
  });
  useKeys((key) => {
    if (key === '?') {
      setHelpOpen(true);
      return true;
    }
    if (key === '/') {
      const search = document.querySelector<HTMLInputElement>('[data-page-search]');
      if (search) {
        search.focus();
        search.select();
        return true;
      }
    }
    return false;
  });

  return (
    <LiveProvider enabled={access.has('live_stream')} onUnauthorized={expire}>
      <a
        href="#main"
        className="sr-only z-50 rounded bg-primary px-3 py-2 text-primary-fg focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to main content
      </a>
      <div className="flex min-h-screen flex-col">
        <header className="sticky top-0 z-30 flex h-12 items-center gap-3 border-b border-border bg-surface px-3 lg:px-4">
          <Link to="/" className="flex items-center gap-2 font-semibold text-fg no-underline">
            <img src="/favicon.svg" alt="" className="size-6" width={24} height={24} />
            <span className="hidden sm:inline">Superfluid Defence</span>
          </Link>
          <DemoIndicator />
          <div className="ml-auto flex items-center gap-2">
            <ConnectionIndicator />
            <Button variant="ghost" size="icon" onClick={() => setHelpOpen(true)} aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)">
              <Keyboard aria-hidden="true" />
            </Button>
            <ThemeMenu />
            <UserMenu />
          </div>
        </header>
        <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
          <nav aria-label="Primary" className="border-b border-border bg-surface lg:w-52 lg:shrink-0 lg:border-r lg:border-b-0">
            <ul className="flex gap-0.5 overflow-x-auto px-2 py-1.5 lg:sticky lg:top-12 lg:flex-col lg:overflow-visible lg:py-3">
              {visible.map((item) => (
                <li key={item.to} className="shrink-0">
                  <Link
                    to={item.to as '/'}
                    activeOptions={{ exact: item.exact ?? false }}
                    className="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm text-fg-muted no-underline hover:bg-surface-2 hover:text-fg aria-[current=page]:bg-surface-3 aria-[current=page]:font-medium aria-[current=page]:text-fg"
                  >
                    <item.icon aria-hidden="true" className="size-4 shrink-0" />
                    <span className="whitespace-nowrap">{item.label}</span>
                  </Link>
                  {item.to === '/investigations' && pendingApprovals ? (
                    <Link
                      to="/investigations/approvals"
                      className="mt-0.5 ml-8 flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium text-warn-fg no-underline hover:bg-surface-2"
                      data-testid="nav-approvals"
                    >
                      <span className="rounded-full bg-warn-bg px-1.5 tabular-nums ring-1 ring-warn-border">{pendingApprovals}</span>{' '}
                      {pendingApprovals === 1 ? 'approval waiting' : 'approvals waiting'}
                    </Link>
                  ) : null}
                </li>
              ))}
              <li className="shrink-0 lg:mt-3 lg:border-t lg:border-border lg:pt-3">
                <Link
                  to="/getting-started"
                  className="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm text-fg-muted no-underline hover:bg-surface-2 hover:text-fg aria-[current=page]:bg-surface-3 aria-[current=page]:font-medium aria-[current=page]:text-fg"
                >
                  <ListChecks aria-hidden="true" className="size-4 shrink-0" />
                  <span className="whitespace-nowrap">Setup checklist</span>
                </Link>
              </li>
            </ul>
          </nav>
          <main id="main" ref={mainRef} tabIndex={-1} className="min-w-0 flex-1 px-4 py-4 outline-none lg:px-6">
            <Outlet />
          </main>
        </div>
      </div>
      <ShortcutHelp open={helpOpen} onClose={() => setHelpOpen(false)} />
      <Toaster />
    </LiveProvider>
  );
}

function ThemeMenu() {
  const { preference, setPreference, resolved } = useTheme();
  const order: ThemePreference[] = ['system', 'light', 'dark'];
  const next = order[(order.indexOf(preference) + 1) % order.length]!;
  const Icon = preference === 'system' ? Monitor : resolved === 'dark' ? Moon : Sun;
  const label = preference === 'system' ? `System theme (${resolved})` : preference === 'dark' ? 'Dark theme' : 'Light theme';
  return (
    <Button variant="ghost" size="icon" onClick={() => setPreference(next)} aria-label={`${label}. Switch to ${next} theme`} title={`${label}; switch to ${next}`}>
      <Icon aria-hidden="true" />
    </Button>
  );
}

function UserMenu() {
  const access = useAccess();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [busy, setBusy] = React.useState(false);
  const signOut = async () => {
    setBusy(true);
    try {
      await call(api.POST('/v1/auth/logout'));
    } catch {
      /* the session is discarded locally either way */
    } finally {
      client.setQueryData(qk.session, null);
      client.removeQueries({ predicate: (q) => q.queryKey[0] !== qk.session[0] });
      tailForbiddenStore.reset();
      setBusy(false);
      void navigate({ to: '/sign-in', search: { reason: 'signed_out' } });
    }
  };
  return (
    <div className="flex items-center gap-1 border-l border-border pl-2">
      <Link to="/account" className="flex max-w-48 items-center gap-1.5 rounded-md px-1.5 py-1 text-sm text-fg no-underline hover:bg-surface-2" title="Account">
        <CircleUser aria-hidden="true" className="size-4 shrink-0 text-fg-muted" />
        <span className="min-w-0 truncate">
          <SafeText value={access.session.user.username} max={40} expandable={false} />
        </span>
        <span className="hidden text-xs text-fg-subtle md:inline">· {roleLabel(access.role)}</span>
      </Link>
      <Button variant="ghost" size="icon" onClick={() => void signOut()} disabled={busy} aria-label="Sign out" title="Sign out">
        <LogOut aria-hidden="true" />
      </Button>
    </div>
  );
}

function ShortcutHelp({ open, onClose }: { open: boolean; onClose: () => void }) {
  const groups = Array.from(new Set(SHORTCUTS.map((s) => s.group)));
  return (
    <Dialog open={open} onClose={onClose} title="Keyboard shortcuts" description="Shortcuts work when focus is not in a text field." className="w-[min(40rem,calc(100vw-2rem))]">
      <div className="grid gap-4 sm:grid-cols-2">
        {groups.map((g) => (
          <section key={g}>
            <h3 className="mb-1.5 text-xs font-semibold tracking-wide text-fg-muted uppercase">{g}</h3>
            <dl className="space-y-1">
              {SHORTCUTS.filter((s) => s.group === g).map((s) => (
                <div key={s.keys} className="flex items-baseline justify-between gap-3 text-sm">
                  <dt className="text-fg-muted">{s.description}</dt>
                  <dd>
                    <kbd className={cn('rounded border border-border-strong bg-surface-2 px-1.5 py-0.5 font-mono text-xs whitespace-nowrap')}>{s.keys}</kbd>
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        ))}
      </div>
    </Dialog>
  );
}

function DemoIndicator() {
  const info = useDemoInfo();
  if (!info.demo) return null;
  const banner = info.banner ?? 'This server reports seeded demo data, not a real deployment.';
  const title = info.note ? `${banner} · ${info.note}` : banner;
  return (
    <span
      role="status"
      data-testid="demo-indicator"
      title={title}
      className="rounded-md border border-warn-border bg-warn-bg px-2 py-0.5 text-xs font-semibold tracking-wide text-warn-fg uppercase"
    >
      Demo data{info.note && /scripted/i.test(info.note) ? ' · scripted inference' : ''}
      <span className="sr-only">: {title}</span>
    </span>
  );
}
