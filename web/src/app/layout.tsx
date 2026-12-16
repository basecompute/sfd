/** The authenticated application shell: skip link, banner with live-connection state, primary navigation (hidden per capability and role, collapsible to icons on wide screens), main landmark, keyboard shortcuts. */
import { SectionLabel, sectionLabel } from '@/components/page';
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
  PanelLeftClose,
  PanelLeftOpen,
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
import { BrandLockup, SidebarBrand } from '@/components/brand';
import { ConnectionIndicator } from '@/components/connection-indicator';
import { Avatar } from '@/components/ui/avatar';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Kbd } from '@/components/ui/toolbar';
import { Tooltip } from '@/components/ui/tooltip';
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

const SIDEBAR_KEY = 'sfd.sidebar';

/** Whether the primary navigation is collapsed to icons (wide screens only), remembered per browser. */
function useSidebarCollapsed(): { collapsed: boolean; setCollapsed: (next: boolean) => void; toggle: () => void } {
  const [collapsed, setState] = React.useState(() => {
    try {
      return localStorage.getItem(SIDEBAR_KEY) === 'collapsed';
    } catch {
      return false;
    }
  });
  const setCollapsed = React.useCallback((next: boolean) => {
    setState(next);
    try {
      localStorage.setItem(SIDEBAR_KEY, next ? 'collapsed' : 'expanded');
    } catch {
      /* storage unavailable */
    }
  }, []);
  const toggle = React.useCallback(() => setCollapsed(!collapsed), [collapsed, setCollapsed]);
  return { collapsed, setCollapsed, toggle };
}

function approvalsText(n: number): string {
  return `${String(n)} ${n === 1 ? 'approval waiting' : 'approvals waiting'}`;
}

const NAV_LINK =
  'flex h-8 items-center gap-2.5 rounded-md px-2.5 text-sm text-fg-muted no-underline transition-colors hover:bg-surface-2 hover:text-fg aria-[current=page]:bg-surface-2 aria-[current=page]:font-medium aria-[current=page]:text-fg';

/** Sidebar groups, in the navigation's own order; an entry not listed here falls into the last group. */
const NAV_GROUPS: { label: string; items: string[] }[] = [
  { label: 'Triage', items: ['/', '/findings', '/incidents', '/investigations'] },
  { label: 'Context', items: ['/knowledge', '/entities'] },
  { label: 'Pipeline', items: ['/sources', '/packs', '/integrations', '/inference', '/live'] },
  { label: 'System', items: ['/runtime', '/settings'] },
];

const WIDE = '(min-width: 64rem)'; // Tailwind's lg: where the sidebar (and its collapsed mode) exists

function subscribeWide(onChange: () => void): () => void {
  const mq = window.matchMedia(WIDE);
  mq.addEventListener('change', onChange);
  return () => mq.removeEventListener('change', onChange);
}

function useWide(): boolean {
  return React.useSyncExternalStore(subscribeWide, () => window.matchMedia(WIDE).matches, () => true);
}

/** When the sidebar is collapsed to icons (wide screens only), names each icon in a tooltip to its right. */
function NavTip({ collapsed, label, children }: { collapsed: boolean; label: string; children: React.ReactNode }) {
  const wide = useWide();
  if (!collapsed || !wide) return <>{children}</>;
  return (
    <Tooltip content={label} className="flex w-full justify-center" tipClassName="ml-2.5">
      {children}
    </Tooltip>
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
  const { collapsed, setCollapsed, toggle: toggleSidebar } = useSidebarCollapsed();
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
    if (key === '[') {
      toggleSidebar();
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
        className="sr-only z-50 rounded-md bg-primary px-3 py-2 text-primary-fg focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to main content
      </a>
      {/*
        One grid, two arrangements. Below lg: site header, then the navigation as a horizontal strip,
        then the page. From lg: a full-height sidebar (brand, grouped navigation, user) beside the
        site header and the page, whose content is capped at 1270px and centred.
      */}
      <div className="grid min-h-screen grid-cols-1 grid-rows-[auto_auto_1fr] lg:grid-cols-[auto_minmax(0,1fr)] lg:grid-rows-[auto_1fr]">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-divider bg-bg/95 px-3 backdrop-blur lg:col-start-2 lg:row-start-1 lg:px-6">
          <Link to="/" className="flex items-center gap-2.5 text-fg no-underline lg:hidden">
            <BrandLockup compactName small />
          </Link>
          {/* The page's own heading names it, so the bar holds the sidebar toggle instead. */}
          <Button
            variant="ghost"
            size="icon"
            onClick={toggleSidebar}
            aria-controls="primary-sidebar"
            aria-expanded={!collapsed}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-keyshortcuts="["
            className="-ml-2 hidden text-fg-muted lg:inline-flex"
          >
            {collapsed ? <PanelLeftOpen aria-hidden="true" /> : <PanelLeftClose aria-hidden="true" />}
          </Button>
          <DemoIndicator />
          <div className="ml-auto flex items-center gap-1">
            <ConnectionIndicator />
            {/* No keyboard on a phone, and the bar has no room to spare there. */}
            <Button variant="ghost" size="icon" className="hidden md:inline-flex" onClick={() => setHelpOpen(true)} aria-label="Keyboard shortcuts">
              <Keyboard aria-hidden="true" />
            </Button>
            <ThemeMenu />
            <div className="lg:hidden">
              <UserMenu />
            </div>
          </div>
        </header>
        {/*
          Collapsed, a click on the logo or on empty sidebar space opens it again; links and buttons
          just do their own thing. Keyboard users have the logo button and the [ shortcut, so the
          pointer-only handler on the container adds nothing they lack.
        */}
        {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions */}
        <aside
          id="primary-sidebar"
          data-collapsed={collapsed || undefined}
          onClick={
            collapsed
              ? (e) => {
                  if (!(e.target instanceof Element) || !e.target.closest('a, button')) setCollapsed(false);
                }
              : undefined
          }
          className={cn(
            'min-w-0 border-b border-divider bg-bg lg:sticky lg:top-0 lg:z-20 lg:col-start-1 lg:row-span-2 lg:row-start-1 lg:flex lg:h-screen lg:flex-col lg:self-start lg:border-b-0 lg:bg-surface lg:transition-[width] lg:duration-150',
            collapsed ? 'lg:w-14' : 'lg:w-60',
          )}
        >
          <div className={cn('hidden h-14 shrink-0 items-center gap-1 px-3 lg:flex', collapsed && 'lg:cursor-pointer lg:justify-center lg:px-0')}>
            {collapsed ? (
              <Tooltip content="Expand sidebar ([)" tipClassName="ml-2.5">
                <button
                  type="button"
                  onClick={() => setCollapsed(false)}
                  aria-controls="primary-sidebar"
                  aria-expanded={false}
                  aria-label="Expand sidebar"
                  className="rounded-lg"
                >
                  <SidebarBrand collapsed />
                </button>
              </Tooltip>
            ) : (
              <Link to="/" className="flex min-w-0 flex-1 items-center gap-2.5 text-fg no-underline">
                <SidebarBrand />
              </Link>
            )}
          </div>
          <nav
            id="primary-nav"
            aria-label="Primary"
            className={cn(
              'flex gap-0.5 overflow-x-auto px-2 py-1.5 max-lg:fade-x-end lg:min-h-0 lg:flex-1 lg:flex-col lg:gap-4 lg:py-2',
              // Collapsed, the icon list is short and must not clip the tooltips that open to its right.
              collapsed ? 'lg:overflow-visible' : 'lg:overflow-x-hidden lg:overflow-y-auto',
            )}
          >
            {NAV_GROUPS.map((g, gi) => {
              const items = visible.filter((n) => (g.items.includes(n.to) ? true : gi === NAV_GROUPS.length - 1 && !NAV_GROUPS.some((x) => x.items.includes(n.to))));
              if (items.length === 0) return null;
              return (
                <div key={g.label} className="flex shrink-0 lg:flex-col">
                  <div aria-hidden="true" className={cn('hidden h-7 items-center px-2.5 lg:flex', sectionLabel, collapsed && 'lg:hidden')}>
                    {g.label}
                  </div>
                  <ul className="flex gap-0.5 lg:flex-col">
                    {items.map((item) => (
                      <li key={item.to} className="relative shrink-0">
                        <NavTip collapsed={collapsed} label={item.to === '/investigations' && pendingApprovals ? `${item.label} · ${approvalsText(pendingApprovals)}` : item.label}>
                          <Link
                            to={item.to as '/'}
                            activeOptions={{ exact: item.exact ?? false }}
                            className={cn(NAV_LINK, collapsed && 'w-full lg:justify-center lg:px-0')}
                          >
                            <item.icon aria-hidden="true" className="size-4 shrink-0" />
                            <span className={cn('whitespace-nowrap', collapsed && 'lg:sr-only')}>{item.label}</span>
                          </Link>
                        </NavTip>
                        {item.to === '/investigations' && pendingApprovals ? (
                          // A red count on the link, like an unread badge; it opens the approvals queue.
                          <Link
                            to="/investigations/approvals"
                            className={cn(
                              'absolute -top-1 -right-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-notify px-1 text-[0.625rem] leading-none font-semibold text-notify-fg tabular-nums no-underline ring-2 ring-bg hover:bg-notify-hover lg:ring-surface',
                              collapsed ? 'lg:-top-1 lg:right-0' : 'lg:top-1/2 lg:right-2 lg:h-5 lg:min-w-5 lg:-translate-y-1/2 lg:px-1.5 lg:text-2xs',
                            )}
                            data-testid="nav-approvals"
                          >
                            {pendingApprovals > 99 ? '99+' : pendingApprovals}
                            <span className="sr-only"> {pendingApprovals === 1 ? 'approval waiting' : 'approvals waiting'}</span>
                          </Link>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
            <ul className="flex shrink-0 lg:mt-auto lg:flex-col">
              <li className="shrink-0">
                <NavTip collapsed={collapsed} label="Setup checklist">
                  <Link to="/getting-started" className={cn(NAV_LINK, collapsed && 'w-full lg:justify-center lg:px-0')}>
                    <ListChecks aria-hidden="true" className="size-4 shrink-0" />
                    <span className={cn('whitespace-nowrap', collapsed && 'lg:sr-only')}>Setup checklist</span>
                  </Link>
                </NavTip>
              </li>
            </ul>
          </nav>
          <div className="hidden shrink-0 p-2 lg:block">
            <SidebarUser collapsed={collapsed} />
          </div>
        </aside>
        <main id="main" ref={mainRef} tabIndex={-1} className="min-w-0 px-4 pt-8 pb-6 outline-none lg:col-start-2 lg:row-start-2 lg:px-8 lg:pt-12">
          <div className="mx-auto w-full max-w-[1270px]">
            <Outlet />
          </div>
        </main>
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
    <Button variant="ghost" size="icon" onClick={() => setPreference(next)} aria-label={`${label}. Switch to ${next} theme`}>
      <Icon aria-hidden="true" />
    </Button>
  );
}

function useSignOut(): { signOut: () => Promise<void>; busy: boolean } {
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
  return { signOut, busy };
}

/** The account link and sign-out in the site header (narrow screens). */
function UserMenu() {
  const access = useAccess();
  const { signOut, busy } = useSignOut();
  return (
    <div className="flex items-center gap-1 pl-1">
      <Link to="/account" className="flex max-w-48 items-center gap-1.5 rounded-md px-1.5 py-1 text-sm text-fg no-underline hover:bg-surface-2" title="Account">
        <CircleUser aria-hidden="true" className="size-4 shrink-0 text-fg-muted" />
        <span className="min-w-0 truncate">
          <SafeText value={access.session.user.username} max={40} expandable={false} />
        </span>
        <span className="hidden text-xs text-fg-subtle md:inline">· {roleLabel(access.role)}</span>
      </Link>
      <Button variant="ghost" size="icon" onClick={() => void signOut()} disabled={busy} aria-label="Sign out">
        <LogOut aria-hidden="true" />
      </Button>
    </div>
  );
}

/** The account link and sign-out at the foot of the sidebar (wide screens), after shadcn/ui's NavUser. */
function SidebarUser({ collapsed }: { collapsed: boolean }) {
  const access = useAccess();
  const { signOut, busy } = useSignOut();
  const name = access.session.user.username;
  return (
    <div className={cn('flex items-center gap-1 rounded-lg', collapsed && 'flex-col')}>
      <NavTip collapsed={collapsed} label={`${name} · ${roleLabel(access.role)}`}>
        <Link
          to="/account"
          title={collapsed ? undefined : 'Account'}
          className={cn('flex min-w-0 flex-1 items-center gap-2 rounded-md p-1.5 text-fg no-underline hover:bg-surface-2', collapsed && 'flex-none')}
        >
          <Avatar name={name} />
          <span className={cn('grid min-w-0 flex-1 leading-tight', collapsed && 'sr-only')}>
            <span className="truncate text-sm font-medium">
              <SafeText value={name} max={40} expandable={false} />
            </span>
            <span className="truncate text-xs text-fg-muted">{roleLabel(access.role)}</span>
          </span>
        </Link>
      </NavTip>
      <NavTip collapsed={collapsed} label="Sign out">
        <Button variant="ghost" size="icon" onClick={() => void signOut()} disabled={busy} aria-label="Sign out">
          <LogOut aria-hidden="true" />
        </Button>
      </NavTip>
    </div>
  );
}

function ShortcutHelp({ open, onClose }: { open: boolean; onClose: () => void }) {
  const groups = Array.from(new Set(SHORTCUTS.map((s) => s.group)));
  return (
    <Dialog open={open} onClose={onClose} title="Keyboard shortcuts" description="Shortcuts work when focus is not in a text field." size="lg">
      <div className="grid gap-4 sm:grid-cols-2">
        {groups.map((g) => (
          <section key={g}>
            <SectionLabel as="h3" className="mb-1.5">{g}</SectionLabel>
            <dl className="space-y-1">
              {SHORTCUTS.filter((s) => s.group === g).map((s) => (
                <div key={s.keys} className="flex items-baseline justify-between gap-3 text-sm">
                  <dt className="text-fg-muted">{s.description}</dt>
                  <dd>
                    <ShortcutKeys keys={s.keys} />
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

/** A shortcut's keys as caps: "g o" is a sequence (g, then o); "j / ↓" are alternatives. */
function ShortcutKeys({ keys }: { keys: string }) {
  const seq = /^g \S$/.test(keys);
  const parts = seq ? keys.split(' ') : keys.split(' / ');
  return (
    <span className="inline-flex items-center gap-1 text-xs text-fg-subtle">
      {parts.map((k, i) => (
        <React.Fragment key={k}>
          {i > 0 ? <span aria-hidden="true">{seq ? 'then' : '/'}</span> : null}
          {i > 0 ? <span className="sr-only">{seq ? 'then' : 'or'}</span> : null}
          <Kbd>{k}</Kbd>
        </React.Fragment>
      ))}
    </span>
  );
}

function DemoIndicator() {
  const info = useDemoInfo();
  if (!info.demo) return null;
  const banner = info.banner ?? 'This server reports seeded demo data, not a real deployment.';
  const title = info.note ? `${banner} · ${info.note}` : banner;
  return (
    <Badge tone="warn" role="status" data-testid="demo-indicator" title={title}>
      Demo data{info.note && /scripted/i.test(info.note) ? ' · scripted inference' : ''}
      <span className="sr-only">: {title}</span>
    </Badge>
  );
}
