import { Link, Navigate, Outlet } from '@tanstack/react-router';
import { FileClock, KeyRound, Network, ScrollText, Users } from 'lucide-react';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { NotAvailable, PageHeader, sectionLabel } from '@/components/page';
import { cn } from '@/lib/utils';

const SECTIONS = [
  { to: '/settings/users', label: 'Users and roles', icon: Users, feature: 'users', permission: 'manage_users', text: 'Local accounts, roles, lockouts.' },
  { to: '/settings/tokens', label: 'Service tokens', icon: KeyRound, feature: 'tokens', permission: 'manage_tokens', text: 'Scoped, revocable credentials for machines.' },
  { to: '/settings/configuration', label: 'Configuration revisions', icon: FileClock, feature: 'configuration', permission: 'administer_configuration', text: 'History, differences and rollback.' },
  { to: '/settings/egress', label: 'Egress policy', icon: Network, feature: 'configuration', permission: 'administer_configuration', text: 'Destinations SFD may connect to; every new rule widens egress.' },
  { to: '/settings/audit', label: 'Audit log', icon: ScrollText, feature: 'audit', permission: 'read_audit', text: 'Hash-chained record of changes, with verification.' },
] as const;

export function SettingsLayout() {
  const access = useAccess();
  const visible = SECTIONS.filter((s) => access.has(s.feature) && access.can(s.permission));
  if (visible.length === 0) {
    return (
      <>
        <PageHeader title="Settings" />
        <NotAvailable what="Administration">You cannot manage users, tokens, configuration or the audit log on this server.</NotAvailable>
      </>
    );
  }
  return (
    <div className="flex flex-col gap-4 lg:flex-row lg:gap-10">
      <nav aria-label="Settings" className="lg:w-52 lg:shrink-0">
        <p className={cn('mb-2 hidden px-2.5 lg:block', sectionLabel)}>Settings</p>
        <ul className="flex gap-1 overflow-x-auto max-lg:fade-x-end lg:flex-col lg:gap-0.5">
          {visible.map((s) => (
            <li key={s.to} className="shrink-0">
              <Link
                to={s.to}
                className="flex h-8 items-center gap-2.5 rounded-md px-2.5 text-sm whitespace-nowrap text-fg-muted no-underline transition-colors hover:bg-surface-2 hover:text-fg aria-[current=page]:bg-surface-2 aria-[current=page]:font-medium aria-[current=page]:text-fg"
              >
                <s.icon aria-hidden="true" className="size-4" />
                {s.label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      <div className="min-w-0 flex-1">
        <Outlet />
      </div>
    </div>
  );
}

/** /settings opens the first section this user may use, with it selected in the list. */
export function SettingsIndex() {
  useDocumentTitle('Settings');
  const access = useAccess();
  const first = SECTIONS.find((s) => access.has(s.feature) && access.can(s.permission));
  return first ? <Navigate to={first.to} replace /> : null;
}
