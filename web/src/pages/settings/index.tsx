import { Link, Outlet } from '@tanstack/react-router';
import { FileClock, KeyRound, Network, ScrollText, Users } from 'lucide-react';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { NotAvailable, PageHeader } from '@/components/page';

const SECTIONS = [
  { to: '/settings/users', label: 'Users and roles', icon: Users, feature: 'users', permission: 'manage_users', text: 'Local accounts, roles, lockouts.' },
  { to: '/settings/tokens', label: 'Service tokens', icon: KeyRound, feature: 'tokens', permission: 'manage_tokens', text: 'Scoped, revocable credentials for machines.' },
  { to: '/settings/configuration', label: 'Configuration revisions', icon: FileClock, feature: 'configuration', permission: 'administer_configuration', text: 'History, differences and rollback.' },
  { to: '/settings/egress', label: 'Egress allowlist', icon: Network, feature: 'configuration', permission: 'administer_configuration', text: 'Destinations SFD may connect to; every new rule widens egress.' },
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
    <div className="flex flex-col gap-4 lg:flex-row">
      <nav aria-label="Settings" className="lg:w-52 lg:shrink-0">
        <ul className="flex gap-1 overflow-x-auto lg:flex-col">
          {visible.map((s) => (
            <li key={s.to} className="shrink-0">
              <Link
                to={s.to}
                className="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-sm text-fg-muted no-underline hover:bg-surface-2 hover:text-fg aria-[current=page]:bg-surface-3 aria-[current=page]:font-medium aria-[current=page]:text-fg"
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

export function SettingsIndex() {
  useDocumentTitle('Settings');
  const access = useAccess();
  return (
    <>
      <PageHeader title="Settings" description="Administration of this deployment." />
      <ul className="grid gap-3 md:grid-cols-2">
        {SECTIONS.filter((s) => access.has(s.feature)).map((s) => (
          <li key={s.to}>
            <Link to={s.to} className="flex items-start gap-3 rounded-lg border border-border bg-surface p-3 text-fg no-underline hover:bg-surface-2">
              <s.icon aria-hidden="true" className="mt-0.5 size-5 text-fg-muted" />
              <span>
                <span className="block font-medium">{s.label}</span>
                <span className="text-sm text-fg-muted">{s.text}</span>
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </>
  );
}
