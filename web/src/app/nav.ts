import type { Permission } from '@/api/schemas';
import type { Access } from './auth';

export type AppNavItem = {
  to: string;
  label: string;
  key: string;
  features: string[];
  permissions: Permission[];
  shipped: boolean;
  exact?: boolean;
};

/** Spec 15.1 suggested navigation order. */
export const NAV_ITEMS: AppNavItem[] = [
  { to: '/', label: 'Overview', key: 'o', features: ['overview'], permissions: [], shipped: true, exact: true },
  { to: '/findings', label: 'Findings', key: 'f', features: ['findings'], permissions: [], shipped: true },
  { to: '/incidents', label: 'Incidents', key: 'c', features: ['incidents'], permissions: [], shipped: true },
  { to: '/investigations', label: 'Investigations', key: 'v', features: ['investigations'], permissions: [], shipped: true },
  { to: '/knowledge', label: 'Knowledge', key: 'k', features: ['knowledge', 'cases'], permissions: [], shipped: true },
  { to: '/entities', label: 'Entities', key: 'e', features: ['entities'], permissions: [], shipped: true },
  { to: '/sources', label: 'Sources', key: 's', features: ['sources'], permissions: ['read_sources'], shipped: true },
  { to: '/packs', label: 'Packs and monitors', key: 'p', features: ['packs', 'monitors'], permissions: ['read_packs'], shipped: true },
  { to: '/integrations', label: 'Integrations', key: 'i', features: ['outputs', 'deliveries'], permissions: [], shipped: true },
  // Inference views need operator permissions on the server (usage and health) or the administrator's configuration read: viewers do not get the entry.
  { to: '/inference', label: 'Inference', key: 'n', features: ['inference'], permissions: ['read_inference_configuration', 'triage_findings'], shipped: true },
  { to: '/live', label: 'Live events', key: 'l', features: ['event_tail'], permissions: ['open_event_tail'], shipped: true },
  { to: '/runtime', label: 'Runtime', key: 'r', features: [], permissions: [], shipped: true },
  {
    to: '/settings',
    label: 'Settings',
    key: '',
    features: ['users', 'tokens', 'configuration', 'audit'],
    permissions: ['manage_users', 'manage_tokens', 'administer_configuration', 'read_audit'],
    shipped: true,
  },
];

export function visibleNav<T extends AppNavItem>(items: T[], access: Pick<Access, 'has' | 'can'>): T[] {
  return items.filter(
    (n) => n.shipped && (n.features.length === 0 || n.features.some((f) => access.has(f))) && (n.permissions.length === 0 || n.permissions.some((p) => access.can(p))),
  );
}
