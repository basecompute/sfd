import { describe, expect, it } from 'vitest';
import type { Permission } from '@/api/schemas';
import { NAV_ITEMS, visibleNav } from './nav';

const access = (permissions: Permission[], features: Record<string, boolean>) => ({
  has: (f: string) => features[f] === true,
  can: (p: Permission) => permissions.includes(p),
});
const base = { overview: true, findings: true, entities: true, sources: true, packs: true, monitors: true, outputs: true, deliveries: true, users: true, tokens: true, configuration: true, audit: true, incidents: true, knowledge: true, cases: true };
const ADMIN: Permission[] = [
  'triage_findings',
  'administer_configuration',
  'start_investigations',
  'read_sources',
  'read_outputs',
  'read_packs',
  'read_inference_configuration',
  'manage_users',
  'manage_tokens',
  'read_audit',
  'approve_escalations',
  'open_event_tail',
];
const labels = (items: typeof NAV_ITEMS) => items.map((i) => i.label);

describe('permission- and capability-driven navigation', () => {
  it('follows permissions and capabilities, never role names', () => {
    expect(labels(visibleNav(NAV_ITEMS, access([], base)))).toEqual(['Overview', 'Findings', 'Incidents', 'Knowledge', 'Entities', 'Integrations', 'Runtime']);
    expect(labels(visibleNav(NAV_ITEMS, access(ADMIN, base)))).toEqual(['Overview', 'Findings', 'Incidents', 'Knowledge', 'Entities', 'Sources', 'Packs and monitors', 'Integrations', 'Runtime', 'Settings']);
    expect(labels(visibleNav(NAV_ITEMS, access(ADMIN, { findings: true })))).toEqual(['Findings', 'Runtime']);
    expect(labels(visibleNav(NAV_ITEMS, access(ADMIN, { findings: true, incidents: true, cases: true })))).toEqual(['Findings', 'Incidents', 'Knowledge', 'Runtime']);
    expect(labels(visibleNav(NAV_ITEMS, access(['read_audit'], base)))).toContain('Settings');
  });

  it('shows Live events only with open_event_tail (as widened or restricted by the server)', () => {
    const f = { ...base, event_tail: true };
    expect(labels(visibleNav(NAV_ITEMS, access([], f)))).not.toContain('Live events');
    expect(labels(visibleNav(NAV_ITEMS, access(['open_event_tail'], f)))).toContain('Live events');
    expect(labels(visibleNav(NAV_ITEMS, access(['open_event_tail'], base)))).not.toContain('Live events');
  });

  it('ignores unknown capabilities and hides pages this build does not ship', () => {
    const v = visibleNav(NAV_ITEMS, access(ADMIN, { ...base, quantum_tunnelling: true }));
    expect(labels(v)).not.toContain('Investigations');
    const unshipped = NAV_ITEMS.map((i) => (i.to === '/inference' ? { ...i, shipped: false } : i));
    expect(labels(visibleNav(unshipped, access(ADMIN, { ...base, inference: true })))).not.toContain('Inference');
  });

  it('shows Investigations as soon as the capability appears; Inference needs operator permissions', () => {
    expect(labels(visibleNav(NAV_ITEMS, access([], { ...base, investigations: true, inference: true })))).toEqual([
      'Overview',
      'Findings',
      'Incidents',
      'Investigations',
      'Knowledge',
      'Entities',
      'Integrations',
      'Runtime',
    ]);
    expect(labels(visibleNav(NAV_ITEMS, access(['triage_findings'], { ...base, investigations: true, inference: true })))).toContain('Inference');
  });
});
