import { describe, expect, it } from 'vitest';
import { approvalText, idempotencyText } from './inference';
import { costText, usageCost } from '@/features/investigations/cost';
import { groupDetails, groupProblems } from '@/features/health-problems';
import { draftToRule, emptyDraft, ruleShape, ruleText, validateDraft } from './settings/egress';

const bucket = (estimated_cost: number | null | undefined, priced_calls: number, unpriced_calls: number | null) => ({ estimated_cost, priced_calls, unpriced_calls, attempts: priced_calls + (unpriced_calls ?? 0) });

describe('usage cost', () => {
  it('null is not priced, 0 is priced at zero, and mixed buckets say both', () => {
    expect(costText(usageCost([bucket(null, 0, 7)]))).toBe('not priced (7 calls)');
    expect(costText(usageCost([bucket(0, 3, 0)]))).toBe('≈ $0.00 (estimate)');
    expect(costText(usageCost([bucket(60_000, 4, 3)]))).toBe('≈ $0.06 estimated, plus 3 calls not priced');
    expect(costText(usageCost([bucket(60_000, 4, 0), bucket(null, 0, 1)]))).toBe('≈ $0.06 estimated, plus 1 call not priced');
    expect(usageCost([bucket(undefined, 0, null)]).cost).toBeNull();
  });
});

describe('runtime problems', () => {
  it('groups known families and keeps every unknown problem under Other', () => {
    const g = groupProblems(['store: writer held for 12 s', 'something entirely new', 'pack x: required event kind y is not arriving', '4 source(s) idle beyond their idle timeout']);
    expect(g.map((x) => [x.id, x.items.length])).toEqual([
      ['store', 1],
      ['pack', 1],
      ['source', 1],
      ['other', 1],
    ]);
    expect(g.flatMap((x) => x.items)).toHaveLength(4);
  });
});

describe('typed health problems', () => {
  it('groups by kind prefix, unknown prefixes under Other, most severe first', () => {
    const g = groupDetails([
      { kind: 'store.wal_size', severity: 'warning', message: 'WAL is 700 MB', subject: null, since: null },
      { kind: 'output.not_approved', severity: 'critical', message: 'not allowed', subject: 'soc-webhook', since: null },
      { kind: 'quantum.flux', severity: 'info', message: 'odd', subject: null, since: null },
      { kind: 'store.writer_held', severity: 'critical', message: 'held 12 s', subject: null, since: '2026-12-12T06:00:00Z' },
      { kind: 'other', severity: 'warning', message: 'other', subject: null, since: null },
    ]);
    expect(g.map((x) => [x.id, x.items.length])).toEqual([
      ['store', 2],
      ['output', 1],
      ['other', 2],
    ]);
    expect(g[0]!.items[0]!.kind).toBe('store.writer_held');
  });
});

describe('egress allow rule form', () => {
  const daemon = {
    $defs: { AddressClass: { oneOf: [{ const: 'loopback', type: 'string' }, { const: 'private', type: 'string', description: 'RFC 1918' }, { const: 'public', type: 'string' }] } },
    required: ['class'],
    properties: {
      host: { title: 'Host', description: 'A DNS name or an IP address.' },
      cidr: { title: 'Address range' },
      class: { $ref: '#/$defs/AddressClass', title: 'Address class' },
      ports: { title: 'Ports', items: { minimum: 1, maximum: 65535 } },
      transports: { title: 'Transports', items: { pattern: '^[a-z][a-z0-9-]{0,31}$' } },
      allow_plaintext: { title: 'Allow unencrypted connections', type: 'boolean' },
    },
  };
  const fake = { properties: { host: { description: 'Host name, IP address or CIDR.' }, ports: { items: { minimum: 1, maximum: 65535 } }, transports: { default: ['http'], items: { enum: ['http', 'tcp', 'udp', 'tls'] } } } };

  it('reads fields, classes and transports from either schema shape', () => {
    const d = ruleShape(daemon);
    expect(d.understood).toBe(true);
    expect(d.cls?.options.map((o) => o.value)).toEqual(['loopback', 'private', 'public']);
    expect(d.transports?.options).toEqual([]);
    expect(d.plaintext?.title).toBe('Allow unencrypted connections');
    const f = ruleShape(fake);
    expect(f.transports?.options).toEqual(['http', 'tcp', 'udp', 'tls']);
    expect(f.cls).toBeNull();
    expect(ruleShape({}).understood).toBe(false);
  });

  it('validates host or range, ports for non-HTTP transports and transport names', () => {
    const d = ruleShape(daemon);
    const base = emptyDraft(d);
    expect(validateDraft(d, { ...base, host: '', cidr: '' }).host).toMatch(/host or an address range/);
    expect(validateDraft(d, { ...base, host: 'a', cidr: '10.0.0.0/8' }).host).toMatch(/either/);
    expect(validateDraft(d, { ...base, host: 'kafka-1.internal', transportsText: 'kafka' }).ports).toBe('Ports are required for kafka.');
    expect(validateDraft(d, { ...base, host: 'kafka-1.internal', transportsText: 'Kafka!' }).transports).toMatch(/lower-case/);
    expect(validateDraft(d, { ...base, cidr: '10.20.0.0/16', cls: 'private' })).toEqual({});
    expect(draftToRule(d, { ...base, host: ' kafka-1.internal ', cls: 'private', ports: '9093, 9092, 9093', transportsText: 'kafka', plaintext: true })).toEqual({
      host: 'kafka-1.internal',
      class: 'private',
      ports: [9092, 9093],
      transports: ['kafka'],
      allow_plaintext: true,
    });
    expect(ruleText({ host: 'kafka-1.internal', class: 'private', ports: [9093], transports: ['kafka'] })).toBe('kafka-1.internal over kafka on port 9093, approved as private');
    expect(ruleText({ cidr: '10.0.0.0/8', class: 'private' })).toBe('the range 10.0.0.0/8 over http on the default web ports, approved as private');
  });
});

describe('inference wording', () => {
  it('states approval rules in words, never raw JSON', () => {
    expect(approvalText({ packs: ['compute-infrastructure'] }, (id) => (id === 'compute-infrastructure' ? 'Compute infrastructure' : id))).toBe(
      'Approval required for: Compute infrastructure pack.',
    );
    expect(approvalText({ hosted: true, data_classes: ['confidential'], cost_above_usd: 2, max_wait: '24h' })).toBe(
      'Approval required for: hosted routes; data classified confidential; an estimated cost above $2.00. A request waits up to 24h for a decision.',
    );
    expect(approvalText({})).toBe('No approval rules: escalations are decided by policy alone.');
    expect(approvalText({ new_rule: 1 })).toContain('Other rules: New rule.');
  });
  it('explains idempotency for retries and cancellation', () => {
    expect(idempotencyText('honoured')).toMatch(/cancelled call keeps running on the model server until it reaches its output cap/);
    expect(idempotencyText('correlation-only')).toMatch(/retry may run the call again/);
  });
});
