import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as React from 'react';
import { describe, expect, it, vi } from 'vitest';
import type * as S from '@/api/schemas';
import { InvalidationBatcher } from '@/live/live-provider';
import { classificationRank, credentialUrls, destinations, looksExternal, plaintextSecrets } from './create-resource';
import { credentialSentence } from './provider-test';
import { conflictSummary } from './findings/actions';
import { isSynthetic } from './findings/synthetic';
import { buildLookup } from './packs/display';
import { buildLinks, buildLinkUrl } from './external-links';
import { fieldKind, initialValue, isSecretPointer, JsonDraft, matchAlternative, prepareSchema, SchemaForm, toDefinition, validateForm, type Alternative, type JsonSchema, type UnionVariant } from './schema-form';
import outputTypes from './__fixtures__/output-types.json';
import sourceTypes from './__fixtures__/source-types.json';

const schema: JsonSchema = {
  type: 'object',
  required: ['id', 'type', 'url', 'token'],
  properties: {
    id: { type: 'string', pattern: '^[a-z]+$' },
    type: { const: 'webhook' },
    url: { type: 'string', format: 'uri' },
    token: { type: '<redacted>' },
    level: { type: 'string', enum: ['low', 'high'] },
    retries: { type: 'integer', minimum: 0, maximum: 5 },
    enabled: { type: 'boolean', default: true },
    tags: { type: 'array', items: { type: 'string' } },
    tls: { type: 'object', properties: { verify: { type: 'boolean' } } },
    auth: { oneOf: [{ type: 'string' }, { type: 'object' }] },
    headers: { type: 'object', additionalProperties: { type: 'string' } },
  },
};

describe('schema form', () => {
  it('maps schema constructs to fields and falls back to JSON for what it cannot render', () => {
    const p = schema.properties!;
    expect(fieldKind(p.type, false)).toBe('const');
    expect(fieldKind(p.token, true)).toBe('secret');
    expect(fieldKind(p.token, false)).toBe('json');
    expect(fieldKind(p.level, false)).toBe('enum');
    expect(fieldKind(p.retries, false)).toBe('integer');
    expect(fieldKind(p.enabled, false)).toBe('boolean');
    expect(fieldKind(p.tags, false)).toBe('string-list');
    expect(fieldKind(p.tls, false)).toBe('object');
    expect(fieldKind(p.auth, false)).toBe('json');
    // A string map (additionalProperties) is now a key/value editor rather than raw JSON.
    expect(fieldKind(p.headers, false)).toBe('map');
    expect(initialValue(schema)).toEqual({ type: 'webhook', enabled: true, tls: {} });
  });

  it('validates required fields, secret references, numbers, formats and JSON drafts', () => {
    const errs = validateForm(schema, { id: 'BAD', type: 'webhook', url: 'not a url', token: 'hunter2', retries: 9, auth: new JsonDraft('{', 'Unexpected end') }, ['/token']);
    expect(errs['/id']).toMatch(/format/);
    expect(errs['/url']).toMatch(/URL/);
    expect(errs['/token']).toMatch(/secret:\/\//);
    expect(errs['/retries']).toMatch(/At most 5/);
    expect(errs['/auth']).toMatch(/Not valid JSON/);
    expect(validateForm(schema, { id: 'ok', type: 'webhook', url: 'https://x.example', token: 'secret://vault/x' }, ['/token'])).toEqual({});
    expect(toDefinition({ id: 'ok', empty: '', nested: { a: 1, b: '' }, draft: new JsonDraft('{', 'x') })).toEqual({ id: 'ok', nested: { a: 1 } });
  });

  it('renders accessible fields with secret guidance and a JSON fallback', async () => {
    function Harness() {
      const [v, setV] = React.useState<Record<string, unknown>>(initialValue(schema));
      return <SchemaForm schema={schema} value={v} onChange={setV} secretFields={['/token']} errors={{ '/token': 'Enter a secret reference' }} idPrefix="t" />;
    }
    render(<Harness />);
    const token = screen.getByLabelText(/Token/);
    expect(token).toHaveAttribute('aria-invalid', 'true');
    expect(token).toHaveAccessibleDescription(/secret:\/\/vault\/path.*Enter a secret reference/);
    expect(screen.getByLabelText(/Auth/)).toHaveAccessibleDescription(/edit its value as JSON/);
    await userEvent.type(screen.getByLabelText(/Retries/), '3');
    expect(screen.getByLabelText(/Retries/)).toHaveValue(3);
  });
});

describe('output safety', () => {
  it('flags destinations that are not private or internal', () => {
    expect(looksExternal('https://hooks.slack.com/services/x')).toBe(true);
    expect(looksExternal('https://soc.example.internal/hook')).toBe(false);
    expect(looksExternal('10.1.2.3:4317')).toBe(false);
    expect(looksExternal('http://127.0.0.1:8080')).toBe(false);
    expect(looksExternal('https://203.0.113.9/x')).toBe(true);
    expect(destinations({ url: 'https://a.example', signing_key: 'secret://x', nested: { endpoint: 'b:4317' } })).toEqual(['https://a.example', 'b:4317']);
    expect(classificationRank('confidential')).toBeGreaterThan(classificationRank('internal'));
    expect(plaintextSecrets({ signing_key: 'hunter2', token: 'secret://ok', password: '[redacted]' })).toEqual(['signing_key']);
  });
});

describe('live invalidation batching', () => {
  it('coalesces a burst of events into one flush with de-duplicated keys', () => {
    vi.useFakeTimers();
    const flush = vi.fn();
    const b = new InvalidationBatcher(flush, 250, 1500);
    for (let i = 0; i < 50; i++) b.add([['findings', 'list'], ['overview'], ['findings', 'detail', `f${String(i % 5)}`]]);
    expect(flush).not.toHaveBeenCalled();
    vi.advanceTimersByTime(300);
    expect(flush).toHaveBeenCalledTimes(1);
    const keys = flush.mock.calls[0]![0] as unknown[][];
    expect(keys).toHaveLength(7);
    for (let t = 0; t < 2000; t += 100) {
      b.add([['overview']]);
      vi.advanceTimersByTime(100);
    }
    expect(flush.mock.calls.length).toBeGreaterThanOrEqual(2);
    vi.useRealTimers();
  });

  it('drops keys covered by a collected prefix', () => {
    vi.useFakeTimers();
    const flush = vi.fn();
    const b = new InvalidationBatcher(flush);
    b.add([['findings', 'detail', 'x'], ['findings']]);
    vi.advanceTimersByTime(300);
    expect(flush).toHaveBeenCalledWith([['findings']]);
    vi.useRealTimers();
  });
});

describe('conflict summary', () => {
  it('says who changed what since the operator opened the finding', () => {
    expect(
      conflictSummary([
        { revision: 4, revised_at: 't', change: 'updated', actor: 'engine', fields: ['evidence_refs'], evidence_added: 2 },
        { revision: 5, revised_at: 't', change: 'updated', actor: 'engine', fields: ['evidence_refs'], evidence_added: 1 },
      ]),
    ).toBe('Updated by the engine since you opened it: 3 new evidence items.');
    expect(conflictSummary([{ revision: 2, revised_at: 't', change: 'status_changed', actor: 'operator', fields: [] }])).toBe('Changed by an operator since you opened it: 1 status change.');
  });
});

describe('synthetic findings', () => {
  it('are recognised by the API flag only, never by title or pack', () => {
    expect(isSynthetic({ synthetic: true })).toBe(true);
    expect(isSynthetic({ synthetic: false })).toBe(false);
    expect(isSynthetic({ synthetic: null })).toBe(false);
    const lookalike = { finding_id: 's', type: 'sfd.synthetic_test', pack_id: 'sfd-test', title: '[SYNTHETIC TEST] x' } as unknown as S.Finding;
    expect(isSynthetic(lookalike)).toBe(false);
  });
});

describe('pack display metadata', () => {
  it('uses the typed shape, falls back to generic labels, and ignores what it does not understand', () => {
    const l = buildLookup([
      { id: 'a', display: { label: 'Network security', entity_types: { host: 'Host' }, summary_metrics: [{ id: 'x', label: 'X', finding_type: 't.x' }], filterable_fields: ['destination'], charts: [{ type: 'time_series', title: 'Bytes' }] } },
      { id: 'b', display: { label: 42 } },
      { id: 'c', display: null },
    ]);
    expect(l.packLabel('a')).toBe('Network security');
    expect(l.packLabel('b')).toBe('b');
    expect(l.packLabel('c')).toBe('c');
    expect(l.entityTypeLabel('host')).toBe('Host');
    expect(l.entityTypeLabel('inference_node')).toBe('Inference node');
    expect(l.findingTypeLabel('t.x')).toBe('X');
    expect(l.filterableFields('a')).toEqual(['destination']);
    expect(l.packLabel('sfd-test')).toBe('SFD self-test');
  });
});

describe('external tool links', () => {
  const ctx = { entity_type: 'host', entity_id: 'evil/../x?y=1&z=<script>', source_id: 'zeek', from: '2026-12-12T06:00:00Z', to: '2026-12-12T07:00:00Z' };
  it('percent-encodes every value, never interpolating raw', () => {
    const u = buildLinkUrl('https://kibana.example/app?q=host:{entity_id}&from={from}&s={source_id}', ctx)!;
    expect(u).toBe('https://kibana.example/app?q=host:evil%2F..%2Fx%3Fy%3D1%26z%3D%3Cscript%3E&from=2026-12-12T06%3A00%3A00.000Z&s=zeek');
    expect(buildLinkUrl('https://grafana.example/d?from={from_ms}&to={to_ms}', ctx)).toBe('https://grafana.example/d?from=1797055200000&to=1797058800000');
  });
  it('never builds non-https links, credentials, host placeholders or unfilled placeholders', () => {
    expect(buildLinkUrl('http://grafana.example/d?h={entity_id}', ctx)).toBeNull();
    expect(buildLinkUrl('http://127.0.0.1:16686/search?service={source_id}', ctx)).toBe('http://127.0.0.1:16686/search?service=zeek');
    expect(buildLinkUrl('http://localhost:3000/x', ctx)).toBe('http://localhost:3000/x');
    expect(buildLinkUrl('javascript:alert({entity_id})', ctx)).toBeNull();
    expect(buildLinkUrl('https://user:pw@grafana.example/d', ctx)).toBeNull();
    expect(buildLinkUrl('https://{entity_id}.example/d', ctx)).toBeNull();
    expect(buildLinkUrl('https://grafana.example/d?t={trace_id}', ctx)).toBeNull();
    expect(buildLinkUrl('https://grafana.example/d?h={entity_id}', { source_id: 'zeek' })).toBeNull();
    expect(buildLinks([{ purpose: 'logs', label: 'Logs', url_template: 'https://logs.example/?h={entity_id}' }], ctx)[0]?.host).toBe('logs.example');
  });
});

describe('security review follow-ups', () => {
  it('finds URLs that carry credentials, anywhere in a definition', () => {
    expect(credentialUrls({ url: 'https://user:pw@hooks.example/x', nested: [{ brokers: 'kafka://a@b:9092' }], ok: 'https://hooks.example/x', ref: 'secret://vault/x' })).toEqual(['url', 'nested[0].brokers']);
    expect(credentialUrls({ email: 'ops@example.com', note: 'mail me at a@b' })).toEqual([]);
  });
  it('says what a provider test did with the stored credential', () => {
    expect(credentialSentence({ use: 'withheld', reason: 'the endpoint differs from the saved one' })).toBe('Tested without the stored credential because the endpoint differs from the saved one.');
    expect(credentialSentence({ use: 'active_binding' })).toMatch(/saved endpoint/);
    expect(credentialSentence({ use: 'confirmed' })).toMatch(/as you confirmed/);
    expect(credentialSentence({ use: 'not_configured' })).toMatch(/no stored credential/);
  });
});

describe('schema-driven output forms (the schemas the runtimes publish)', () => {
  const types = (outputTypes as { items: { type: string; schema: unknown; secret_fields: string[] }[] }).items;
  it('renders every field of every published output type with a real control (no raw JSON)', () => {
    expect(types.length).toBeGreaterThanOrEqual(10);
    for (const t of types) {
      const schema = prepareSchema(t.schema);
      const props = Object.entries(schema.properties ?? {});
      expect(props.length, t.type).toBeGreaterThan(0);
      for (const [k, s] of props) {
        const kind = fieldKind(s, isSecretPointer(`/${k}`, t.secret_fields, s));
        expect(kind, `${t.type}.${k}`).not.toBe('json');
      }
    }
  });
  it('finds every secret field, never as a plain text input', () => {
    for (const t of types) {
      const schema = prepareSchema(t.schema);
      for (const ptr of t.secret_fields) {
        const parts = ptr.split('/').slice(1);
        const top = schema.properties?.[parts[0]!];
        expect(top, `${t.type} ${ptr}`).toBeTruthy();
        if (parts.length === 1) expect(fieldKind(top, isSecretPointer(ptr, t.secret_fields, top)), `${t.type} ${ptr}`).toBe('secret');
        else expect(isSecretPointer(ptr.replace('*', 'x'), t.secret_fields), `${t.type} ${ptr}`).toBe(true);
      }
    }
  });
  it('turns auth into a variant picker, maps into a key/value editor and titled consts into labelled choices', () => {
    const by = (t: string) => prepareSchema(types.find((x) => x.type === t)!.schema);
    const es = by('elasticsearch');
    expect(fieldKind(es.properties!.auth, false)).toBe('union');
    expect((es.properties!.auth!['x-union'] as UnionVariant[]).map((v) => v.value)).toEqual(['api_key', 'basic']);
    const sn = by('servicenow');
    expect(fieldKind(sn.properties!.fields, false)).toBe('map');
    const redaction = by('pagerduty').properties!.redaction!;
    expect(redaction.default).toEqual({ max_classification: 'public', on_exceed: 'omit' });
    expect(redaction.properties!.on_exceed!.enum).toEqual(['omit', 'mark', 'block']);
    // A union value is validated against its chosen variant: the secret must be a reference.
    const errs = validateForm(es, { id: 'x', type: 'elasticsearch', endpoint: 'https://es.example:9200', index: 'sfd', auth: { type: 'basic', username: 'u', password: 'plaintext' } }, types.find((x) => x.type === 'elasticsearch')!.secret_fields);
    expect(errs['/auth/password']).toMatch(/secret reference/);
  });
});

describe('source mapping presets (the schemas the daemon publishes)', () => {
  const types = (sourceTypes as { items: { type: string; schema: unknown }[] }).items;
  const PRESETS = ['zeek', 'suricata', 'cef', 'leef', 'cloudtrail', 'kubernetes_audit', 'windows_event', 'osquery', 'falco'];
  it('offers "a mapping or a preset" as alternatives, the preset one listing the nine presets', () => {
    const http = prepareSchema(types.find((t) => t.type === 'http')!.schema);
    const mapping = http.properties!.mapping!;
    expect(fieldKind(mapping, false)).toBe('alternatives');
    const alts = mapping['x-alternatives'] as Alternative[];
    const preset = alts.find((a) => a.required.includes('preset'))!;
    expect(preset.title).toBe('Preset');
    expect(preset.schema.properties!.preset!.enum).toEqual(PRESETS);
    expect(matchAlternative(alts, { preset: 'zeek' })).toBe(preset);
  });
});

