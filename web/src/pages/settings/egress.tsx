/** Egress policy (`GET`/`PUT /v1/egress`): the network mode and the allowlist of destinations SFD itself may connect to. */
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CircleAlert, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { toast } from '@/app/toast';
import { useDocumentTitle } from '@/app/title';
import { DataRegion } from '@/components/data-region';
import { NotAvailable, PageHeader } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox, Input, Label, Select, Textarea } from '@/components/ui/input';
import { DiffList, ValidationSummary } from '@/features/config-change';
import { humanize } from '@/lib/text';

type JsonSchema = {
  $defs?: Record<string, JsonSchema>;
  $ref?: string;
  type?: string | string[];
  title?: string;
  description?: string;
  enum?: string[];
  const?: string;
  oneOf?: JsonSchema[];
  properties?: Record<string, JsonSchema>;
  required?: string[];
  items?: JsonSchema;
  minimum?: number;
  maximum?: number;
  pattern?: string;
  default?: unknown;
  if?: { properties?: { transports?: { contains?: { enum?: string[] } } } };
  then?: { required?: string[] };
};

function resolve(root: JsonSchema, s: JsonSchema | undefined): JsonSchema {
  if (!s) return {};
  if (s.$ref?.startsWith('#/$defs/')) return root.$defs?.[s.$ref.slice('#/$defs/'.length)] ?? {};
  return s;
}

function choices(s: JsonSchema): { value: string; help: string }[] {
  if (s.enum) return s.enum.map((v) => ({ value: v, help: '' }));
  if (s.oneOf?.every((x) => typeof x.const === 'string')) return s.oneOf.map((x) => ({ value: x.const!, help: x.description ?? '' }));
  return [];
}

/** What the runtime's rule schema offers; only the fields it declares are shown. */
export function ruleShape(raw: unknown) {
  const root = (raw ?? {}) as JsonSchema;
  const p = root.properties ?? {};
  const field = (k: string) => (p[k] ? { title: p[k].title ?? humanize(k), help: p[k].description ?? '' } : null);
  const transports = resolve(root, p.transports?.items);
  const cls = resolve(root, p.class);
  const portItems = p.ports?.items ?? {};
  return {
    understood: Boolean(p.host || p.cidr),
    host: field('host'),
    cidr: field('cidr'),
    cls: p.class ? { ...field('class')!, options: choices(cls), required: (root.required ?? []).includes('class') } : null,
    ports: p.ports ? { ...field('ports')!, min: portItems.minimum ?? 1, max: portItems.maximum ?? 65535 } : null,
    transports: p.transports ? { ...field('transports')!, options: transports.enum ?? [], pattern: transports.pattern ? new RegExp(transports.pattern) : null } : null,
    plaintext: p.allow_plaintext ? field('allow_plaintext') : null,
    defaultTransports: Array.isArray(p.transports?.default) ? (p.transports.default as string[]) : ['http'],
  };
}
export type RuleShape = ReturnType<typeof ruleShape>;

export type RuleDraft = { host: string; cidr: string; cls: string; ports: string; transports: string[]; transportsText: string; plaintext: boolean };

export function emptyDraft(shape: RuleShape): RuleDraft {
  return { host: '', cidr: '', cls: shape.cls?.options[0]?.value ?? '', ports: '', transports: shape.transports?.options.length ? shape.defaultTransports : [], transportsText: '', plaintext: false };
}

function draftTransports(shape: RuleShape, d: RuleDraft): string[] {
  if (!shape.transports) return [];
  return shape.transports.options.length
    ? d.transports
    : d.transportsText
        .split(/[\s,]+/)
        .map((x) => x.trim())
        .filter(Boolean);
}

function draftPorts(d: RuleDraft): number[] {
  return d.ports
    .split(/[\s,]+/)
    .filter(Boolean)
    .map(Number);
}

export function validateDraft(shape: RuleShape, d: RuleDraft): Record<string, string> {
  const e: Record<string, string> = {};
  const host = d.host.trim();
  const cidr = d.cidr.trim();
  if (shape.cidr) {
    if (!host && !cidr) e.host = 'Give a host or an address range.';
    if (host && cidr) e.host = 'Give either a host or an address range, not both.';
  } else if (!host) e.host = 'Enter a host name or IP address.';
  if (host && /[\s/]/.test(host) && !shape.cidr) {
    if (!/^[\d.:a-f]+\/\d{1,3}$/i.test(host)) e.host = 'One host name or address, without spaces or a path.';
  } else if (host && /[\s/]/.test(host)) e.host = 'One host name or address, without spaces or a path (use the address range for CIDRs).';
  if (cidr && !/^[\d.:a-f]+\/\d{1,3}$/i.test(cidr)) e.cidr = 'An address range such as 10.20.0.0/16.';
  if (shape.cls?.required && !d.cls) e.cls = 'Choose the address class.';
  const transports = draftTransports(shape, d);
  if (shape.transports?.pattern && transports.some((t) => !shape.transports!.pattern!.test(t))) e.transports = 'Transports are short lower-case names such as http, kafka, nats or syslog-tls.';
  const ports = draftPorts(d);
  if (shape.ports && ports.some((x) => !Number.isInteger(x) || x < shape.ports!.min || x > shape.ports!.max)) e.ports = `Ports are whole numbers from ${String(shape.ports.min)} to ${String(shape.ports.max)}.`;
  const nonHttp = transports.filter((t) => t !== 'http');
  if (nonHttp.length && ports.length === 0) e.ports = `Ports are required for ${nonHttp.join(', ')}.`;
  return e;
}

export function draftToRule(shape: RuleShape, d: RuleDraft): Record<string, unknown> {
  const transports = draftTransports(shape, d);
  const ports = [...new Set(draftPorts(d))].sort((a, b) => a - b);
  return {
    ...(d.host.trim() ? { host: d.host.trim() } : {}),
    ...(shape.cidr && d.cidr.trim() ? { cidr: d.cidr.trim() } : {}),
    ...(shape.cls && d.cls ? { class: d.cls } : {}),
    ...(ports.length ? { ports } : {}),
    ...(shape.transports && transports.length && !(transports.length === 1 && transports[0] === 'http' && !shape.transports.options.length) ? { transports } : {}),
    ...(shape.plaintext && d.plaintext ? { allow_plaintext: true } : {}),
  };
}

/** One rule in words. */
export function ruleText(r: Record<string, unknown>): string {
  const where = typeof r.host === 'string' && r.host ? r.host : typeof r.cidr === 'string' && r.cidr ? `the range ${r.cidr}` : 'an unnamed destination';
  const transports = Array.isArray(r.transports) && r.transports.length ? (r.transports as unknown[]).map(String).join(', ') : 'http';
  const ports = Array.isArray(r.ports) && r.ports.length ? `port${r.ports.length === 1 ? '' : 's'} ${(r.ports as unknown[]).map(String).join(', ')}` : 'the default web ports';
  const cls = typeof r.class === 'string' ? `, approved as ${r.class}` : '';
  const plain = r.allow_plaintext === true ? '; unencrypted connections allowed' : '';
  return `${where} over ${transports} on ${ports}${cls}${plain}`;
}

const WIDENING_WORDS: Record<string, string> = {
  network_mode_external: 'SFD may now connect to allowlisted public destinations (network mode external).',
  rule_added: 'A new destination becomes reachable.',
  transport_added: 'Another transport is allowed to a destination.',
  port_added: 'More ports are allowed to a destination.',
  cidr_widened: 'An address range now covers more addresses.',
  class_changed: 'A destination is approved for a different address class.',
  plaintext_enabled: 'Unencrypted connections to a destination are allowed.',
};

export function EgressPage() {
  useDocumentTitle('Egress policy');
  const access = useAccess();
  const can = access.can('administer_configuration');
  const types = useQuery({
    queryKey: ['egress', 'types'],
    queryFn: ({ signal }) => call(api.GET('/v1/egress/types', { signal }), S.ConfigTypeList),
    staleTime: 10 * 60_000,
    enabled: can,
  });
  const policy = useQuery({
    queryKey: ['egress', 'policy'],
    queryFn: ({ signal }) => call(api.GET('/v1/egress', { signal }), S.EgressPolicy),
    enabled: can,
  });
  if (!can) {
    return (
      <>
        <PageHeader title="Egress policy" />
        <NotAvailable what="The egress policy">You cannot administer configuration on this server.</NotAvailable>
      </>
    );
  }
  return (
    <>
      <PageHeader
        title="Egress policy"
        description="Where SFD itself may connect: sources it pulls from, outputs, model providers. Every new or broader rule lets data leave by another path."
      />
      <DataRegion query={policy} label="Egress policy">
        {(p) => (
          <DataRegion query={types} label="Egress rule schema" hideFreshness>
            {(t) => {
              const rule = t.items.find((x) => x.type === 'allow_rule');
              return <EgressEditor key={String(p.revision)} policy={p} schema={rule?.schema} onReload={() => void policy.refetch()} />;
            }}
          </DataRegion>
        )}
      </DataRegion>
    </>
  );
}

type Review = { result: S.EgressWriteResult; proposal: string };

function EgressEditor({ policy, schema, onReload }: { policy: S.EgressPolicy; schema: unknown; onReload: () => void }) {
  const client = useQueryClient();
  const shape = React.useMemo(() => ruleShape(schema), [schema]);
  const [mode, setMode] = React.useState(policy.network_mode);
  const [rules, setRules] = React.useState<Record<string, unknown>[]>(policy.allow);
  const [draft, setDraft] = React.useState<RuleDraft>(() => emptyDraft(shape));
  const [draftErrors, setDraftErrors] = React.useState<Record<string, string>>({});
  const [adding, setAdding] = React.useState(false);
  const [review, setReview] = React.useState<Review | null>(null);
  const [confirmWiden, setConfirmWiden] = React.useState(false);
  const [confirmExternal, setConfirmExternal] = React.useState(false);
  const [comment, setComment] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<{ text: string; conflict?: boolean } | null>(null);
  const [fieldErrors, setFieldErrors] = React.useState<{ path: string; message: string }[]>([]);
  const applyKey = React.useRef(newIdempotencyKey());

  const proposal = JSON.stringify({ mode, rules });
  const changed = mode !== policy.network_mode || JSON.stringify(rules) !== JSON.stringify(policy.allow);
  const stale = review !== null && review.proposal !== proposal;
  const widening = review?.result.egress_widening ?? [];
  const external = widening.some((w) => w.kind === 'network_mode_external');
  const confirmed = (widening.length === 0 || confirmWiden) && (!external || confirmExternal);

  const send = async (dryRun: boolean) => {
    setBusy(true);
    setError(null);
    setFieldErrors([]);
    try {
      const r = await call(
        api.PUT('/v1/egress', {
          params: { header: { 'Idempotency-Key': dryRun ? newIdempotencyKey() : applyKey.current } },
          body: {
            base_revision: policy.revision ?? null,
            network_mode: mode,
            allow: rules as Record<string, never>[],
            dry_run: dryRun,
            ...(comment.trim() ? { comment: comment.trim() } : {}),
            ...(!dryRun && widening.length ? { confirm_egress_widening: true } : {}),
          },
        }),
        S.EgressWriteResult,
      );
      if (dryRun) {
        setReview({ result: r, proposal });
        setConfirmWiden(false);
        setConfirmExternal(false);
        applyKey.current = newIdempotencyKey();
      } else {
        toast({ tone: 'ok', title: 'Egress policy applied', detail: r.applied ? `Configuration revision ${String(r.applied.revision)}.` : undefined });
        void client.invalidateQueries({ queryKey: ['egress'] });
        void client.invalidateQueries({ queryKey: ['config'] });
        void client.invalidateQueries({ queryKey: ['health'] });
        setReview(null);
      }
    } catch (e) {
      if (e instanceof ApiError && e.code === 'egress_confirmation_required') {
        setError({ text: 'The server requires an explicit confirmation of the egress widening. Review the change again and confirm it.' });
        setReview(null);
      } else if (e instanceof ApiError && e.code === 'config_conflict') {
        setError({ text: 'The configuration changed since you loaded this page. Reload the current policy and review your change again; nothing was applied.', conflict: true });
        setReview(null);
      } else if (e instanceof ApiError && e.fields.length) {
        setFieldErrors(e.fields.map((f) => ({ path: f.field, message: f.message })));
        setError({ text: 'The server rejected the change; the problems are shown on the rules below.' });
      } else {
        const d = describeError(e);
        setError({ text: `${d.message} ${d.detail ?? ''}` });
      }
    } finally {
      setBusy(false);
    }
  };

  const errorsFor = (prefix: string) => fieldErrors.filter((f) => f.path.replace(/^\//, '').startsWith(prefix));
  const addRule = () => {
    const e = validateDraft(shape, draft);
    setDraftErrors(e);
    if (Object.keys(e).length) return;
    setRules((rs) => [...rs, draftToRule(shape, draft)]);
    setDraft(emptyDraft(shape));
    setAdding(false);
  };

  return (
    <div className="space-y-4" data-testid="egress-editor">
      <Card>
        <CardHeader>
          <CardTitle>Network mode</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          <div className="flex flex-col gap-1">
            <Label htmlFor="eg-mode">Mode</Label>
            <Select id="eg-mode" value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="local-only">Local only: no public destinations, even if allowlisted</option>
              <option value="external">External: allowlisted public destinations are reachable</option>
              {!['local-only', 'external'].includes(policy.network_mode) ? <option value={policy.network_mode}>{policy.network_mode}</option> : null}
            </Select>
          </div>
          {errorsFor('network_mode').map((f, i) => (
            <p key={i} className="text-xs text-danger-fg">
              {f.message}
            </p>
          ))}
          {mode === 'external' && policy.network_mode !== 'external' ? (
            <p className="text-sm font-semibold text-danger-fg">Switching to external is the most consequential setting in SFD: review it with care.</p>
          ) : null}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Allowlist ({rules.length})</CardTitle>
          {shape.understood ? (
            <Button size="sm" variant="outline" onClick={() => setAdding(true)}>
              <Plus aria-hidden="true" /> Add a rule
            </Button>
          ) : null}
        </CardHeader>
        <CardContent className="space-y-2">
          {rules.length === 0 ? <p className="text-sm text-fg-muted">No rules: SFD connects nowhere beyond loopback defaults.</p> : null}
          <ol className="space-y-1.5" data-testid="egress-rules">
            {rules.map((r, i) => (
              <li key={i} className="flex flex-wrap items-start justify-between gap-2 rounded border border-border px-2 py-1.5 text-sm" data-rule={i}>
                <span>
                  <SafeText value={ruleText(r)} max={400} />
                  {errorsFor(`allow/${String(i)}`).map((f, j) => (
                    <span key={j} className="block text-xs text-danger-fg">
                      {f.path}: {f.message}
                    </span>
                  ))}
                </span>
                <Button size="sm" variant="ghost" onClick={() => setRules((rs) => rs.filter((_, j) => j !== i))} aria-label={`Remove the rule for ${ruleText(r)}`}>
                  <Trash2 aria-hidden="true" /> Remove
                </Button>
              </li>
            ))}
          </ol>
          {adding ? <RuleForm shape={shape} draft={draft} setDraft={setDraft} errors={draftErrors} onAdd={addRule} onCancel={() => setAdding(false)} /> : null}
          {!shape.understood ? <p className="text-sm text-warn-fg">The rule schema has a shape this dashboard does not understand; rules can be removed but not added here.</p> : null}
        </CardContent>
      </Card>

      {error ? (
        <Alert tone="danger" role="alert" data-testid="egress-error">
          <CircleAlert aria-hidden="true" />
          <span className="flex flex-wrap items-center gap-2">
            {error.text}
            {error.conflict ? (
              <Button size="sm" variant="outline" onClick={onReload}>
                Reload the current policy
              </Button>
            ) : null}
          </span>
        </Alert>
      ) : null}

      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" onClick={() => void send(true)} disabled={busy || !changed}>
          Review the change (dry run)
        </Button>
        {!changed ? <span className="text-xs text-fg-muted">No change yet.</span> : null}
      </div>
      {stale ? <p className="text-xs text-warn-fg">The policy changed since it was reviewed. Review it again before applying.</p> : null}

      {review && !stale ? (
        <Card data-testid="egress-review">
          <CardHeader>
            <CardTitle>Review</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <ValidationSummary report={review.result.report} showChanges={false} />
            <section aria-label="What changes">
              <h3 className="mb-1 text-sm font-semibold">What changes</h3>
              <DiffList changes={review.result.changes} />
            </section>
            {review.result.no_longer_allowed.length ? (
              <Alert tone="danger" data-testid="egress-blocked">
                <ShieldAlert aria-hidden="true" />
                <div>
                  <p className="font-semibold">
                    {review.result.no_longer_allowed.length} configured destination{review.result.no_longer_allowed.length === 1 ? '' : 's'} would be cut off and fail once applied:
                  </p>
                  <ul className="mt-1 list-disc pl-4 text-sm">
                    {review.result.no_longer_allowed.map((b, i) => (
                      <li key={i} data-component={b.component}>
                        {humanize(b.component)} <SafeText value={b.id} mono /> (<SafeText value={b.destination} mono />, {b.transport}): <SafeText value={b.reason} max={300} />
                        {b.component === 'inference_provider' ? (
                          <strong className="block">Every call to this inference provider will fail closed: analysis that uses it stops until the policy allows it again.</strong>
                        ) : b.component === 'output' ? (
                          <strong className="block">Deliveries to this output will be refused (dead-lettered).</strong>
                        ) : b.component === 'source' ? (
                          <strong className="block">This source will stop receiving data.</strong>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </div>
              </Alert>
            ) : null}
            {widening.length ? (
              <div className="rounded-md border-2 border-danger-border bg-danger-bg p-3 text-danger-fg" data-testid="egress-widening">
                <p className="flex items-center gap-2 font-semibold">
                  <ShieldAlert aria-hidden="true" className="size-5" /> This change widens egress
                </p>
                <ul className="mt-1 list-disc pl-5 text-sm">
                  {widening.map((w, i) => (
                    <li key={i} data-kind={w.kind}>
                      {WIDENING_WORDS[w.kind] ?? humanize(w.kind)} <SafeText value={w.description} max={400} />
                    </li>
                  ))}
                </ul>
                {external ? (
                  <label className="mt-2 flex items-start gap-2 text-sm font-semibold" data-testid="confirm-external">
                    <Checkbox checked={confirmExternal} onChange={(e) => setConfirmExternal(e.target.checked)} className="mt-0.5" />I understand that network mode external lets SFD connect to every allowlisted public destination on the
                    internet, and that data can leave the deployment through them.
                  </label>
                ) : null}
                <label className="mt-2 flex items-start gap-2 text-sm font-semibold" data-testid="confirm-widening">
                  <Checkbox checked={confirmWiden} onChange={(e) => setConfirmWiden(e.target.checked)} className="mt-0.5" />I confirm this egress widening.
                </label>
              </div>
            ) : (
              <p className="text-sm text-fg-muted">This change does not widen egress.</p>
            )}
            <div className="flex flex-col gap-1">
              <Label htmlFor="eg-comment">Change comment (optional)</Label>
              <Textarea id="eg-comment" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} />
            </div>
            <Button onClick={() => void send(false)} disabled={busy || !review.result.report.valid || !confirmed} variant={widening.length ? 'destructive' : 'default'}>
              {widening.length ? 'Confirm widening and apply' : 'Apply'}
            </Button>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

function RuleForm({
  shape,
  draft,
  setDraft,
  errors,
  onAdd,
  onCancel,
}: {
  shape: RuleShape;
  draft: RuleDraft;
  setDraft: (d: RuleDraft) => void;
  errors: Record<string, string>;
  onAdd: () => void;
  onCancel: () => void;
}) {
  const set = (patch: Partial<RuleDraft>) => setDraft({ ...draft, ...patch });
  const err = (k: string) => (errors[k] ? <p className="text-xs text-danger-fg">{errors[k]}</p> : null);
  return (
    <fieldset className="space-y-3 rounded-md border border-border p-3" data-testid="egress-form">
      <legend className="px-1 text-sm font-semibold">New rule</legend>
      {shape.host ? (
        <div className="flex flex-col gap-1">
          <Label htmlFor="eg-host">{shape.host.title}</Label>
          <Input id="eg-host" value={draft.host} maxLength={253} onChange={(e) => set({ host: e.target.value })} aria-describedby="eg-host-help" aria-invalid={Boolean(errors.host)} />
          <p id="eg-host-help" className="text-xs text-fg-subtle">
            {shape.host.help}
          </p>
          {err('host')}
        </div>
      ) : null}
      {shape.cidr ? (
        <div className="flex flex-col gap-1">
          <Label htmlFor="eg-cidr">{shape.cidr.title}</Label>
          <Input id="eg-cidr" value={draft.cidr} maxLength={64} onChange={(e) => set({ cidr: e.target.value })} aria-describedby="eg-cidr-help" aria-invalid={Boolean(errors.cidr)} />
          <p id="eg-cidr-help" className="text-xs text-fg-subtle">
            {shape.cidr.help}
          </p>
          {err('cidr')}
        </div>
      ) : null}
      {shape.cls ? (
        <div className="flex flex-col gap-1">
          <Label htmlFor="eg-class">{shape.cls.title}</Label>
          <Select id="eg-class" value={draft.cls} onChange={(e) => set({ cls: e.target.value })}>
            {shape.cls.options.map((o) => (
              <option key={o.value} value={o.value}>
                {o.value}
              </option>
            ))}
          </Select>
          <p className="text-xs text-fg-subtle">{shape.cls.options.find((o) => o.value === draft.cls)?.help ?? shape.cls.help}</p>
          {err('cls')}
        </div>
      ) : null}
      {shape.transports ? (
        shape.transports.options.length ? (
          <fieldset className="space-y-1">
            <legend className="text-sm font-medium">{shape.transports.title}</legend>
            <div className="flex flex-wrap gap-3">
              {shape.transports.options.map((t) => (
                <label key={t} className="flex items-center gap-1.5 text-sm">
                  <Checkbox checked={draft.transports.includes(t)} onChange={(e) => set({ transports: e.target.checked ? [...draft.transports, t] : draft.transports.filter((x) => x !== t) })} />
                  {t}
                  {t !== 'http' ? <span className="text-xs text-fg-subtle">(needs ports)</span> : null}
                </label>
              ))}
            </div>
            {err('transports')}
          </fieldset>
        ) : (
          <div className="flex flex-col gap-1">
            <Label htmlFor="eg-transports">{shape.transports.title} (comma separated; empty: http only)</Label>
            <Input id="eg-transports" value={draft.transportsText} onChange={(e) => set({ transportsText: e.target.value })} aria-describedby="eg-transports-help" />
            <p id="eg-transports-help" className="text-xs text-fg-subtle">
              {shape.transports.help}
            </p>
            {err('transports')}
          </div>
        )
      ) : null}
      {shape.ports ? (
        <div className="flex flex-col gap-1">
          <Label htmlFor="eg-ports">{shape.ports.title} (comma separated)</Label>
          <Input id="eg-ports" value={draft.ports} inputMode="numeric" className="w-60" onChange={(e) => set({ ports: e.target.value })} aria-invalid={Boolean(errors.ports)} />
          <p className="text-xs text-fg-subtle">{shape.ports.help}</p>
          {err('ports')}
        </div>
      ) : null}
      {shape.plaintext ? (
        <label className="flex items-start gap-2 text-sm">
          <Checkbox checked={draft.plaintext} onChange={(e) => set({ plaintext: e.target.checked })} className="mt-0.5" />
          <span>
            {shape.plaintext.title}
            <span className="block text-xs text-fg-subtle">{shape.plaintext.help}</span>
          </span>
        </label>
      ) : null}
      <div className="flex gap-2">
        <Button size="sm" onClick={onAdd}>
          Add to the allowlist
        </Button>
        <Button size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </fieldset>
  );
}
