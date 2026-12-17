import { Link } from '@tanstack/react-router';
import { useDisplay } from '@/features/packs/display';
import { useQuery } from '@tanstack/react-query';
import { CalendarDays, ChartColumn, ChevronRight, Cloud, FileJson, FlaskConical, HeartPulse, Layers, Pencil, Power, Route, Server, ShieldAlert, ShieldCheck, TrendingUp } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { inferenceConfig, inferenceEscalationPolicies, inferenceHealth, inferencePolicies, inferenceProviders, inferenceRoles, inferenceUsage } from '@/api/queries';
import * as S from '@/api/schemas';
import { costText, usageCost } from '@/features/investigations/cost';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { Chart } from '@/components/charts/chart';
import { DataRegion } from '@/components/data-region';
import { HealthBadge, Pill } from '@/components/indicators';
import { PageHeader, Properties } from '@/components/page';
import { AccordionItem } from '@/components/ui/accordion';
import { FilterSelect } from '@/components/ui/filter-select';
import { LongText, SafeText } from '@/components/safe-text';
import { Button } from '@/components/ui/button';
import { Card, MetricGrid, nestedPanel } from '@/components/ui/card';
import { Label, Textarea } from '@/components/ui/input';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { InferenceChangeDialog, type InferenceSubmit } from '@/features/inference-change';
import { ProviderTestDialog } from '@/features/provider-test';
import { estimate, isExternal, TrustZoneBadge } from '@/features/investigations/shared';
import { humanize, txt } from '@/lib/text';
import { formatAbsolute, formatClock, TIME_RANGES, timeRangeStart, type TimeRangeValue } from '@/lib/time';
import { cn } from '@/lib/utils';

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {});
const baseRev = (c: S.InferenceConfigState | undefined): number | null => (c && /^\d+$/.test(c.revision) ? Number(c.revision) : null);

export function InferencePage() {
  useDocumentTitle('Inference');
  const access = useAccess();
  const admin = access.can('read_inference_configuration');
  const operator = admin || access.can('triage_findings');
  return (
    <>
      <PageHeader title="Inference" />
      <div className="space-y-4">
        {admin ? <Posture /> : null}
        {admin || operator ? (
          // One card of collapsible sections, as on the Overview; Providers is open until the user chooses.
          <Card className="divide-y divide-divider overflow-hidden">
            {admin ? <Providers /> : null}
            {admin ? <RolesCard /> : null}
            {admin ? <PoliciesCard /> : null}
            {operator ? <Usage /> : null}
            {operator ? <Health /> : null}
            {admin ? <ActiveConfig /> : null}
          </Card>
        ) : null}
        {!operator ? <p className="text-xs text-fg-muted" data-testid="inference-operator-only">Usage and model health are shown to operators and administrators.</p> : null}
        {!admin ? <p className="text-xs text-fg-muted">Providers, roles and policies are not visible to you on this server.</p> : null}
      </div>
    </>
  );
}

function Posture() {
  const providers = useQuery(inferenceProviders());
  const policies = useQuery(inferencePolicies());
  const esc = useQuery(inferenceEscalationPolicies());
  const cfg = useQuery(inferenceConfig());
  if (!providers.data || !policies.data || !esc.data || !cfg.data) return null;
  const hosted = providers.data.items.filter((p) => isExternal(p.trust_zone) && p.enabled && !p.revoked);
  const allowExternal = policies.data.items.filter((p) => p.definition.allow_external === true);
  const autoHosted = esc.data.items.filter((p) => p.definition.hosted_auto_escalation === true);
  const local = hosted.length === 0 && allowExternal.length === 0 && autoHosted.length === 0;
  return (
    <Card data-testid="inference-posture" className={local ? undefined : 'ring-1 ring-danger-border'}>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 px-5 py-4">
        <div className="flex min-w-0 items-center gap-3">
          <span className={cn('flex size-9 shrink-0 items-center justify-center rounded-lg', local ? 'bg-ok-bg text-ok-fg' : 'bg-danger-bg text-danger-fg')}>
            {local ? <ShieldCheck aria-hidden="true" className="size-4" /> : <ShieldAlert aria-hidden="true" className="size-4" />}
          </span>
          <p className="font-semibold">{local ? 'Default posture: no external inference.' : 'External inference is possible.'}</p>
        </div>
        <dl className="ml-auto grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
          <div>
            <dt className="text-xs text-fg-muted">Network mode</dt>
            <dd>
              <code>{cfg.data.network_mode}</code>
            </dd>
          </div>
          <div>
            <dt className="text-xs text-fg-muted">Hosted providers enabled</dt>
            <dd className={hosted.length ? 'text-danger-fg' : undefined}>{hosted.length ? hosted.map((p) => p.id).join(', ') : 'none'}</dd>
          </div>
          <div>
            <dt className="text-xs text-fg-muted">Policies allowing external inference</dt>
            <dd className={allowExternal.length ? 'text-danger-fg' : undefined}>{allowExternal.length ? allowExternal.map((p) => p.id).join(', ') : 'none'}</dd>
          </div>
          <div>
            <dt className="text-xs text-fg-muted">Automatic hosted escalation</dt>
            <dd className={autoHosted.length ? 'text-danger-fg' : undefined}>{autoHosted.length ? 'on' : 'off'}</dd>
          </div>
        </dl>
      </div>
    </Card>
  );
}

function Providers() {
  const canEdit = useAccess().can('administer_inference');
  const q = useQuery(inferenceProviders());
  const cfg = useQuery(inferenceConfig());
  const [toggle, setToggle] = React.useState<S.ProviderView | null>(null);
  const [testing, setTesting] = React.useState<S.ProviderView | null>(null);
  return (
    <AccordionItem
      storageKey="sfd.inference.v2.providers"
      title="Providers"
      icon={Server}
      defaultOpen
      summary={q.data ? <span>{countText(q.data.items.length, 'provider')}</span> : undefined}
    >
      <DataRegion query={q} label="Inference providers">
        {(d) => (
          <Table>
            <caption className="sr-only">Inference providers and their trust zones</caption>
            <THead>
              <TR>
                <TH>Provider</TH>
                <TH>Trust zone</TH>
                <TH>State</TH>
                <TH>Models and capabilities</TH>
                <TH>Health</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </TR>
            </THead>
            <TBody>
              {d.items.map((p) => (
                <TR key={p.id} data-provider={p.id} className={isExternal(p.trust_zone) ? 'bg-danger-bg/25' : undefined}>
                  <TD>
                    <span className="font-mono font-medium">{p.id}</span>
                    <span className="block text-xs text-fg-subtle">
                      {p.kind} · <SafeText value={hostOf(p.endpoint)} mono max={80} expandable={false} />
                    </span>
                    {p.credential_ref ? <span className="block text-xs text-fg-subtle">credential: <code>{p.credential_ref}</code></span> : null}
                  </TD>
                  <TD>
                    <TrustZoneBadge zone={p.trust_zone} />
                  </TD>
                  <TD>
                    <HealthBadge value={p.revoked ? 'failed' : p.enabled ? 'ok' : 'disabled'} label={p.revoked ? 'Revoked' : p.enabled ? 'Enabled' : 'Disabled'} />
                  </TD>
                  <TD className="max-w-md text-xs">
                    {p.egress_denied ? (
                      <span className="mb-1.5 block rounded-md border border-danger-border bg-danger-bg px-2 py-1 font-medium text-danger-fg" data-testid="provider-egress-denied">
                        Refused by the egress policy: every call fails closed. <SafeText value={p.egress_denied} max={300} />{' '}
                        <Link to="/settings/egress">Review the egress allowlist</Link>
                      </span>
                    ) : null}
                    <span className="flex flex-wrap gap-1">
                      {Object.keys(p.models).map((m) => (
                        <code key={m} className="rounded bg-surface-2 px-1.5 py-0.5">
                          {m}
                        </code>
                      ))}
                    </span>
                    <details className="group/p mt-1">
                      <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-fg-muted select-none hover:text-fg [&::-webkit-details-marker]:hidden">
                        <ChevronRight aria-hidden="true" className="size-3.5 transition-transform group-open/p:rotate-90" /> Capabilities, pricing and retries
                      </summary>
                      <span className="mt-1 block space-y-0.5 pl-4.5">
                        {Object.entries(p.models).map(([m, info]) => {
                          const caps = obj(obj(info).capabilities);
                          const list = Array.isArray(caps.capabilities) ? (caps.capabilities as unknown[]).map(String) : [];
                          return (
                            <span key={m} className="block">
                              <code>{m}</code>
                              {list.length ? `: ${list.join(', ')}` : ''}
                              {obj(info).unverified ? ' (unverified)' : ''}
                            </span>
                          );
                        })}
                        {p.priced_models.length ? <span className="block text-fg-subtle">priced: {p.priced_models.join(', ')}</span> : null}
                        <span className="block text-fg-subtle" data-testid="provider-idempotency">{idempotencyText(p.idempotency)}</span>
                        {p.priority_note ? (
                          <span className="block text-fg-subtle">
                            Priority: <SafeText value={p.priority_note} max={600} />
                          </span>
                        ) : null}
                      </span>
                    </details>
                  </TD>
                  <TD className="text-xs">
                    {p.health.consecutive_failures ? (
                      <span className="text-danger-fg">
                        {p.health.consecutive_failures} failure{p.health.consecutive_failures === 1 ? '' : 's'}
                        {p.health.last_error ? (
                          <>
                            : <SafeText value={p.health.last_error} max={200} />
                          </>
                        ) : null}
                      </span>
                    ) : (
                      'No recent failures'
                    )}
                  </TD>
                  <TD>
                    <div className="flex flex-wrap gap-1">
                      <Button variant="secondary" icon={FlaskConical} onClick={() => setTesting(p)} disabled={!canEdit} aria-label={`Test provider ${p.id}`}>
                        Test
                      </Button>
                      <Button variant="secondary" icon={Power} onClick={() => setToggle(p)} disabled={!cfg.data || !canEdit} aria-label={`${p.enabled ? 'Disable' : 'Enable'} provider ${p.id}`}>
                        {p.enabled ? 'Disable' : 'Enable'}
                      </Button>
                    </div>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </DataRegion>
      {testing ? (
        <ProviderTestDialog
          provider={testing}
          savedDefinition={(() => {
            const d = obj(obj(cfg.data?.document.providers)[testing.id]);
            return Object.keys(d).length ? d : null;
          })()}
          onClose={() => setTesting(null)}
        />
      ) : null}
      {toggle ? (
        <InferenceChangeDialog
          open
          onClose={() => setToggle(null)}
          title={`${toggle.enabled ? 'Disable' : 'Enable'} provider ${toggle.id}?`}
          summary={
            <span className="flex flex-wrap items-center gap-1.5">
              Trust zone <TrustZoneBadge zone={toggle.trust_zone} />
            </span>
          }
          submit={({ dryRun, confirmEgress, idempotencyKey, comment }) =>
            call(
              api.PATCH('/v1/inference/providers/{id}', {
                params: { path: { id: toggle.id }, header: { 'Idempotency-Key': idempotencyKey } },
                body: { patch: { enabled: !toggle.enabled } as unknown as Record<string, never>, dry_run: dryRun, confirm_egress_widening: confirmEgress, base_revision: baseRev(cfg.data), ...(comment ? { comment } : {}) },
              }),
              S.InferenceWriteResult,
            )
          }
        />
      ) : null}
    </AccordionItem>
  );
}

function countText(n: number, one: string): string {
  return `${String(n)} ${n === 1 ? one : `${one}s`}`;
}

function hostOf(endpoint: string): string {
  try {
    return new URL(endpoint).host;
  } catch {
    return endpoint;
  }
}

function route(v: unknown): string {
  const o = obj(v);
  return `${txt(o.provider, '?')}/${txt(o.model, '?')}`;
}

function RolesCard() {
  const canEdit = useAccess().can('administer_inference');
  const q = useQuery(inferenceRoles());
  const cfg = useQuery(inferenceConfig());
  const [editing, setEditing] = React.useState<S.RoleView | null>(null);
  return (
    <AccordionItem storageKey="sfd.inference.v2.roles" title="Roles" icon={Route} summary={q.data ? <span>{countText(q.data.items.length, 'role')}</span> : undefined}>
      <DataRegion query={q} label="Inference roles" hideFreshness>
        {(d) => (
          <Table>
            <caption className="sr-only">Model roles</caption>
            <THead>
              <TR>
                <TH>Role</TH>
                <TH>Primary route</TH>
                <TH>Fallbacks (in order)</TH>
                <TH>Requires</TH>
                <TH>Eligible routes per classification</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </TR>
            </THead>
            <TBody>
              {d.items.map((r) => {
                const eligible = obj(r.coverage.eligible);
                return (
                  <TR key={r.name}>
                    <TD className="font-mono">{r.name}</TD>
                    <TD className="font-mono text-xs">{route(r.primary)}</TD>
                    <TD className="text-xs">{r.fallback.length ? r.fallback.map((f, i) => <span key={i} className="block font-mono">{`${txt(i + 1)}. ${route(f)}`}</span>) : 'None'}</TD>
                    <TD className="text-xs">{r.requires.join(', ') || '—'}</TD>
                    <TD className="text-xs">{Object.keys(eligible).length ? <EligibleRoutes eligible={eligible} /> : '—'}</TD>
                    <TD>
                      <Button variant="secondary" icon={Pencil} onClick={() => setEditing(r)} disabled={!cfg.data || !canEdit} aria-label={`Edit role ${r.name}`}>
                        Edit
                      </Button>
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
      </DataRegion>
      {editing ? (
        <DefinitionEditor
          title={`Edit role ${editing.name}`}
          initial={obj(cfg.data?.document.roles)[editing.name] ?? { primary: editing.primary, fallback: editing.fallback, requires: editing.requires }}
          onClose={() => setEditing(null)}
          put={(definition, o) =>
            call(
              api.PUT('/v1/inference/roles/{id}', {
                params: { path: { id: editing.name }, header: { 'Idempotency-Key': o.idempotencyKey } },
                body: { definition: definition as Record<string, never>, dry_run: o.dryRun, confirm_egress_widening: o.confirmEgress, base_revision: baseRev(cfg.data), ...(o.comment ? { comment: o.comment } : {}) },
              }),
              S.InferenceWriteResult,
            )
          }
        />
      ) : null}
    </AccordionItem>
  );
}

function EligibleRoutes({ eligible }: { eligible: Obj }) {
  const entries = Object.entries(eligible);
  const blocked = entries.filter(([, routes]) => !(Array.isArray(routes) && routes.length)).length;
  return (
    <details className="group/r" open={blocked > 0}>
      <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-fg-muted select-none hover:text-fg [&::-webkit-details-marker]:hidden">
        <ChevronRight aria-hidden="true" className="size-3.5 transition-transform group-open/r:rotate-90" />
        {entries.length} classification{entries.length === 1 ? '' : 's'}
        {blocked ? <span className="text-warn-fg">, {blocked} with no eligible route</span> : null}
      </summary>
      <span className="mt-1 block pl-4.5">
        {entries.map(([c, routes]) => (
          <span key={c} className="block">
            {humanize(c)}: {Array.isArray(routes) && routes.length ? (routes as unknown[]).map(String).join(', ') : <strong className="text-warn-fg">no eligible route</strong>}
          </span>
        ))}
      </span>
    </details>
  );
}

function PoliciesCard() {
  const canEdit = useAccess().can('administer_inference');
  const display = useDisplay();
  const pol = useQuery(inferencePolicies());
  const esc = useQuery(inferenceEscalationPolicies());
  const cfg = useQuery(inferenceConfig());
  const [editing, setEditing] = React.useState<{ kind: 'policy' | 'escalation'; id: string; definition: Obj } | null>(null);
  const put = (kind: 'policy' | 'escalation', id: string) => (definition: Obj, o: Parameters<InferenceSubmit>[0]) =>
    kind === 'policy'
      ? call(
          api.PUT('/v1/inference/policies/{id}', {
            params: { path: { id }, header: { 'Idempotency-Key': o.idempotencyKey } },
            body: { definition: definition as Record<string, never>, dry_run: o.dryRun, confirm_egress_widening: o.confirmEgress, base_revision: baseRev(cfg.data), ...(o.comment ? { comment: o.comment } : {}) },
          }),
          S.InferenceWriteResult,
        )
      : call(
          api.PUT('/v1/inference/escalation-policies/{id}', {
            params: { path: { id }, header: { 'Idempotency-Key': o.idempotencyKey } },
            body: { definition: definition as Record<string, never>, dry_run: o.dryRun, confirm_egress_widening: o.confirmEgress, base_revision: baseRev(cfg.data), ...(o.comment ? { comment: o.comment } : {}) },
          }),
          S.InferenceWriteResult,
        );
  return (
    <>
      <AccordionItem
        storageKey="sfd.inference.v2.egress"
        title="Egress policies"
        icon={ShieldCheck}
        summary={
          pol.data ? (
            <>
              <span>{pol.data.items.length} {pol.data.items.length === 1 ? 'policy' : 'policies'}</span>
              {pol.data.items.some((p) => p.definition.allow_external === true) ? <Pill tone="danger" icon={Cloud} label="External allowed" /> : null}
            </>
          ) : undefined
        }
      >
        <DataRegion query={pol} label="Egress policies" hideFreshness>
          {(d) => (
            <ul className="space-y-3">
              {d.items.map((p) => {
                const def = p.definition;
                return (
                  <li key={p.id} className={nestedPanel} data-policy={p.id}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-medium">{p.id}</span>
                      <div className="flex gap-1.5">
                        <Button variant="secondary" onClick={() => setEditing({ kind: 'policy', id: p.id, definition: { ...def, allow_external: def.allow_external !== true } })} disabled={!cfg.data || !canEdit}>
                          {def.allow_external === true ? 'Disallow external inference' : 'Allow external inference'}
                        </Button>
                        <Button variant="secondary" icon={Pencil} onClick={() => setEditing({ kind: 'policy', id: p.id, definition: def })} disabled={!cfg.data || !canEdit} aria-label={`Edit policy ${p.id}`}>
                          Edit
                        </Button>
                      </div>
                    </div>
                    <Properties
                      className="mt-2"
                      items={[
                        ['External inference', def.allow_external === true ? <Pill key="e" tone="danger" icon={Cloud} label="Allowed" /> : <Pill key="e" tone="ok" icon={ShieldCheck} label="Not allowed" />],
                        ['Allowed providers', Array.isArray(def.allowed_providers) ? (def.allowed_providers as unknown[]).map(String).join(', ') : 'Any eligible'],
                        ['Unknown classification', def.unknown_classification !== undefined ? txt(def.unknown_classification) : 'Handled as restricted'],
                        ['Per trust zone', Object.entries(obj(def.max_classification)).map(([z, c]) => `${humanize(z)}: up to ${txt(c)}`).join('; ') || '—'],
                      ]}
                    />
                  </li>
                );
              })}
            </ul>
          )}
        </DataRegion>
      </AccordionItem>
      <AccordionItem
        storageKey="sfd.inference.v2.escalation"
        title="Escalation policy"
        icon={TrendingUp}
        summary={
          esc.data?.items.some((p) => p.definition.hosted_auto_escalation === true) ? (
            <Pill tone="danger" icon={Cloud} label="Automatic hosted escalation" />
          ) : esc.data ? (
            <span>
              {esc.data.items.length === 1 ? '1 policy' : `${String(esc.data.items.length)} policies`}
              {esc.data.items.length ? ` · escalation ${esc.data.items.some((p) => p.definition.enabled !== false) ? 'on' : 'off'}` : ''}
            </span>
          ) : undefined
        }
      >
        <DataRegion query={esc} label="Escalation policy" hideFreshness>
          {(d) => (
            <ul className="space-y-3">
              {d.items.map((p) => {
                const def = p.definition;
                return (
                  <li key={p.id} className={nestedPanel} data-escalation-policy={p.id}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-medium">{p.id}</span>
                      <div className="flex gap-1.5">
                        <Button variant="secondary" onClick={() => setEditing({ kind: 'escalation', id: p.id, definition: { ...def, hosted_auto_escalation: def.hosted_auto_escalation !== true } })} disabled={!cfg.data || !canEdit}>
                          {def.hosted_auto_escalation === true ? 'Turn off automatic hosted escalation' : 'Turn on automatic hosted escalation'}
                        </Button>
                        <Button variant="secondary" icon={Pencil} onClick={() => setEditing({ kind: 'escalation', id: p.id, definition: def })} disabled={!cfg.data || !canEdit} aria-label={`Edit escalation policy ${p.id}`}>
                          Edit
                        </Button>
                      </div>
                    </div>
                    <Properties
                      className="mt-2"
                      items={[
                        ['Escalation', def.enabled === false ? 'Off' : 'On'],
                        ['Automatic hosted escalation', def.hosted_auto_escalation === true ? <Pill key="h" tone="danger" icon={Cloud} label="On" /> : <Pill key="h" tone="ok" icon={ShieldCheck} label="Off" />],
                        ['Approval', <span key="a" data-testid="approval-rules">{approvalText(def.approval, display.packLabel)}</span>],
                        ['Hosted budget per tenant-day', typeof def.max_hosted_cost_usd_per_tenant_day === 'number' ? `$${def.max_hosted_cost_usd_per_tenant_day.toFixed(2)} (estimate basis)` : '—'],
                        ['Stages', Array.isArray(def.stages) ? `${txt(def.stages.length)} defined` : 'Default'],
                      ]}
                    />
                    <details className="group/d mt-3 border-t border-divider pt-2">
                      <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-xs text-fg-muted select-none hover:text-fg [&::-webkit-details-marker]:hidden">
                        <ChevronRight aria-hidden="true" className="size-3.5 transition-transform group-open/d:rotate-90" /> Full definition
                      </summary>
                      <LongText value={def} mono max={8000} />
                    </details>
                  </li>
                );
              })}
            </ul>
          )}
        </DataRegion>
      </AccordionItem>
      {editing ? (
        <DefinitionEditor
          title={editing.kind === 'policy' ? `Change egress policy ${editing.id}` : `Change escalation policy ${editing.id}`}
          initial={editing.definition}
          onClose={() => setEditing(null)}
          put={put(editing.kind, editing.id)}
        />
      ) : null}
    </>
  );
}

function DefinitionEditor({
  title,
  initial,
  onClose,
  put,
}: {
  title: string;
  initial: unknown;
  onClose: () => void;
  put: (definition: Obj, o: Parameters<InferenceSubmit>[0]) => Promise<S.InferenceWriteResult>;
}) {
  const [text, setText] = React.useState(() => JSON.stringify(initial, null, 2));
  const [parseError, setParseError] = React.useState<string | null>(null);
  return (
    <InferenceChangeDialog
      open
      onClose={onClose}
      title={title}
      summary="Edit the definition, validate it (dry run), then apply."
      editToken={text}
      submit={async (o) => {
        let def: unknown;
        try {
          def = JSON.parse(text);
        } catch (e) {
          setParseError((e as Error).message);
          throw new Error(`Not valid JSON: ${(e as Error).message}`);
        }
        setParseError(null);
        return put(obj(def), o);
      }}
    >
      <div className="flex flex-col gap-1">
        <Label htmlFor="inf-def">Definition (JSON; credentials as secret:// references only)</Label>
        <Textarea id="inf-def" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} className="min-h-48 font-mono text-xs" aria-invalid={parseError ? true : undefined} />
      </div>
    </InferenceChangeDialog>
  );
}

function Usage() {
  const [groupBy, setGroupBy] = React.useState<'provider' | 'role' | 'model'>('provider');
  const [range, setRange] = React.useState<TimeRangeValue>('24h');
  const from = React.useMemo(() => {
    const t = new Date(timeRangeStart(range));
    t.setSeconds(0, 0);
    return t.toISOString();
  }, [range]);
  const q = useQuery(inferenceUsage({ group_by: groupBy, from }));
  return (
    <AccordionItem
      storageKey="sfd.inference.v2.usage"
      title="Usage"
      icon={ChartColumn}
      summary={q.data ? <span>{usageSummary(q.data, TIME_RANGES.find((r) => r.value === range)?.label ?? '')}</span> : undefined}
    >
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <FilterSelect
          id="u-group"
          label="Group by"
          icon={Layers}
          value={groupBy}
          onChange={(v) => setGroupBy(v as typeof groupBy)}
          options={[
            { value: 'provider', label: 'Provider' },
            { value: 'role', label: 'Role' },
            { value: 'model', label: 'Model' },
          ]}
        />
        <FilterSelect id="u-range" label="Range" icon={CalendarDays} value={range} onChange={(v) => setRange(v as TimeRangeValue)} options={[...TIME_RANGES]} />
      </div>
      <DataRegion query={q} label="Inference usage">
        {(d) => <UsageBody d={d} />}
      </DataRegion>
    </AccordionItem>
  );
}

/** The closed Usage item's line: attempts in the range, and hosted spend today when there is a budget. */
function usageSummary(d: S.InferenceUsage, rangeLabel: string): string {
  const attempts = d.usage.buckets.reduce((n, b) => n + b.attempts, 0);
  const parts = [`${txt(attempts)} ${attempts === 1 ? 'attempt' : 'attempts'}, ${rangeLabel.toLowerCase()}`];
  if (d.budget) parts.push(`${estimate(d.budget.spent_today)} hosted today`);
  return parts.join(' · ');
}

function UsageBody({ d }: { d: S.InferenceUsage }) {
  const buckets = d.usage.buckets;
  const starts = React.useMemo(() => Array.from(new Set(buckets.map((b) => b.bucket_start))).sort(), [buckets]);
  const keys = React.useMemo(() => Array.from(new Set(buckets.map((b) => b.key))).sort(), [buckets]);
  const series = React.useMemo(() => keys.map((k) => ({ name: k, values: starts.map((s) => buckets.filter((b) => b.key === k && b.bucket_start === s).reduce((n, b) => n + b.attempts, 0)) })), [keys, starts, buckets]);
  const totals = keys.map((k) => {
    const bs = buckets.filter((b) => b.key === k);
    const outcomes: Record<string, number> = {};
    for (const b of bs) for (const [o, n] of Object.entries(b.outcomes)) outcomes[o] = (outcomes[o] ?? 0) + n;
    const p95 = Math.max(0, ...bs.map((b) => b.latency?.p95_ms ?? 0));
    return { key: k, attempts: bs.reduce((n, b) => n + b.attempts, 0), outcomes, input: bs.reduce((n, b) => n + b.input_tokens, 0), output: bs.reduce((n, b) => n + b.output_tokens, 0), ...usageCost(bs), p95 };
  });
  const total = totals.reduce((n, t) => n + t.attempts, 0);
  return (
    <div className="space-y-3">
      {d.budget ? (
        <div className={nestedPanel}>
          <MetricGrid
            className="xl:grid-cols-3"
            items={[
              { label: 'Hosted spend today', value: estimate(d.budget.spent_today), hint: 'Committed plus held; an estimate for control, not billing', tone: d.budget.utilisation >= 1 ? 'danger' : d.budget.utilisation >= 0.8 ? 'warn' : undefined },
              ...(d.budget.limit_today === 0
                ? [{ label: 'Daily hosted limit', value: 'No hosted spending allowed', hint: 'The limit is zero: hosted models cannot be used today' }]
                : [
                    { label: 'Daily hosted limit', value: estimate(d.budget.limit_today) },
                    {
                      label: 'Of the limit used',
                      value: `${(d.budget.utilisation * 100).toFixed(1)} %`,
                      hint: <meter className="mt-1 w-full" min={0} max={1} low={0.8} high={0.95} optimum={0} value={Math.min(1, d.budget.utilisation)} aria-label="Hosted spend against the daily limit" />,
                    },
                  ]),
            ]}
          />
        </div>
      ) : null}
      {d.usage.truncated ? <p className="text-xs text-warn-fg">Too many groups: only the largest are shown.</p> : null}
      {buckets.length === 0 ? (
        <p className="text-sm text-fg-muted">No model calls in this range.</p>
      ) : (
        <Chart
          kind="stacked-bar"
          title={`Model call attempts by ${d.group_by}`}
          summary={`${txt(total)} attempts in the range across ${txt(keys.length)} ${d.group_by}s.`}
          categories={starts}
          categoryLabels={starts.map((s) => formatAbsolute(s))}
          formatCategory={(c) => formatClock(c).slice(0, 5)}
          series={series}
          categoryHeader="Period start"
          height={180}
        />
      )}
      {totals.length ? (
        <Table>
          <caption className="sr-only">Usage totals by {d.group_by}</caption>
          <THead>
            <TR>
              <TH>{humanize(d.group_by)}</TH>
              <TH className="text-right">Attempts</TH>
              <TH>Outcomes</TH>
              <TH className="text-right">Tokens in / out</TH>
              <TH className="text-right">Estimated cost</TH>
              <TH className="text-right">Worst p95 latency</TH>
            </TR>
          </THead>
          <TBody>
            {totals.map((t) => (
              <TR key={t.key}>
                <TD className="font-mono">{t.key}</TD>
                <TD className="text-right tabular-nums">{t.attempts}</TD>
                <TD className="text-xs">
                  {Object.entries(t.outcomes)
                    .map(([o, n]) => `${humanize(o).toLowerCase()} ${txt(n)}`)
                    .join(', ')}
                </TD>
                <TD className="text-right text-xs tabular-nums">
                  {t.input} / {t.output}
                </TD>
                <TD className="text-right text-xs" data-cost={t.cost === null ? 'not-priced' : t.unpriced > 0 || t.unpricedUnknown ? 'mixed' : 'priced'}>
                  {costText(t)}
                </TD>
                <TD className="text-right tabular-nums">{t.p95} ms</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      ) : null}
    </div>
  );
}

function Health() {
  const q = useQuery(inferenceHealth());
  const sched = q.data?.runtime.scheduler;
  const queuedTotal = Array.isArray(sched?.queued) ? (sched.queued as unknown[]).reduce<number>((n, v) => n + (Number(v) || 0), 0) : 0;
  // Closed by default like the rest; a failing provider shows in the line beside the title instead.
  const failing = q.data ? Object.values(q.data.runtime.providers).filter((h) => Number(obj(h).consecutive_failures ?? 0) > 0).length : 0;
  return (
    <AccordionItem
      storageKey="sfd.inference.v2.health"
      title="Health"
      icon={HeartPulse}
      summary={
        q.data ? (
          <span>
            {failing ? <span className="text-warn-fg">{failing === 1 ? '1 provider failing' : `${String(failing)} providers failing`} · </span> : null}
            {queuedTotal} queued
          </span>
        ) : undefined
      }
    >
      <div className="space-y-2">
        <DataRegion query={q} label="Inference health">
          {(d) => {
            const sched = d.runtime.scheduler;
            const queued = Array.isArray(sched.queued) ? (sched.queued as unknown[]).map(Number) : [];
            return (
              <div className="space-y-3">
                <MetricGrid
                  className="xl:grid-cols-4"
                  items={[
                    { label: 'In flight', value: `${txt(sched.in_flight, '0')} / ${txt(sched.max_in_flight, '?')}` },
                    { label: 'Queued urgent', value: queued[0] ?? 0 },
                    { label: 'Queued normal', value: queued[1] ?? 0 },
                    { label: 'Queued background', value: queued[2] ?? 0 },
                  ]}
                />
                <Table>
                  <caption className="sr-only">Provider health</caption>
                  <THead>
                    <TR>
                      <TH>Provider</TH>
                      <TH>Trust zone</TH>
                      <TH>State</TH>
                      <TH>Recent failures</TH>
                    </TR>
                  </THead>
                  <TBody>
                    {Object.entries(d.providers).map(([id, info]) => {
                      const p = obj(info);
                      const h = obj(d.runtime.providers[id]);
                      const failures = Number(h.consecutive_failures ?? 0);
                      return (
                        <TR key={id}>
                          <TD className="font-mono">{id}</TD>
                          <TD>
                            <TrustZoneBadge zone={txt(p.trust_zone, 'unknown')} />
                          </TD>
                          <TD>
                            {typeof p.egress_denied === 'string' || typeof h.egress_denied === 'string' ? (
                              <span className="font-semibold text-danger-fg" data-testid="health-egress-denied">
                                Refused by the egress policy: every call fails closed
                              </span>
                            ) : (
                              <HealthBadge value={p.revoked === true ? 'failed' : p.enabled === true ? (failures ? 'degraded' : 'ok') : 'disabled'} label={p.revoked === true ? 'Revoked' : p.enabled === true ? (failures ? 'Degraded' : 'Enabled') : 'Disabled'} />
                            )}
                          </TD>
                          <TD className="text-xs">
                            {failures ? (
                              <>
                                {failures}
                                {h.last_error ? (
                                  <>
                                    : <SafeText value={h.last_error} max={200} />
                                  </>
                                ) : null}
                              </>
                            ) : (
                              'None'
                            )}
                          </TD>
                        </TR>
                      );
                    })}
                  </TBody>
                </Table>
              </div>
            );
          }}
        </DataRegion>
      </div>
    </AccordionItem>
  );
}

function ActiveConfig() {
  const q = useQuery(inferenceConfig());
  return (
    <AccordionItem storageKey="sfd.inference.v2.config" title="Active configuration" icon={FileJson} summary={q.data ? `Revision ${q.data.revision} · ${q.data.network_mode}` : undefined}>
      <DataRegion query={q} label="Active inference configuration" hideFreshness>
        {(d) => (
          <div className="space-y-2">
            <Properties
              items={[
                ['Revision', d.revision],
                ['Network mode', d.network_mode],
                ...Object.entries(d.limits).map(([k, v]) => [LIMIT_LABELS[k] ?? humanize(k), limitText(v)] as [string, string]),
              ]}
            />
            {'hosted_per_tenant_day' in d.limits ? (
              <p className="text-xs text-fg-muted">
                The hosted spending limit in force is the lower of the one set in the configuration and the one set externally (an operator override); costs are
                estimates for control, not billing.
              </p>
            ) : null}
            <details className="group/c">
              <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-sm text-fg-muted select-none hover:text-fg [&::-webkit-details-marker]:hidden">
                <ChevronRight aria-hidden="true" className="size-4 transition-transform group-open/c:rotate-90" /> Configuration document (credentials as references)
              </summary>
              <LongText value={d.document} mono max={20000} />
            </details>
          </div>
        )}
      </DataRegion>
    </AccordionItem>
  );
}

const LIMIT_LABELS: Record<string, string> = {
  max_request: 'Largest single request',
  hosted_per_tenant_day: 'Hosted spending per day (in force)',
  hosted_per_tenant_day_from_config: 'Hosted spending per day, set in the configuration',
  hosted_per_tenant_day_external: 'Hosted spending per day, set externally',
};

function limitText(v: unknown): string {
  if (v === null || v === undefined) return 'Not set';
  if (typeof v === 'number') return v === 0 ? 'None allowed ($0)' : estimate(v);
  return txt(v);
}

/** Approval rules in words (from the escalation policy's `approval` block). */
export function approvalText(raw: unknown, packLabel: (id: string) => string = (x) => x): string {
  if (raw === null || raw === undefined) return 'Default rules';
  if (typeof raw !== 'object' || Array.isArray(raw)) return txt(raw);
  const a = raw as Record<string, unknown>;
  const list = (v: unknown) => (Array.isArray(v) ? v.map((x) => txt(x as string)).filter(Boolean) : []);
  const parts: string[] = [];
  if (a.hosted === true || a.required_for_hosted === true) parts.push('hosted routes');
  const packs = list(a.packs);
  if (packs.length) parts.push(`${packs.map(packLabel).join(', ')} pack${packs.length === 1 ? '' : 's'}`);
  const classes = list(a.data_classes);
  if (classes.length) parts.push(`data classified ${classes.join(', ')}`);
  const dests = list(a.destinations);
  if (dests.length) parts.push(`destinations ${dests.join(', ')}`);
  if (typeof a.cost_above_usd === 'number') parts.push(`an estimated cost above $${a.cost_above_usd.toFixed(2)}`);
  const known = new Set(['hosted', 'required_for_hosted', 'packs', 'data_classes', 'destinations', 'cost_above_usd', 'max_wait']);
  const other = Object.keys(a).filter((k) => !known.has(k));
  const head = parts.length ? `Approval required for: ${parts.join('; ')}.` : 'No approval rules: escalations are decided by policy alone.';
  const wait = a.max_wait !== undefined && a.max_wait !== null ? ` A request waits up to ${typeof a.max_wait === 'number' ? `${String(a.max_wait)} s` : txt(a.max_wait)} for a decision.` : '';
  const rest = other.length ? ` Other rules: ${other.map(humanize).join(', ')}.` : '';
  return head + wait + rest;
}

/** What a provider's idempotency behaviour means for retries and cancellation. */
export function idempotencyText(v: string): string {
  if (v === 'honoured')
    return 'Idempotency keys honoured: a retried call is not run twice. A cancelled call keeps running on the model server until it reaches its output cap (its result is discarded).';
  if (v === 'correlation-only')
    return 'Idempotency keys for correlation only: the provider has not been seen deduplicating, so a retry may run the call again (and be charged again); cancelling stops waiting but cannot be relied on to stop the call.';
  return `Idempotency: ${humanize(v)}.`;
}
