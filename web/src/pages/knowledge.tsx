/** Knowledge: the sources investigations may look things up in, the facts operators state about the environment, and the proposals a model stage made that await review. */
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { BookOpen, Check, CircleAlert, Inbox, Plus, RefreshCw, Send, Trash2, X } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { factsInfinite, health, knowledgeSources, useCursorRestart, type FactStatus } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, EmptyState } from '@/components/data-region';
import { Field } from '@/components/form';
import { ClassificationBadge, HealthBadge, Pill } from '@/components/indicators';
import { PageHeader } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog } from '@/components/ui/dialog';
import { Input, Select, Textarea } from '@/components/ui/input';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { ModelText } from '@/features/investigations/shared';
import { canRefresh, EXPIRY_CHOICES, expiryFrom, FactScope, kindLabel, KnowledgeTabs, modeInfo, refreshText, sourceProblems } from '@/features/knowledge/shared';
import { useDisplay } from '@/features/packs/display';
import { humanize } from '@/lib/text';
import { formatAbsolute, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';

const CLASSIFICATIONS = ['public', 'internal', 'confidential', 'restricted'] as const;

export function canManageKnowledge(access: { can: (p: S.Permission) => boolean }): boolean {
  return access.can('write_knowledge');
}

export function KnowledgePage() {
  useDocumentTitle('Knowledge');
  const access = useAccess();
  const operate = canManageKnowledge(access);
  return (
    <>
      <PageHeader
        title="Knowledge"
        description="What investigations can look up about the things in an incident: reference datasets, your asset inventory, facts you state about your environment, and earlier cases."
      />
      <KnowledgeTabs current="sources" />
      {!operate ? (
        <p className="mb-3 text-xs text-fg-muted" data-testid="knowledge-read-only">
          You can view knowledge. Refreshing sources, adding or removing facts and reviewing proposals are for operators.
        </p>
      ) : null}
      <div className="space-y-4">
        <Sources operate={operate} />
        <ProposedFacts operate={operate} />
        <EnvironmentFacts operate={operate} />
        <RejectedFacts />
      </div>
    </>
  );
}

function Sources({ operate }: { operate: boolean }) {
  const q = useQuery(knowledgeSources());
  const hq = useQuery(health());
  const client = useQueryClient();
  const now = useNow();
  const problems = (hq.data?.report?.problem_details ?? []).filter((p) => p.kind.startsWith('knowledge.'));
  const [results, setResults] = React.useState<Record<string, { ok: boolean; text: string }>>({});
  const refresh = useMutation({
    mutationFn: (id: string) =>
      call(api.POST('/v1/knowledge/sources/{id}/refresh', { params: { path: { id }, header: { 'Idempotency-Key': newIdempotencyKey() } } }), S.KnowledgeRefresh),
    onSuccess: (r, id) => {
      setResults((m) => ({ ...m, [id]: { ok: r.refreshed, text: refreshText(r) } }));
      toast({ tone: r.refreshed ? 'ok' : 'info', title: r.refreshed ? 'Source refreshed' : 'Nothing to refresh', detail: refreshText(r) });
    },
    onError: (e, id) => {
      const text = `Refresh failed: ${describeError(e).message}`;
      setResults((m) => ({ ...m, [id]: { ok: false, text } }));
      toast({ tone: 'danger', title: 'Refresh failed', detail: describeError(e).message });
    },
    onSettled: () => {
      void client.invalidateQueries({ queryKey: qk.knowledge.sources });
      void client.invalidateQueries({ queryKey: qk.health });
    },
  });
  return (
    <Card data-testid="knowledge-sources">
      <CardHeader>
        <CardTitle>Sources</CardTitle>
        <span className="text-xs text-fg-muted">Configured in the knowledge section of the configuration; nothing is sent anywhere unless a source's mode says so</span>
      </CardHeader>
      <CardContent>
        <DataRegion
          query={q}
          label="Knowledge sources"
          isEmpty={(d) => d.items.length === 0}
          empty={
            <EmptyState icon={BookOpen} title="No knowledge sources.">
              No source is configured and no dataset is stored. Investigations still get case memory and the facts below. An administrator adds sources in the knowledge section of the configuration.
            </EmptyState>
          }
        >
          {(d) => (
            <Table>
              <caption className="sr-only">Knowledge sources with mode, ceiling and freshness</caption>
              <THead>
                <TR>
                  <TH>Source</TH>
                  <TH>Mode</TH>
                  <TH>Ceiling</TH>
                  <TH>Dataset</TH>
                  <TH>State</TH>
                  {operate ? <TH>Actions</TH> : null}
                </TR>
              </THead>
              <TBody>
                {d.items.map((s) => {
                  const mode = modeInfo(s.mode);
                  const issues = sourceProblems(s, problems);
                  const result = results[s.source_id];
                  const busy = refresh.isPending && refresh.variables === s.source_id;
                  return (
                    <TR key={s.source_id} data-source-id={s.source_id}>
                      <TD>
                        <SafeText value={s.source_id} mono max={64} expandable={false} className="font-medium" />
                        <span className="block text-xs text-fg-muted">{kindLabel(s.kind)}</span>
                      </TD>
                      <TD>
                        <Pill tone={mode.sends ? 'warn' : 'neutral'} icon={mode.sends ? Send : Inbox} label={mode.label} title={mode.explain} />
                        <span className="mt-0.5 block max-w-64 text-xs text-fg-muted">{mode.explain}</span>
                      </TD>
                      <TD className="text-xs">
                        {s.max_classification ? (
                          <>
                            <ClassificationBadge value={s.max_classification} />
                            <span className="mt-0.5 block max-w-56 text-fg-muted">
                              {mode.sends ? 'Indicators from data above this are never sent to it.' : 'Applies if the source is ever switched to a live mode.'}
                            </span>
                          </>
                        ) : (
                          '—'
                        )}
                      </TD>
                      <TD className="text-xs">
                        {s.kind === 'environment_facts' ? (
                          <span className="text-fg-muted">The facts are listed below.</span>
                        ) : (
                          <>
                        <span className="tabular-nums">
                          {s.records} {s.records === 1 ? 'record' : 'records'}
                        </span>
                        {s.origin ? <span className="text-fg-muted"> · from {humanize(s.origin).toLowerCase()}</span> : null}
                        <span className="block" data-testid="source-freshness">
                          {s.loaded_at ? (
                            <>
                              Loaded{' '}
                              <time dateTime={s.loaded_at} title={formatAbsolute(s.loaded_at)}>
                                {formatRelative(s.loaded_at, now)}
                              </time>
                            </>
                          ) : s.mode === 'live' ? (
                            'No local dataset'
                          ) : (
                            'Never loaded'
                          )}
                        </span>
                        {s.last_attempt_at && s.last_attempt_at !== s.loaded_at ? <span className="block text-fg-muted">last attempt {formatAbsolute(s.last_attempt_at)}</span> : null}
                          </>
                        )}
                      </TD>
                      <TD className="text-xs" data-testid="source-state">
                        {issues.length === 0 ? (
                          <HealthBadge value="ok" label="No problem reported" />
                        ) : (
                          <ul className="space-y-1">
                            {issues.map((p) => (
                              <li key={p.kind} className="flex items-start gap-1" data-problem={p.kind}>
                                <CircleAlert aria-hidden="true" className={`mt-0.5 size-3.5 shrink-0 ${p.kind === 'disabled' || p.kind === 'not_configured' ? 'text-fg-muted' : 'text-warn-fg'}`} />
                                <SafeText value={p.text} max={300} />
                              </li>
                            ))}
                          </ul>
                        )}
                      </TD>
                      {operate ? (
                        <TD>
                          {canRefresh(s) ? (
                            <Button size="sm" variant="outline" onClick={() => refresh.mutate(s.source_id)} disabled={busy} aria-label={`Refresh now: ${s.source_id}`}>
                              <RefreshCw aria-hidden="true" className={busy ? 'animate-spin motion-reduce:animate-none' : undefined} /> {busy ? 'Refreshing…' : 'Refresh now'}
                            </Button>
                          ) : (
                            <span className="text-xs text-fg-muted">Nothing to refresh</span>
                          )}
                          {result ? (
                            <span className={`mt-1 block max-w-56 text-xs ${result.ok ? 'text-fg-muted' : 'text-warn-fg'}`} role="status" data-testid="refresh-result">
                              <SafeText value={result.text} max={300} />
                            </span>
                          ) : null}
                        </TD>
                      ) : null}
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
        </DataRegion>
      </CardContent>
    </Card>
  );
}

function useFacts(status: FactStatus, enabled = true) {
  const options = factsInfinite(status);
  const q = useInfiniteQuery({ ...options, enabled });
  useCursorRestart(q.data?.pages, options.queryKey);
  const items = React.useMemo(() => q.data?.pages.flatMap((p) => p.items) ?? [], [q.data]);
  return { q, items };
}

function useInvalidateFacts() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: [...qk.knowledge.all, 'facts'] });
}

function LoadMore({ q }: { q: { hasNextPage: boolean; isFetchingNextPage: boolean; fetchNextPage: () => unknown } }) {
  if (!q.hasNextPage) return null;
  return (
    <Button variant="outline" size="sm" className="mt-2" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
      {q.isFetchingNextPage ? 'Loading…' : 'Load more'}
    </Button>
  );
}

function decisionError(e: unknown): string {
  if (e instanceof ApiError && e.kind === 'not_found') return 'The fact no longer exists, or you do not have access to it.';
  if (e instanceof ApiError && e.kind === 'conflict') return 'Someone already decided this proposal. The list has been reloaded.';
  return describeError(e).message;
}

function ProposedFacts({ operate }: { operate: boolean }) {
  const { q, items } = useFacts('proposed');
  const invalidate = useInvalidateFacts();
  const access = useAccess();
  const [confirming, setConfirming] = React.useState<S.EnvironmentFact | null>(null);
  const [expiry, setExpiry] = React.useState<string>('never');
  const confirm = useMutation({
    mutationFn: (v: { id: string; expires_at: string | null }) =>
      call(
        api.POST('/v1/knowledge/facts/{id}/confirm', {
          params: { path: { id: v.id }, header: { 'Idempotency-Key': newIdempotencyKey() } },
          body: v.expires_at ? { expires_at: v.expires_at } : {},
        }),
        S.EnvironmentFact,
      ),
    onSuccess: () => toast({ tone: 'ok', title: 'Fact confirmed', detail: 'It is now an environment fact that investigations are given.' }),
    onError: (e) => toast({ tone: 'danger', title: 'Not confirmed', detail: decisionError(e) }),
    onSettled: () => void invalidate(),
  });
  const reject = useMutation({
    mutationFn: (id: string) => call(api.POST('/v1/knowledge/facts/{id}/reject', { params: { path: { id }, header: { 'Idempotency-Key': newIdempotencyKey() } } }), S.EnvironmentFact),
    onSuccess: () => toast({ tone: 'ok', title: 'Proposal rejected', detail: 'It stays out of investigations.' }),
    onError: (e) => toast({ tone: 'danger', title: 'Not rejected', detail: decisionError(e) }),
    onSettled: () => void invalidate(),
  });
  const busy = confirm.isPending || reject.isPending;
  return (
    <Card data-testid="proposed-facts">
      <CardHeader>
        <CardTitle>Proposed facts awaiting review</CardTitle>
        <span className="text-xs text-fg-muted">Suggested by a model stage at the end of an investigation</span>
      </CardHeader>
      <CardContent className="space-y-3">
        <Alert tone="info" data-testid="proposed-not-used">
          <CircleAlert aria-hidden="true" />
          <span>
            <strong className="font-semibold">A proposed fact is not used until an operator confirms it.</strong> It is shown to no model and no rule reads it. Confirming makes it an environment fact;
            rejecting keeps it out. A proposal that is not reviewed expires.
          </span>
        </Alert>
        <DataRegion query={q} label="Proposed facts" isEmpty={() => items.length === 0 && !q.hasNextPage} empty={<p className="text-sm text-fg-muted">No proposals are waiting for review.</p>}>
          {() => (
            <>
              <ul className="space-y-3">
                {items.map((f) => (
                  <li key={f.fact_id} className="space-y-1.5 rounded-md border border-dashed border-border-strong p-3" data-testid="proposed-fact" data-fact-id={f.fact_id}>
                    <ModelText text={f.statement} withheld={null} classification={f.classification} label="Proposed by a model stage (not confirmed, not in use)" />
                    <p className="text-sm">
                      <span className="text-fg-muted">Would apply to </span>
                      <FactScope scope={f.scope} />
                    </p>
                    <p className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-fg-muted" data-testid="fact-provenance">
                      {f.provenance ? (
                        <>
                          <span>
                            Investigation{' '}
                            {access.has('investigations') ? (
                              <Link to="/investigations/$investigationId" params={{ investigationId: f.provenance.investigation_id }} className="underline">
                                <SafeText value={f.provenance.investigation_id} mono max={44} expandable={false} />
                              </Link>
                            ) : (
                              <SafeText value={f.provenance.investigation_id} mono max={44} expandable={false} />
                            )}
                          </span>
                          <span>Stage: {humanize(f.provenance.stage).toLowerCase()}</span>
                          <span>Model: {f.provenance.model ? <SafeText value={f.provenance.model} mono max={80} expandable={false} /> : 'not recorded'}</span>
                          {f.provenance.finding_id ? (
                            <span>
                              Finding{' '}
                              <Link to="/findings/$findingId" params={{ findingId: f.provenance.finding_id }} className="underline">
                                <SafeText value={f.provenance.finding_id} mono max={44} expandable={false} />
                              </Link>
                            </span>
                          ) : null}
                        </>
                      ) : (
                        <span>No provenance was recorded.</span>
                      )}
                    </p>
                    <p className="text-xs text-fg-muted">
                      Proposed {formatAbsolute(f.created_at)} ·{' '}
                      <span data-testid="fact-expiry">{f.expires_at ? `the proposal expires ${formatAbsolute(f.expires_at)} if not reviewed` : 'the proposal does not expire'}</span>
                    </p>
                    {operate ? (
                      <div className="flex flex-wrap gap-2 pt-0.5">
                        <Button
                          size="sm"
                          disabled={busy}
                          onClick={() => {
                            setExpiry('never');
                            setConfirming(f);
                          }}
                        >
                          <Check aria-hidden="true" /> Confirm
                        </Button>
                        <Button size="sm" variant="outline" disabled={busy} onClick={() => reject.mutate(f.fact_id)}>
                          <X aria-hidden="true" /> Reject
                        </Button>
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
              <LoadMore q={q} />
            </>
          )}
        </DataRegion>
      </CardContent>
      <Dialog
        open={confirming !== null}
        onClose={() => setConfirming(null)}
        title="Confirm this fact?"
        description="Once confirmed it is an environment fact: investigations of matching entities are given it as an operator-confirmed statement."
        footer={
          <>
            <Button variant="outline" onClick={() => setConfirming(null)} data-autofocus="">
              Cancel
            </Button>
            <Button
              onClick={() => {
                if (confirming) confirm.mutate({ id: confirming.fact_id, expires_at: expiryFrom(expiry) });
                setConfirming(null);
              }}
            >
              Confirm fact
            </Button>
          </>
        }
      >
        {confirming ? (
          <div className="space-y-3 text-sm">
            <ModelText text={confirming.statement} withheld={null} classification={confirming.classification} label="Proposed by a model stage" />
            <p>
              Applies to <FactScope scope={confirming.scope} />.
            </p>
            <Field label="How long the confirmed fact applies">
              {(p) => (
                <Select {...p} value={expiry} onChange={(e) => setExpiry(e.target.value)}>
                  {EXPIRY_CHOICES.map((c) => (
                    <option key={c.value} value={c.value}>
                      {c.label}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
        ) : null}
      </Dialog>
    </Card>
  );
}

function AddFact() {
  const display = useDisplay();
  const invalidate = useInvalidateFacts();
  const [entityType, setEntityType] = React.useState('');
  const [matchKind, setMatchKind] = React.useState<'exact' | 'prefix'>('exact');
  const [value, setValue] = React.useState('');
  const [statement, setStatement] = React.useState('');
  const [classification, setClassification] = React.useState<string>('internal');
  const [expiry, setExpiry] = React.useState<string>('never');
  const [errors, setErrors] = React.useState<Record<string, string>>({});
  const listId = React.useId();
  const add = useMutation({
    mutationFn: () =>
      call(
        api.POST('/v1/knowledge/facts', {
          params: { header: { 'Idempotency-Key': newIdempotencyKey() } },
          body: { entity_type: entityType.trim(), value: value.trim(), match_kind: matchKind, statement: statement.trim(), classification, expires_at: expiryFrom(expiry) },
        }),
        S.EnvironmentFact,
      ),
    onSuccess: () => {
      toast({ tone: 'ok', title: 'Fact added', detail: 'Investigations of matching entities are now given it.' });
      setValue('');
      setStatement('');
      setErrors({});
    },
    onError: (e) => {
      const fields = e instanceof ApiError ? Object.fromEntries(e.fields.map((f) => [f.field, f.message])) : {};
      setErrors(Object.keys(fields).length ? fields : { form: describeError(e).message });
    },
    onSettled: () => void invalidate(),
  });
  const length = Array.from(statement.trim()).length;
  const ready = entityType.trim() !== '' && value.trim() !== '' && length > 0 && length <= 300;
  return (
    <form
      className="space-y-3 rounded-md border border-border p-3"
      aria-label="Add an environment fact"
      data-testid="add-fact"
      onSubmit={(e) => {
        e.preventDefault();
        setErrors({});
        if (ready) add.mutate();
      }}
    >
      <h3 className="text-sm font-semibold">Add a fact</h3>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Entity type" error={errors.entity_type} hint="For example host, user, inference_node">
          {(p) => (
            <>
              <Input {...p} value={entityType} onChange={(e) => setEntityType(e.target.value)} list={listId} maxLength={128} required autoComplete="off" />
              <datalist id={listId}>
                {display.entityTypes().map(([t, label]) => (
                  <option key={t} value={t} label={label} />
                ))}
              </datalist>
            </>
          )}
        </Field>
        <Field label="Applies to" error={errors.match_kind}>
          {(p) => (
            <Select {...p} value={matchKind} onChange={(e) => setMatchKind(e.target.value === 'prefix' ? 'prefix' : 'exact')}>
              <option value="exact">One entity (exact id)</option>
              <option value="prefix">Every id that starts with…</option>
            </Select>
          )}
        </Field>
        <Field label={matchKind === 'prefix' ? 'Start of the entity ids' : 'Entity id'} error={errors.value} className="sm:col-span-2">
          {(p) => <Input {...p} value={value} onChange={(e) => setValue(e.target.value)} maxLength={512} required autoComplete="off" className="font-mono" />}
        </Field>
      </div>
      <Field label="Statement" error={errors.statement} hint={`One sentence an investigation can rely on. ${String(length)} of 300 characters.`}>
        {(p) => <Textarea {...p} value={statement} onChange={(e) => setStatement(e.target.value)} rows={2} required aria-invalid={length > 300 || p['aria-invalid'] ? true : undefined} />}
      </Field>
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Classification" error={errors.classification}>
          {(p) => (
            <Select {...p} value={classification} onChange={(e) => setClassification(e.target.value)}>
              {CLASSIFICATIONS.map((c) => (
                <option key={c} value={c}>
                  {humanize(c)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label="Expiry" error={errors.expires_at}>
          {(p) => (
            <Select {...p} value={expiry} onChange={(e) => setExpiry(e.target.value)}>
              {EXPIRY_CHOICES.map((c) => (
                <option key={c.value} value={c.value}>
                  {c.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Button type="submit" disabled={!ready || add.isPending}>
          <Plus aria-hidden="true" /> {add.isPending ? 'Adding…' : 'Add fact'}
        </Button>
      </div>
      {errors.form ? (
        <p className="text-sm text-danger-fg" role="alert" data-testid="add-fact-error">
          {errors.form}
        </p>
      ) : null}
    </form>
  );
}

function EnvironmentFacts({ operate }: { operate: boolean }) {
  const { q, items } = useFacts('confirmed');
  const invalidate = useInvalidateFacts();
  const [removing, setRemoving] = React.useState<S.EnvironmentFact | null>(null);
  const remove = useMutation({
    mutationFn: async (id: string) => {
      await call(api.DELETE('/v1/knowledge/facts/{id}', { params: { path: { id }, header: {} } }));
    },
    onSuccess: () => toast({ tone: 'ok', title: 'Fact removed', detail: 'Investigations are no longer given it.' }),
    onError: (e) => toast({ tone: 'danger', title: 'Not removed', detail: decisionError(e) }),
    onSettled: () => void invalidate(),
  });
  return (
    <Card data-testid="environment-facts">
      <CardHeader>
        <CardTitle>Environment facts</CardTitle>
        <span className="text-xs text-fg-muted">Statements operators stand behind; investigations of matching entities are given them</span>
      </CardHeader>
      <CardContent className="space-y-3">
        <DataRegion
          query={q}
          label="Environment facts"
          isEmpty={() => items.length === 0 && !q.hasNextPage}
          empty={<p className="text-sm text-fg-muted">No environment facts yet{operate ? ': add the first one below' : ''}. Facts above your clearance are not listed.</p>}
        >
          {() => (
            <>
              <Table>
                <caption className="sr-only">Environment facts, newest first</caption>
                <THead>
                  <TR>
                    <TH>Statement</TH>
                    <TH>Applies to</TH>
                    <TH>Stated by</TH>
                    <TH>Expires</TH>
                    {operate ? <TH>Actions</TH> : null}
                  </TR>
                </THead>
                <TBody>
                  {items.map((f) => (
                    <TR key={f.fact_id} data-fact-id={f.fact_id}>
                      <TD>
                        <SafeText value={f.statement} max={320} />
                        <span className="mt-0.5 block">
                          <ClassificationBadge value={f.classification} />
                        </span>
                      </TD>
                      <TD className="text-sm">
                        <FactScope scope={f.scope} />
                      </TD>
                      <TD className="text-xs">
                        {f.provenance ? (
                          <>
                            Proposed by a model stage, confirmed by <SafeText value={f.decided_by ?? 'an operator'} mono max={60} expandable={false} />
                          </>
                        ) : (
                          <SafeText value={f.author} mono max={60} expandable={false} />
                        )}
                        <span className="block text-fg-muted">{formatAbsolute(f.decided_at ?? f.created_at)}</span>
                      </TD>
                      <TD className="text-xs whitespace-nowrap">{f.expires_at ? formatAbsolute(f.expires_at) : 'Never'}</TD>
                      {operate ? (
                        <TD>
                          <Button size="sm" variant="outline" onClick={() => setRemoving(f)} disabled={remove.isPending} aria-label={`Remove the fact about ${f.scope.entity_type} ${f.scope.value}`.slice(0, 160)}>
                            <Trash2 aria-hidden="true" /> Remove
                          </Button>
                        </TD>
                      ) : null}
                    </TR>
                  ))}
                </TBody>
              </Table>
              <LoadMore q={q} />
            </>
          )}
        </DataRegion>
        {operate ? <AddFact /> : null}
      </CardContent>
      <Dialog
        open={removing !== null}
        onClose={() => setRemoving(null)}
        role="alertdialog"
        title="Remove this fact?"
        footer={
          <>
            <Button variant="outline" onClick={() => setRemoving(null)} data-autofocus="">
              Keep it
            </Button>
            <Button
              variant="destructive"
              onClick={() => {
                if (removing) remove.mutate(removing.fact_id);
                setRemoving(null);
              }}
            >
              Remove fact
            </Button>
          </>
        }
      >
        {removing ? (
          <div className="space-y-2 text-sm">
            <p>
              <SafeText value={removing.statement} max={320} />
            </p>
            <p className="text-fg-muted">Investigations will no longer be given it. Removal is recorded in the audit log.</p>
          </div>
        ) : null}
      </Dialog>
    </Card>
  );
}

function RejectedFacts() {
  const [open, setOpen] = React.useState(false);
  const { q, items } = useFacts('rejected', open);
  return (
    <details className="rounded-lg border border-border bg-surface px-4 py-2.5" onToggle={(e) => setOpen(e.currentTarget.open)} data-testid="rejected-facts">
      <summary className="cursor-pointer text-sm font-semibold">Rejected proposals</summary>
      <div className="pt-2">
        {open ? (
          <DataRegion query={q} label="Rejected proposals" isEmpty={() => items.length === 0 && !q.hasNextPage} empty={<p className="text-sm text-fg-muted">No proposal has been rejected.</p>}>
            {() => (
              <>
                <ul className="space-y-2 text-sm">
                  {items.map((f) => (
                    <li key={f.fact_id} className="border-l-2 border-border-strong pl-2.5">
                      <SafeText value={f.statement} max={320} />
                      <span className="block text-xs text-fg-muted">
                        <FactScope scope={f.scope} /> · rejected {f.decided_at ? formatAbsolute(f.decided_at) : ''}
                        {f.decided_by ? (
                          <>
                            {' '}
                            by <SafeText value={f.decided_by} mono max={60} expandable={false} />
                          </>
                        ) : null}{' '}
                        · never used
                      </span>
                    </li>
                  ))}
                </ul>
                <LoadMore q={q} />
              </>
            )}
          </DataRegion>
        ) : null}
      </div>
    </details>
  );
}
