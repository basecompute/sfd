/** Service tokens: scoped, revocable; the secret is shown once at creation. */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CircleAlert, Copy, KeyRound, Link2, TriangleAlert } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { sources, tokens } from '@/api/queries';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, EmptyState, RegionFreshness } from '@/components/data-region';
import { Field } from '@/components/form';
import { HealthBadge } from '@/components/indicators';
import { PageHeader, PageStatus, pageHeaderWithStatus } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { humanize } from '@/lib/text';
import { formatAbsolute, formatClock, formatDay, formatIso } from '@/lib/time';

const SCOPES = [
  { value: 'ingest', label: 'Ingest', text: 'Submit telemetry to the sources you choose. Cannot read anything.' },
  { value: 'read_findings', label: 'Read findings', text: 'Findings, evidence, revisions, feedback, deliveries.' },
  { value: 'read_all', label: 'Read all', text: 'Everything a viewer reads, plus configuration (never secrets).' },
  { value: 'operate', label: 'Operate', text: 'Triage, feedback and delivery retry.' },
  { value: 'metrics', label: 'Metrics', text: 'Prometheus metrics (GET /metrics) only.' },
  { value: 'admin', label: 'Admin', text: 'Administrative actions. Grant sparingly.' },
] as const;

const REVOKED_REASON: Record<string, string> = {
  revoked: 'Revoked by an administrator',
  'creator demoted': 'Revoked automatically: its creator lost the administrator role',
  'creator disabled': 'Revoked automatically: its creator was disabled',
  'creator removed': 'Revoked automatically: its creator was removed',
  'creator token revoked': 'Revoked automatically: the token that created it was revoked',
};

function SourcePicker({ value, onChange, max, error }: { value: Set<string>; onChange: (v: Set<string>) => void; max: number; error?: string }) {
  const q = useQuery(sources());
  const items = q.data?.items ?? [];
  return (
    <fieldset data-testid="token-sources">
      <legend className="mb-1 text-xs font-medium text-fg-muted">Sources it may write to (1 to {max})</legend>
      {q.isPending ? <p className="text-xs text-fg-muted">Loading sources…</p> : null}
      {q.isError ? <p className="text-xs text-danger-fg">The source list could not be loaded.</p> : null}
      {!q.isPending && !q.isError && items.length === 0 ? <p className="text-xs text-fg-muted">No sources are configured yet. Add a source first.</p> : null}
      <ul className="max-h-40 space-y-1 overflow-y-auto">
        {items.map((src) => (
          <li key={src.id}>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                className="size-4 accent-[var(--primary)]"
                checked={value.has(src.id)}
                disabled={!value.has(src.id) && value.size >= max}
                onChange={(e) => {
                  const n = new Set(value);
                  if (e.target.checked) n.add(src.id);
                  else n.delete(src.id);
                  onChange(n);
                }}
              />
              <SafeText value={src.id} mono max={60} expandable={false} /> <span className="text-xs text-fg-subtle">{humanize(src.type)}</span>
            </label>
          </li>
        ))}
      </ul>
      {error ? <p className="mt-1 text-xs text-danger-fg" role="alert">{error}</p> : null}
    </fieldset>
  );
}

export function TokensPage() {
  useDocumentTitle('Service tokens');
  const q = useQuery(tokens());
  const client = useQueryClient();
  const [creating, setCreating] = React.useState(false);
  const [revoking, setRevoking] = React.useState<S.ServiceToken | null>(null);
  const [binding, setBinding] = React.useState<S.ServiceToken | null>(null);
  const revoke = useMutation({
    mutationFn: (t: S.ServiceToken) => call(api.DELETE('/v1/tokens/{id}', { params: { path: { id: t.token_id }, header: { 'Idempotency-Key': newIdempotencyKey() } } })),
    onSuccess: () => toast({ tone: 'ok', title: 'Token revoked' }),
    onError: (e) => toast({ tone: 'danger', title: 'Token not revoked', detail: describeError(e).message }),
    onSettled: () => void client.invalidateQueries({ queryKey: qk.tokens }),
  });
  return (
    <>
      <PageHeader title="Service tokens" className={pageHeaderWithStatus} />
      <PageStatus
        actions={
          <Button onClick={() => setCreating(true)}>
            <KeyRound aria-hidden="true" /> Issue token
          </Button>
        }
      >
        <RegionFreshness query={q} />
      </PageStatus>
      {q.data?.items.some((t) => t.active && t.ingest_unbound) ? (
        <Alert tone="warn" className="mb-3" data-testid="unbound-tokens">
          <TriangleAlert aria-hidden="true" />
          <span>
            <strong className="font-semibold">An ingest token is not bound to any source.</strong> It was issued before tokens named their sources, so it is
            accepted for every source. Bind it to the sources it feeds.
          </span>
        </Alert>
      ) : null}
      <DataRegion query={q} label="Service tokens" hideFreshness isEmpty={(d) => d.items.length === 0} empty={<EmptyState icon={KeyRound} title="No service tokens have been issued." />}>
        {(d) => (
          <Table framed>
            <caption className="sr-only">Service tokens</caption>
            <THead>
              <TR>
                <TH>Name</TH>
                <TH>Scopes</TH>
                <TH>State</TH>
                <TH>Last used</TH>
                <TH>Expires</TH>
                <TH>Created</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </TR>
            </THead>
            <TBody>
              {d.items.map((t) => (
                <TR key={t.token_id}>
                  <TD className="whitespace-nowrap">
                    <SafeText value={t.name} max={80} />
                    <span className="block font-mono text-xs text-fg-subtle">{t.token_id}</span>
                  </TD>
                  <TD className="text-xs">
                    {t.scopes.map(humanize).join(', ')}
                    {t.ingest_sources?.length ? (
                      <span className="block text-fg-muted" data-testid="token-ingest-sources">
                        Writes to{' '}
                        {t.ingest_sources.map((id, i) => (
                          <React.Fragment key={id}>
                            {i ? ', ' : ''}
                            <SafeText value={id} mono max={40} expandable={false} />
                          </React.Fragment>
                        ))}
                      </span>
                    ) : null}
                  </TD>
                  <TD className="min-w-40">
                    <HealthBadge value={t.active ? (t.ingest_unbound ? 'degraded' : 'ok') : 'disabled'} label={t.revoked_at ? 'Revoked' : t.active ? 'Active' : 'Expired'} />
                    {t.ingest_unbound && t.active ? (
                      <span className="mt-0.5 block text-xs font-medium text-warn-fg" data-testid="token-unbound">
                        Not bound: accepted for every source
                      </span>
                    ) : null}
                    {t.revoked_at ? (
                      <span className="mt-0.5 block text-xs text-fg-muted" data-testid="token-revoked-reason">
                        {t.revoked_reason ? (REVOKED_REASON[t.revoked_reason] ?? humanize(t.revoked_reason)) : 'Revoked'} on {formatAbsolute(t.revoked_at)}
                      </span>
                    ) : null}
                  </TD>
                  <TD>{t.last_used_at ? <Stamp at={t.last_used_at} /> : 'Never'}</TD>
                  <TD>{t.expires_at ? <Stamp at={t.expires_at} /> : <span className="font-medium text-warn-fg">Never</span>}</TD>
                  <TD>
                    <Stamp at={t.created_at} />
                    <span className="block max-w-36 truncate text-xs text-fg-muted">
                      by <SafeText value={t.created_by} mono max={40} expandable={false} />
                    </span>
                  </TD>
                  <TD>
                    <div className="flex justify-end gap-1.5 whitespace-nowrap">
                      {t.active && t.scopes.includes('ingest') ? (
                        <Button variant={t.ingest_unbound ? 'default' : 'secondary'} onClick={() => setBinding(t)} aria-label={`${t.ingest_unbound ? 'Bind to sources' : 'Sources'}: token ${t.name}`}>
                          <Link2 aria-hidden="true" /> {t.ingest_unbound ? 'Bind' : 'Sources'}
                        </Button>
                      ) : null}
                      {t.active ? (
                        <Button variant="secondary" onClick={() => setRevoking(t)} aria-label={`Revoke token ${t.name}`}>
                          Revoke
                        </Button>
                      ) : null}
                    </div>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </DataRegion>
      <Dialog
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        role="alertdialog"
        title="Revoke token?"
        description={revoking ? <SafeText value={revoking.name} /> : null}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRevoking(null)} data-autofocus="">
              Cancel
            </Button>
            <Button
              variant="destructive"
              onClick={() => {
                if (revoking) revoke.mutate(revoking);
                setRevoking(null);
              }}
            >
              Revoke token
            </Button>
          </>
        }
      >
        <p className="text-sm">Anything using this token is refused from now on. This cannot be undone; issue a new token instead.</p>
      </Dialog>
      <IssueTokenDialog open={creating} onClose={() => setCreating(false)} />
      <BindSourcesDialog token={binding} onClose={() => setBinding(null)} />
    </>
  );
}

function BindSourcesDialog({ token, onClose }: { token: S.ServiceToken | null; onClose: () => void }) {
  const client = useQueryClient();
  const [chosen, setChosen] = React.useState<Set<string>>(new Set());
  const [error, setError] = React.useState<string | null>(null);
  React.useEffect(() => {
    setChosen(new Set(token?.ingest_sources ?? []));
    setError(null);
  }, [token]);
  const bind = useMutation({
    mutationFn: (t: S.ServiceToken) => call(api.PUT('/v1/tokens/{id}/sources', { params: { path: { id: t.token_id } }, body: { sources: [...chosen] } }), S.ServiceToken),
    onSuccess: () => {
      toast({ tone: 'ok', title: 'Token bound to its sources' });
      void client.invalidateQueries({ queryKey: qk.tokens });
      onClose();
    },
    onError: (e) => setError(`${describeError(e).message} ${describeError(e).detail ?? ''}`.trim()),
  });
  return (
    <Dialog
      open={token !== null}
      onClose={onClose}
      title="Sources this token may write to"
      description={token ? <SafeText value={token.name} /> : null}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} data-autofocus="">
            Cancel
          </Button>
          <Button onClick={() => token && bind.mutate(token)} disabled={bind.isPending || chosen.size === 0}>
            {bind.isPending ? 'Saving…' : 'Bind to these sources'}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-sm">From now on, telemetry sent with this token is refused for any source not chosen here.</p>
        <SourcePicker value={chosen} onChange={setChosen} max={64} />
        {error ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span>{error}</span>
          </Alert>
        ) : null}
      </div>
    </Dialog>
  );
}

function IssueTokenDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const client = useQueryClient();
  const [name, setName] = React.useState('');
  const [scopes, setScopes] = React.useState<Set<string>>(new Set(['read_findings']));
  const [expires, setExpires] = React.useState('');
  const [neverExpires, setNeverExpires] = React.useState(false);
  const [chosen, setChosen] = React.useState<Set<string>>(new Set());
  const [fieldErrors, setFieldErrors] = React.useState<Record<string, string>>({});
  const access = useAccess();
  const isAdmin = access.role === 'administrator';
  const ingest = scopes.has('ingest');
  const [created, setCreated] = React.useState<S.CreatedTokenT | null>(null);
  const [copied, setCopied] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const keyRef = React.useRef(newIdempotencyKey());
  React.useEffect(() => {
    if (open) {
      setName('');
      setScopes(new Set(['read_findings']));
      setExpires('');
      setNeverExpires(false);
      setChosen(new Set());
      setFieldErrors({});
      setCreated(null);
      setCopied(false);
      setError(null);
      keyRef.current = newIdempotencyKey();
    }
  }, [open]);
  const issue = useMutation({
    mutationFn: () =>
      call(
        api.POST('/v1/tokens', {
          params: { header: { 'Idempotency-Key': keyRef.current } },
          body: {
            name: name.trim(),
            scopes: [...scopes] as 'ingest'[],
            ...(ingest ? { sources: [...chosen] } : {}),
            ...(neverExpires ? { never_expires: true } : expires ? { expires_at: new Date(expires).toISOString() } : {}),
          },
        }),
        S.CreatedToken,
      ),
    onSuccess: (t) => {
      setCreated(t);
      void client.invalidateQueries({ queryKey: qk.tokens });
    },
    onError: (e) => {
      if (e instanceof ApiError && e.fields.length) {
        const fe: Record<string, string> = {};
        for (const f of e.fields) fe[f.field] = f.message;
        setFieldErrors(fe);
      }
      setError(`${describeError(e).message} ${describeError(e).detail ?? ''}`.trim());
    },
  });
  const close = () => {
    setCreated(null);
    onClose();
  };
  if (created) {
    return (
      <Dialog
        open={open}
        onClose={close}
        role="alertdialog"
        title="Copy the token secret now"
        footer={
          <Button onClick={close} disabled={!copied} title={copied ? undefined : 'Copy the secret first'}>
            I have stored the secret
          </Button>
        }
      >
        <div className="space-y-3">
          <Alert tone="warn">
            <TriangleAlert aria-hidden="true" />
            <span>
              This is the only time the secret is shown. It is stored only as a hash and cannot be recovered. If it is lost, revoke the token and issue a new one.
            </span>
          </Alert>
          <div className="flex flex-col gap-1">
            <label htmlFor="token-secret" className="text-xs font-medium text-fg-muted">
              Secret for <SafeText value={created.token.name} /> (send as <code>Authorization: Bearer &lt;secret&gt;</code>)
            </label>
            <div className="flex gap-2">
              <Input id="token-secret" data-autofocus="" readOnly value={created.secret} className="font-mono" onFocus={(e) => e.target.select()} />
              <Button
                variant="secondary"
                onClick={() => {
                  void navigator.clipboard.writeText(created.secret).then(
                    () => {
                      setCopied(true);
                      toast({ tone: 'ok', title: 'Secret copied' });
                    },
                    () => setCopied(true),
                  );
                }}
              >
                <Copy aria-hidden="true" /> {copied ? 'Copied' : 'Copy'}
              </Button>
            </div>
            {!copied ? <p className="text-xs text-fg-muted">Copy or select the secret before closing.</p> : null}
          </div>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog
      open={open}
      onClose={close}
      title="Issue a service token"
      footer={
        <>
          <Button variant="secondary" onClick={close}>
            Cancel
          </Button>
          <Button onClick={() => issue.mutate()} disabled={issue.isPending || !name.trim() || scopes.size === 0 || (ingest && chosen.size === 0)}>
            {issue.isPending ? 'Issuing…' : 'Issue token'}
          </Button>
        </>
      }
    >
      <form className="space-y-3" onSubmit={(e) => (e.preventDefault(), issue.mutate())}>
        <Field label="Name" hint="What uses it, e.g. “otel-collector-dc1”.">
          {(p) => <Input {...p} data-autofocus="" value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />}
        </Field>
        <fieldset>
          <legend className="mb-1 text-xs font-medium text-fg-muted">Scopes (least privilege)</legend>
          <ul className="space-y-1">
            {SCOPES.map((s) => (
              <li key={s.value}>
                <label className="flex items-start gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 size-4 accent-[var(--primary)]"
                    checked={scopes.has(s.value)}
                    onChange={(e) => {
                      const n = new Set(scopes);
                      if (e.target.checked) n.add(s.value);
                      else n.delete(s.value);
                      setScopes(n);
                    }}
                  />
                  <span>
                    {s.label}
                    <span className="block text-xs text-fg-muted">{s.text}</span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
        </fieldset>
        {ingest ? <SourcePicker value={chosen} onChange={setChosen} max={20} error={fieldErrors.sources} /> : null}
        <Field label="Expires" hint="Leave empty for the default of 90 days from now. At most two years ahead." error={fieldErrors.expires_at}>
          {(p) => <Input {...p} type="datetime-local" value={expires} disabled={neverExpires} onChange={(e) => setExpires(e.target.value)} />}
        </Field>
        {isAdmin ? (
          <div className="space-y-2">
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                className="mt-0.5 size-4 accent-[var(--primary)]"
                checked={neverExpires}
                onChange={(e) => {
                  setNeverExpires(e.target.checked);
                  if (e.target.checked) setExpires('');
                }}
                data-testid="token-never-expires"
              />
              <span>
                Never expires
                <span className="block text-xs text-fg-muted">Administrators only. Recorded in the audit log.</span>
              </span>
            </label>
            {neverExpires ? (
              <Alert tone="warn" data-testid="token-never-expires-warning">
                <TriangleAlert aria-hidden="true" />
                <span>
                  A token that never expires stays valid until someone revokes it, even if it leaks or the system using it is retired. Prefer an expiry and
                  rotate the token before it lapses.
                </span>
              </Alert>
            ) : null}
          </div>
        ) : null}
        {error ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span>{error}</span>
          </Alert>
        ) : null}
      </form>
    </Dialog>
  );
}

/** A timestamp in a narrow column: the day, then the clock time beneath it; the full time is in the element's title. */
function Stamp({ at }: { at: string }) {
  return (
    <time dateTime={formatIso(at)} title={formatAbsolute(at)} className="whitespace-nowrap">
      {formatDay(at)}
      <span className="block text-xs text-fg-muted tabular-nums">{formatClock(at)}</span>
    </time>
  );
}
