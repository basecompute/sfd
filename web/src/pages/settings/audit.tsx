/** Audit log (hash-chained) with chain verification. */
import { useInfiniteQuery, useMutation } from '@tanstack/react-query';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { ListFilter, ShieldCheck, ShieldX } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { audit } from '@/api/queries';
import * as S from '@/api/schemas';
import { useDocumentTitle } from '@/app/title';
import { DataRegion, ErrorPanel, RegionFreshness } from '@/components/data-region';
import { PageHeader } from '@/components/page';
import { LongText, SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { FilterInput, ResetButton, Toolbar, ToolbarRow, ToolbarSearch } from '@/components/ui/toolbar';
import { formatAbsolute } from '@/lib/time';

export function AuditPage() {
  useDocumentTitle('Audit log');
  const search = useSearch({ from: '/app/settings/audit' });
  const navigate = useNavigate({ from: '/settings/audit' });
  const [actor, setActor] = React.useState(search.actor ?? '');
  const [action, setAction] = React.useState(search.action ?? '');
  const [target, setTarget] = React.useState(search.target ?? '');
  const params = React.useMemo(
    () => ({ ...(search.actor ? { actor: search.actor } : {}), ...(search.action ? { action: search.action } : {}), ...(search.target ? { target: search.target } : {}) }),
    [search],
  );
  const q = useInfiniteQuery(audit(params));
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  const verify = useMutation({ mutationFn: () => call(api.GET('/v1/audit/verify'), S.AuditVerification) });
  return (
    <>
      <PageHeader
        title="Audit log"
        description="Append-only record of configuration changes, finding revisions, deliveries, feedback and access changes. Each record includes the hash of its predecessor."
        actions={
          <Button variant="secondary" onClick={() => verify.mutate()} disabled={verify.isPending}>
            <ShieldCheck aria-hidden="true" /> {verify.isPending ? 'Verifying…' : 'Verify chain'}
          </Button>
        }
      />
      <div role="status" aria-live="polite">
        {verify.data ? (
          verify.data.intact ? (
            <Alert tone="ok" className="mb-3">
              <ShieldCheck aria-hidden="true" />
              <span>
                Chain intact: {verify.data.records ?? '?'} records verified up to sequence {verify.data.head_seq ?? '?'} (head <SafeText value={verify.data.head_hash ?? ''} mono max={24} expandable={false} />), at{' '}
                {formatAbsolute(verify.data.verified_at)}.
              </span>
            </Alert>
          ) : (
            <Alert tone="danger" className="mb-3">
              <ShieldX aria-hidden="true" />
              <span>
                Chain broken at sequence {verify.data.broken_at ?? '?'} ({verify.data.reason ?? 'unknown reason'}). Records may have been altered or removed. Verified at {formatAbsolute(verify.data.verified_at)}.
              </span>
            </Alert>
          )
        ) : null}
      </div>
      {verify.isError ? <ErrorPanel error={verify.error} what="the verification result" onRetry={() => verify.mutate()} /> : null}
      {/* The same two-row bar as the lists: search and the "Updated" stamp, then the filters. */}
      <Toolbar
        label="Filter audit records"
        className="flex-col items-stretch"
        onSubmit={() => void navigate({ search: { actor: actor.trim() || undefined, action: action.trim() || undefined, target: target.trim() || undefined } })}
      >
        <ToolbarRow>
          <ToolbarSearch
            id="a-target"
            label="Target (exact)"
            placeholder="Search by target, e.g. finding/fnd_…"
            data-page-search=""
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            title="The exact target, e.g. finding/fnd_123"
            className="sm:w-80 lg:w-80"
          />
          <RegionFreshness query={q} className="whitespace-nowrap sm:ml-auto" />
        </ToolbarRow>
        <ToolbarRow className="flex-nowrap items-start">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            <FilterInput id="a-actor" label="Actor" value={actor} onChange={(e) => setActor(e.target.value)} placeholder="user:usr_…" title="The exact actor, e.g. user:usr_123" inputClassName="w-36" />
            <FilterInput id="a-action" label="Action" value={action} onChange={(e) => setAction(e.target.value)} placeholder="config." title="An action prefix, e.g. config." inputClassName="w-28" />
            <Button type="submit" variant="secondary" icon={ListFilter}>
              Apply
            </Button>
          </div>
          {search.actor || search.action || search.target ? (
            <ResetButton
              onClick={() => {
                setActor('');
                setAction('');
                setTarget('');
                void navigate({ search: {} });
              }}
            >
              Clear filters
            </ResetButton>
          ) : null}
        </ToolbarRow>
      </Toolbar>
      <DataRegion query={q} label="Audit records" hideFreshness isEmpty={() => items.length === 0 && !q.hasNextPage} empty={<p className="text-sm text-fg-muted">No audit records match.</p>}>
        {() => (
          <>
            <Table framed>
              <caption className="sr-only">Audit records, newest first</caption>
              <THead>
                <TR>
                  <TH className="w-20">Seq</TH>
                  <TH>When</TH>
                  <TH>Actor</TH>
                  <TH>Action</TH>
                  <TH>Target</TH>
                  <TH>Detail</TH>
                </TR>
              </THead>
              <TBody>
                {items.map((r) => (
                  <TR key={r.seq}>
                    <TD className="tabular-nums">{r.seq}</TD>
                    <TD className="text-xs whitespace-nowrap">{formatAbsolute(r.recorded_at)}</TD>
                    <TD>
                      <SafeText value={r.actor} mono max={40} />
                    </TD>
                    <TD className="font-mono text-xs">
                      <SafeText value={r.action} max={60} />
                    </TD>
                    <TD>
                      <SafeText value={r.target} mono max={60} />
                    </TD>
                    <TD className="max-w-md">
                      <details>
                        <summary className="cursor-pointer text-xs">Detail and hashes</summary>
                        <LongText value={r.detail} mono max={4000} />
                        <p className="mt-1 font-mono text-2xs break-all text-fg-subtle">
                          prev {r.prev_hash}
                          <br />
                          hash {r.hash}
                        </p>
                      </details>
                    </TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            {q.hasNextPage ? (
              <div className="mt-2 flex items-center gap-2">
                <Button variant="secondary" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
                  {q.isFetchingNextPage ? 'Loading…' : 'Load older records'}
                </Button>
                {items.length === 0 ? <span className="text-xs text-fg-muted">No matches in the records scanned so far; older records may still match.</span> : null}
              </div>
            ) : null}
          </>
        )}
      </DataRegion>
    </>
  );
}
