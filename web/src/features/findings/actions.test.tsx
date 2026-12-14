import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { qk } from '@/api/keys';
import type * as S from '@/api/schemas';
import { useFindingActions } from './actions';

const fetchMock = vi.fn<(req: Request) => Promise<Response>>();

function finding(over: Partial<S.Finding> = {}): S.Finding {
  return {
    schema_version: '1.0',
    finding_id: 'fnd_1',
    revision: 1,
    tenant_id: 't',
    pack_id: 'network-security',
    type: 'security.x',
    title: 'Unusual outbound volume',
    summary: 's',
    severity: 'high',
    confidence: { level: 'low', calibrated: false },
    status: 'open',
    entities: [],
    first_observed_at: '2026-12-12T06:00:00Z',
    last_observed_at: '2026-12-12T06:00:00Z',
    facts: [],
    hypotheses: [],
    recommended_actions: [],
    evidence_refs: [],
    analysis_state: 'not_requested',
    dedupe_key: 'd',
    external_refs: [],
    created_at: '2026-12-12T06:00:00Z',
    ...over,
  };
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

function Harness({ client }: { client: QueryClient }) {
  const { run, conflictDialog } = useFindingActions();
  const data = client.getQueryData<S.FindingDetail>(qk.findings.detail('fnd_1'));
  return (
    <div>
      <button type="button" onClick={() => data && run(data.finding, 'acknowledge')}>
        ack
      </button>
      {conflictDialog}
    </div>
  );
}

function setup() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(qk.findings.detail('fnd_1'), { finding: finding(), notes: null, synthetic: false });
  client.setQueryData(qk.findings.list({}), { pages: [{ items: [finding()], next_cursor: null }], pageParams: [null] });
  render(
    <QueryClientProvider client={client}>
      <Harness client={client} />
    </QueryClientProvider>,
  );
  return client;
}

const status = (c: QueryClient) => c.getQueryData<S.FindingDetail>(qk.findings.detail('fnd_1'))?.finding.status;

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe('finding actions', () => {
  it('updates optimistically and reconciles with the server revision', async () => {
    let release!: () => void;
    fetchMock.mockImplementation(async (req) => {
      if (req.method === 'PATCH') {
        expect(req.headers.get('If-Match')).toBe('"1"');
        expect(await req.json()).toEqual({ action: 'acknowledge' });
        await new Promise<void>((r) => (release = r));
        return json(200, finding({ status: 'acknowledged', revision: 2 }));
      }
      return json(200, { finding: finding({ status: 'acknowledged', revision: 2 }), notes: null, synthetic: false });
    });
    const client = setup();
    await userEvent.click(screen.getByRole('button', { name: 'ack' }));
    await waitFor(() => expect(status(client)).toBe('acknowledged'));
    const list = client.getQueryData<{ pages: { items: S.Finding[] }[] }>(qk.findings.list({}));
    expect(list?.pages[0]?.items[0]?.status).toBe('acknowledged');
    release();
    await waitFor(() => expect(client.getQueryData<S.FindingDetail>(qk.findings.detail('fnd_1'))?.finding.revision).toBe(2));
  });

  it('rolls back on a revision conflict, explains what changed and retries on the new revision', async () => {
    const patches: string[] = [];
    fetchMock.mockImplementation(async (req) => {
      if (req.method === 'PATCH') {
        patches.push(req.headers.get('If-Match') ?? '');
        if (patches.length === 1) {
          return json(412, {
            code: 'revision_conflict',
            message: 'the finding changed since revision 1',
            request_id: 'r',
            current_revision: 2,
            changes_since: [{ revision: 2, revised_at: '2026-12-12T07:00:00Z', change: 'updated', actor: 'engine', fields: ['facts'] }],
          });
        }
        return json(200, finding({ status: 'acknowledged', revision: 3 }));
      }
      return json(200, { finding: finding({ revision: 2, status: 'open' }), notes: null, synthetic: false });
    });
    const client = setup();
    await userEvent.click(screen.getByRole('button', { name: 'ack' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveTextContent('This finding changed since you opened it');
    expect(dialog).toHaveTextContent('Revision 2: updated by the engine (facts)');
    expect(status(client)).toBe('open');
    const retry = await screen.findByRole('button', { name: 'Acknowledge revision 2' });
    await userEvent.click(retry);
    await waitFor(() => expect(patches).toEqual(['"1"', '"2"']));
    await waitFor(() => expect(status(client)).toBe('acknowledged'));
  });

  it('rolls back and explains when the server refuses (403)', async () => {
    fetchMock.mockImplementation(async (req) =>
      req.method === 'PATCH'
        ? json(403, { code: 'forbidden', message: 'not permitted for this role or token scope', request_id: 'r' })
        : json(200, { finding: finding(), notes: null, synthetic: false }),
    );
    const client = setup();
    await userEvent.click(screen.getByRole('button', { name: 'ack' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await waitFor(() => expect(status(client)).toBe('open'));
  });
});
