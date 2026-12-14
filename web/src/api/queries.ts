/** Query option factories: one place for keys, endpoints, validation and staleness. */
import { infiniteQueryOptions, queryOptions, useQueryClient, type QueryKey } from '@tanstack/react-query';
import * as React from 'react';
import { api, call } from './client';
import { isInvalidCursor } from './errors';
import { qk } from './keys';
import type { operations } from './schema.gen';
import * as S from './schemas';

type Query<Op extends keyof operations> = NonNullable<operations[Op]['parameters']['query']>;

export type FindingListParams = Omit<Query<'listFindings'>, 'limit' | 'cursor'>;

export const PAGE_SIZE = 100;

async function orRestart<P extends { items: unknown[]; next_cursor?: string | null }>(pageParam: string | null, p: Promise<P>): Promise<P & { cursor_expired?: boolean }> {
  try {
    return await p;
  } catch (e) {
    if (pageParam && isInvalidCursor(e)) return { items: [], next_cursor: null, cursor_expired: true } as unknown as P & { cursor_expired: boolean };
    throw e;
  }
}

/** Starts an infinite list over from its first page when a page reported an expired cursor. */
export function useCursorRestart(pages: { cursor_expired?: boolean }[] | undefined, queryKey: QueryKey): void {
  const client = useQueryClient();
  const expired = pages?.some((p) => p.cursor_expired) ?? false;
  React.useEffect(() => {
    if (expired) void client.resetQueries({ queryKey, exact: true });
  }, [expired, client, queryKey]);
}

export function findingsInfinite(params: FindingListParams) {
  return infiniteQueryOptions({
    queryKey: qk.findings.list(params),
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      orRestart(
        pageParam,
        call(
          api.GET('/v1/findings', {
            params: { query: { ...params, limit: PAGE_SIZE, ...(pageParam ? { cursor: pageParam } : {}) } },
            signal,
          }),
          S.FindingPage,
        ),
      ),
    getNextPageParam: (last) => last.next_cursor ?? null,
    maxPages: 20,
  });
}

export function findingDetail(id: string) {
  return queryOptions({
    queryKey: qk.findings.detail(id),
    queryFn: ({ signal }) => call(api.GET('/v1/findings/{id}', { params: { path: { id } }, signal }), S.FindingDetail),
  });
}

export function findingRevisions(id: string) {
  return queryOptions({
    queryKey: [...qk.findings.detail(id), 'revisions'],
    queryFn: ({ signal }) =>
      call(api.GET('/v1/findings/{id}/revisions', { params: { path: { id }, query: { limit: 200 } }, signal }), S.FindingRevisionPage),
  });
}

export function findingEvidence(id: string) {
  return queryOptions({
    queryKey: [...qk.findings.detail(id), 'evidence'],
    queryFn: ({ signal }) => call(api.GET('/v1/findings/{id}/evidence', { params: { path: { id } }, signal }), S.EvidenceList),
  });
}

export function findingEntities(id: string) {
  return queryOptions({
    queryKey: [...qk.findings.detail(id), 'entities'],
    queryFn: ({ signal }) => call(api.GET('/v1/findings/{id}/entities', { params: { path: { id } }, signal }), S.RelatedEntities),
  });
}

export function findingObservations(id: string) {
  return queryOptions({
    queryKey: [...qk.findings.detail(id), 'observations'],
    queryFn: ({ signal }) =>
      call(api.GET('/v1/findings/{id}/observations', { params: { path: { id } }, signal }), S.ObservationPage),
  });
}

function newestFirst(p: S.DeliveryPage): S.DeliveryPage {
  return { ...p, items: [...p.items].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || a.event_id.localeCompare(b.event_id)) };
}

export function findingDeliveries(id: string) {
  return queryOptions({
    queryKey: [...qk.findings.detail(id), 'deliveries'],
    queryFn: ({ signal }) =>
      call(api.GET('/v1/findings/{id}/deliveries', { params: { path: { id }, query: { limit: 100 } }, signal }), S.DeliveryPage).then(newestFirst),
  });
}

export function findingFeedback(id: string) {
  return queryOptions({
    queryKey: [...qk.findings.detail(id), 'feedback'],
    queryFn: ({ signal }) => call(api.GET('/v1/findings/{id}/feedback', { params: { path: { id } }, signal }), S.FeedbackList),
  });
}

export function overview(params: { from?: string; pack?: string }) {
  return queryOptions({
    queryKey: qk.overview(params),
    queryFn: ({ signal }) => call(api.GET('/v1/overview', { params: { query: params }, signal }), S.Overview),
  });
}

export function coverage() {
  return queryOptions({
    queryKey: ['sources', 'coverage'],
    queryFn: ({ signal }) => call(api.GET('/v1/coverage', { signal }), S.CoverageResponse),
  });
}

export function health() {
  return queryOptions({
    queryKey: qk.health,
    queryFn: ({ signal }) => call(api.GET('/v1/health', { signal }), S.HealthResponse),
  });
}

export function sources() {
  return queryOptions({
    queryKey: qk.sources.all,
    queryFn: ({ signal }) => call(api.GET('/v1/sources', { signal }), S.SourceList),
  });
}

export function source(id: string) {
  return queryOptions({
    queryKey: qk.sources.detail(id),
    queryFn: ({ signal }) => call(api.GET('/v1/sources/{id}', { params: { path: { id } }, signal }), S.SourceView),
  });
}

export function packs() {
  return queryOptions({
    queryKey: qk.packs.all,
    queryFn: ({ signal }) => call(api.GET('/v1/packs', { signal }), S.PackList),
  });
}

export function pack(id: string) {
  return queryOptions({
    queryKey: qk.packs.detail(id),
    queryFn: ({ signal }) => call(api.GET('/v1/packs/{id}', { params: { path: { id } }, signal }), S.PackView),
  });
}

export function monitors() {
  return queryOptions({
    queryKey: qk.monitors.all,
    queryFn: ({ signal }) => call(api.GET('/v1/monitors', { signal }), S.MonitorList),
  });
}

export function monitor(id: string) {
  return queryOptions({
    queryKey: qk.monitors.detail(id),
    queryFn: ({ signal }) => call(api.GET('/v1/monitors/{id}', { params: { path: { id } }, signal }), S.MonitorView),
  });
}

export function outputs() {
  return queryOptions({
    queryKey: qk.outputs.all,
    queryFn: ({ signal }) => call(api.GET('/v1/outputs', { signal }), S.OutputList),
  });
}

export function deliveries(params: Omit<Query<'listDeliveries'>, 'limit' | 'cursor'>) {
  return queryOptions({
    queryKey: qk.deliveries.list(params),
    queryFn: ({ signal }) => call(api.GET('/v1/deliveries', { params: { query: { ...params, limit: 200 } }, signal }), S.DeliveryPage).then(newestFirst),
  });
}

export function entities(params: { type?: string; q?: string }) {
  return infiniteQueryOptions({
    queryKey: qk.entities.list(params),
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      orRestart(
        pageParam,
        call(
          api.GET('/v1/entities', { params: { query: { ...params, limit: 100, ...(pageParam ? { cursor: pageParam } : {}) } }, signal }),
          S.EntityPage,
        ),
      ),
    getNextPageParam: (last) => last.next_cursor ?? null,
  });
}

export function entity(type: string, id: string) {
  return queryOptions({
    queryKey: qk.entities.detail(type, id),
    queryFn: ({ signal }) => call(api.GET('/v1/entities/{type}/{id}', { params: { path: { type, id } }, signal }), S.EntityDetail),
  });
}

export function users() {
  return queryOptions({
    queryKey: qk.users,
    queryFn: ({ signal }) => call(api.GET('/v1/users', { params: { query: { limit: 200 } }, signal }), S.UserPage),
  });
}

export function tokens() {
  return queryOptions({
    queryKey: qk.tokens,
    queryFn: ({ signal }) => call(api.GET('/v1/tokens', { params: { query: { limit: 200 } }, signal }), S.ServiceTokenPage),
  });
}

export function currentConfig() {
  return queryOptions({
    queryKey: [...qk.config.all, 'current'],
    queryFn: ({ signal }) => call(api.GET('/v1/config', { signal }), S.CurrentConfig),
  });
}

export function configRevisions() {
  return queryOptions({
    queryKey: qk.config.revisions({}),
    queryFn: ({ signal }) => call(api.GET('/v1/config/revisions', { params: { query: { limit: 100 } }, signal }), S.ConfigRevisionPage),
  });
}

export function configRevision(revision: number) {
  return queryOptions({
    queryKey: qk.config.revision(String(revision)),
    queryFn: ({ signal }) =>
      call(api.GET('/v1/config/revisions/{revision}', { params: { path: { revision: String(revision) } }, signal }), S.ConfigRevisionDetail),
  });
}

export function audit(params: { actor?: string; action?: string; target?: string }) {
  return infiniteQueryOptions({
    queryKey: qk.audit.list(params),
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      call(api.GET('/v1/audit', { params: { query: { ...params, limit: 100, ...(pageParam ? { cursor: pageParam } : {}) } }, signal }), S.AuditPage),
    getNextPageParam: (last) => last.next_cursor ?? null,
  });
}

export function packsDisplay() {
  return queryOptions({
    queryKey: [...qk.packs.all, 'display'],
    queryFn: ({ signal }) => call(api.GET('/v1/packs/display', { signal }), S.PackDisplayList),
    staleTime: 5 * 60_000,
  });
}

export function configTypes(kind: 'sources' | 'outputs') {
  return queryOptions({
    queryKey: [kind, 'types'],
    queryFn: ({ signal }) =>
      kind === 'sources'
        ? call(api.GET('/v1/sources/types', { signal }), S.ConfigTypeList)
        : call(api.GET('/v1/outputs/types', { signal }), S.ConfigTypeList),
    staleTime: 10 * 60_000,
  });
}

export type InvestigationListParams = Omit<Query<'listInvestigations'>, 'limit' | 'cursor'>;

export function investigationsInfinite(params: InvestigationListParams) {
  return infiniteQueryOptions({
    queryKey: qk.investigations.list(params),
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      call(api.GET('/v1/investigations', { params: { query: { ...params, limit: 100, ...(pageParam ? { cursor: pageParam } : {}) } }, signal }), S.InvestigationPage),
    getNextPageParam: (last) => last.next_cursor ?? null,
  });
}

export function investigation(id: string) {
  return queryOptions({
    queryKey: qk.investigations.detail(id),
    queryFn: ({ signal }) => call(api.GET('/v1/investigations/{id}', { params: { path: { id } }, signal }), S.InvestigationDetail),
  });
}

export function approvals() {
  return queryOptions({
    queryKey: qk.approvals,
    queryFn: ({ signal }) => call(api.GET('/v1/escalations', { params: { query: { state: 'pending', limit: 200 } }, signal }), S.ApprovalPage),
  });
}

export function inferenceProviders() {
  return queryOptions({ queryKey: [...qk.inference.all, 'providers'], queryFn: ({ signal }) => call(api.GET('/v1/inference/providers', { signal }), S.ProviderList) });
}
export function inferenceRoles() {
  return queryOptions({ queryKey: [...qk.inference.all, 'roles'], queryFn: ({ signal }) => call(api.GET('/v1/inference/roles', { signal }), S.RoleList) });
}
export function inferencePolicies() {
  return queryOptions({ queryKey: [...qk.inference.all, 'policies'], queryFn: ({ signal }) => call(api.GET('/v1/inference/policies', { signal }), S.NamedDefinitionList) });
}
export function inferenceEscalationPolicies() {
  return queryOptions({
    queryKey: [...qk.inference.all, 'escalation-policies'],
    queryFn: ({ signal }) => call(api.GET('/v1/inference/escalation-policies', { signal }), S.NamedDefinitionList),
  });
}
export function inferenceConfig() {
  return queryOptions({ queryKey: [...qk.inference.all, 'config'], queryFn: ({ signal }) => call(api.GET('/v1/inference/config', { signal }), S.InferenceConfigState) });
}
export function inferenceHealth() {
  return queryOptions({ queryKey: [...qk.inference.all, 'health'], queryFn: ({ signal }) => call(api.GET('/v1/inference/health', { signal }), S.InferenceHealthResponse) });
}
export function inferenceUsage(params: Omit<Query<'getInferenceUsage'>, never>) {
  return queryOptions({
    queryKey: qk.inference.usage(params),
    queryFn: ({ signal }) => call(api.GET('/v1/inference/usage', { params: { query: params }, signal }), S.InferenceUsage),
  });
}

function cursorList<P extends { items: unknown[]; next_cursor?: string | null }>(queryKey: readonly unknown[], fetchPage: (cursor: string | null, signal: AbortSignal) => Promise<P>) {
  return infiniteQueryOptions({
    queryKey,
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => orRestart(pageParam, fetchPage(pageParam, signal)),
    getNextPageParam: (last) => last.next_cursor ?? null,
  });
}
const cur = (c: string | null) => (c ? { cursor: c } : {});

export function incidentsInfinite() {
  return cursorList(qk.incidents.list, (c, signal) => call(api.GET('/v1/incidents', { params: { query: { limit: 50, ...cur(c) } }, signal }), S.IncidentPage));
}

export function incident(id: string) {
  return queryOptions({
    queryKey: qk.incidents.detail(id),
    queryFn: ({ signal }) => call(api.GET('/v1/incidents/{id}', { params: { path: { id } }, signal }), S.IncidentDetail),
  });
}

export function knowledgeSources() {
  return queryOptions({
    queryKey: qk.knowledge.sources,
    queryFn: ({ signal }) => call(api.GET('/v1/knowledge/sources', { signal }), S.KnowledgeSourceList),
  });
}

export type FactStatus = 'proposed' | 'confirmed' | 'rejected';

export function factsInfinite(status: FactStatus) {
  return cursorList(qk.knowledge.facts(status), (c, signal) => call(api.GET('/v1/knowledge/facts', { params: { query: { status, limit: 100, ...cur(c) } }, signal }), S.EnvironmentFactPage));
}

export function casesInfinite() {
  return cursorList(qk.cases.list, (c, signal) => call(api.GET('/v1/cases', { params: { query: { limit: 50, ...cur(c) } }, signal }), S.CasePage));
}

/** By case id or finding id. */
export function caseRecord(id: string) {
  return queryOptions({
    queryKey: qk.cases.detail(id),
    queryFn: ({ signal }) => call(api.GET('/v1/cases/{id}', { params: { path: { id } }, signal }), S.Case),
  });
}
