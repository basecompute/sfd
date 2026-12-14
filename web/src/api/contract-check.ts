/** Compile-time contract check: every response the UI validates with Zod must accept what the OpenAPI document says the server sends. */
import type { z } from 'zod';
import type { components } from './schema.gen';
import type * as S from './schemas';

type C = components['schemas'];
type Accepts<Schema extends z.ZodType, Wire> = Wire extends z.input<Schema> ? true : { error: 'contract drift'; wire: Wire; accepts: z.input<Schema> };
type Assert<T extends true> = T;

export type ContractChecks = [
  Assert<Accepts<typeof S.Finding, C['Finding']>>,
  Assert<Accepts<typeof S.FindingPage, C['FindingPage']>>,
  Assert<Accepts<typeof S.FindingDetail, C['FindingDetail']>>,
  Assert<Accepts<typeof S.FindingRevisionPage, C['FindingRevisionPage']>>,
  Assert<Accepts<typeof S.RevisionChangeSummary, C['RevisionChangeSummary']>>,
  Assert<Accepts<typeof S.FeedbackList, C['FeedbackList']>>,
  Assert<Accepts<typeof S.Feedback, C['Feedback']>>,
  Assert<Accepts<typeof S.EvidenceList, C['EvidenceList']>>,
  Assert<Accepts<typeof S.EntityPage, C['EntityPage']>>,
  Assert<Accepts<typeof S.EntityDetail, C['EntityDetail']>>,
  Assert<Accepts<typeof S.RelatedEntities, C['RelatedEntities']>>,
  Assert<Accepts<typeof S.ObservationPage, C['ObservationPage']>>,
  Assert<Accepts<typeof S.HealthResponse, C['HealthResponse']>>,
  Assert<Accepts<typeof S.CoverageResponse, C['CoverageResponse']>>,
  Assert<Accepts<typeof S.PackList, C['PackList']>>,
  Assert<Accepts<typeof S.PackView, C['PackView']>>,
  Assert<Accepts<typeof S.MonitorList, C['MonitorList']>>,
  Assert<Accepts<typeof S.MonitorView, C['MonitorView']>>,
  Assert<Accepts<typeof S.SourceList, C['SourceList']>>,
  Assert<Accepts<typeof S.SourceView, C['SourceView']>>,
  Assert<Accepts<typeof S.SourceTestResult, C['SourceTestResult']>>,
  Assert<Accepts<typeof S.OutputList, C['OutputList']>>,
  Assert<Accepts<typeof S.OutputTestResult, C['OutputTestResult']>>,
  Assert<Accepts<typeof S.DeliveryPage, C['DeliveryPage']>>,
  Assert<Accepts<typeof S.DeliveryRetryResult, C['DeliveryRetryResult']>>,
  Assert<Accepts<typeof S.Overview, C['OverviewResponse']>>,
  Assert<Accepts<typeof S.SetupStatus, C['SetupStatus']>>,
  Assert<Accepts<typeof S.Session, C['SessionInfo']>>,
  Assert<Accepts<typeof S.UserPage, C['UserPage']>>,
  Assert<Accepts<typeof S.User, C['UserDto']>>,
  Assert<Accepts<typeof S.ServiceTokenPage, C['ServiceTokenPage']>>,
  Assert<Accepts<typeof S.CreatedToken, C['CreatedToken']>>,
  Assert<Accepts<typeof S.ConfigWriteResult, C['ConfigWriteResult']>>,
  Assert<Accepts<typeof S.ConfigRevisionPage, C['ConfigRevisionPage']>>,
  Assert<Accepts<typeof S.ConfigRevisionDetail, C['ConfigRevisionDetail']>>,
  Assert<Accepts<typeof S.CurrentConfig, C['CurrentConfig']>>,
  Assert<Accepts<typeof S.ApplyOutcome, C['ApplyOutcome']>>,
  Assert<Accepts<typeof S.AuditPage, C['AuditPage']>>,
  Assert<Accepts<typeof S.AuditVerification, C['AuditVerification']>>,
  Assert<Accepts<typeof S.PackDisplayList, C['PackDisplayList']>>,
  Assert<Accepts<typeof S.ExternalLinks, C['ExternalLinks']>>,
  Assert<Accepts<typeof S.EgressPolicy, C['EgressPolicyView']>>,
  Assert<Accepts<typeof S.EgressWriteResult, C['EgressWriteResult']>>,
  Assert<Accepts<typeof S.CurrentConfig, C['CurrentConfig']>>,
  Assert<Accepts<typeof S.Capabilities, C['Capabilities']>>,
  Assert<Accepts<typeof S.Session, C['SessionInfo']>>,
  Assert<Accepts<typeof S.ConfigTypeList, C['ConfigTypeList']>>,
  Assert<Accepts<typeof S.SyntheticCheckResult, C['SyntheticCheckResult']>>,
  Assert<Accepts<typeof S.ValidationReport, C['ValidationReport']>>,
  Assert<Accepts<typeof S.FindingOrigin, C['FindingOrigin']>>,
  Assert<Accepts<typeof S.InvestigationPage, C['InvestigationPage']>>,
  Assert<Accepts<typeof S.InvestigationDetail, C['InvestigationDetail']>>,
  Assert<Accepts<typeof S.StageList, C['StageList']>>,
  Assert<Accepts<typeof S.ApprovalPage, C['ApprovalPage']>>,
  Assert<Accepts<typeof S.DecisionResult, C['DecisionResult']>>,
  Assert<Accepts<typeof S.EscalationRequestResult, C['EscalationRequestResult']>>,
  Assert<Accepts<typeof S.StartInvestigationResult, C['StartInvestigationResult']>>,
  Assert<Accepts<typeof S.CancelInvestigationResult, C['CancelInvestigationResult']>>,
  Assert<Accepts<typeof S.ProviderList, C['ProviderList']>>,
  Assert<Accepts<typeof S.RoleList, C['RoleList']>>,
  Assert<Accepts<typeof S.NamedDefinitionList, C['NamedDefinitionList']>>,
  Assert<Accepts<typeof S.InferenceConfigState, C['InferenceConfigState']>>,
  Assert<Accepts<typeof S.InferenceWriteResult, C['InferenceWriteResult']>>,
  Assert<Accepts<typeof S.InferenceUsage, C['InferenceUsageResponse']>>,
  Assert<Accepts<typeof S.InferenceHealthResponse, C['InferenceHealthResponse']>>,
  Assert<Accepts<typeof S.Disposition, C['Disposition']>>,
  Assert<Accepts<typeof S.DispositionOutcome, C['DispositionOutcome']>>,
  Assert<Accepts<typeof S.Swarm, C['Swarm']>>,
  Assert<Accepts<typeof S.IncidentPage, C['IncidentPage']>>,
  Assert<Accepts<typeof S.IncidentDetail, C['IncidentDetail']>>,
  Assert<Accepts<typeof S.KnowledgeSourceList, C['KnowledgeSourceList']>>,
  Assert<Accepts<typeof S.KnowledgeRefresh, C['KnowledgeRefresh']>>,
  Assert<Accepts<typeof S.EnvironmentFactPage, C['EnvironmentFactPage']>>,
  Assert<Accepts<typeof S.EnvironmentFact, C['EnvironmentFact']>>,
  Assert<Accepts<typeof S.CasePage, C['CasePage']>>,
  Assert<Accepts<typeof S.Case, C['Case']>>,
];

/** The live event tail is parsed by hand (cheaply, field by field, never retaining whole messages; see src/live-events). */
export type TailFieldsRead = [
  Pick<C['TailBatch'], 'backfill' | 'items'>,
  Pick<
    C['TailEventView'],
    'event_id' | 'source_id' | 'kind' | 'event_time' | 'ingest_time' | 'entities' | 'timeliness' | 'classification' | 'attributes' | 'attributes_preview' | 'attributes_truncated' | 'original_size_bytes' | 'loop_guard'
  >,
  Pick<C['TailEntity'], 'type' | 'id'>,
  Pick<
    C['TailStatusView'],
    'elapsed_seconds' | 'matched' | 'delivered' | 'dropped' | 'sampling_ratio' | 'source_rate_per_second' | 'source_total_rate_per_second' | 'delivered_rate_per_second'
  >,
  Pick<C['TailReady'], 'limits'>,
  Pick<C['EventTailLimits'], 'max_events_per_second'>,
];

type PermissionKeys = keyof C['Permissions'];
export type PermissionsMatch = [Assert<S.Permission extends PermissionKeys ? true : false>, Assert<PermissionKeys extends S.Permission ? true : false>];
