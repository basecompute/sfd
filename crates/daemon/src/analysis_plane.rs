use async_trait::async_trait;
use serde_json::{Value, json};
use sfd_api::analysis::{
    AnalysisPlane, InferenceApplyOutcome, InferenceChange, InferenceConfigState, InferenceProposal,
    InferenceRuntime,
};
use sfd_api::control::{ChangeAuthor, ControlError, ValidationReport};
use sfd_contracts::common::TimeRange;
use sfd_contracts::{EscalationId, InvestigationId, ReasonCode};
use sfd_inference::InferenceConfig;
use sfd_investigation::InvestigationError;
use sfd_investigation::ops::{
    DecisionOutcome, EscalationRequestOutcome, InvestigationList, InvestigationView,
    MetricsSnapshot, StartOutcome, StartRequest,
};
use sfd_state::{CancelOutcome, InvestigationCursor, InvestigationFilter};

use crate::control::Control;

fn map(e: InvestigationError) -> ControlError {
    match e {
        InvestigationError::NotFound(m) => ControlError::NotFound {
            kind: "investigation".into(),
            id: m,
        },
        InvestigationError::Invalid(m) | InvestigationError::Forbidden(m) => {
            ControlError::Invalid(Box::new(ValidationReport {
                valid: false,
                base_revision: None,
                issues: vec![sfd_api::control::ValidationIssue {
                    level: sfd_api::control::IssueLevel::Error,
                    path: "investigation".into(),
                    message: m,
                }],
                changes: Vec::new(),
                coverage_impact: Default::default(),
                restart_required: false,
            }))
        }
        InvestigationError::Conflict(m) => ControlError::Unavailable(m),
        other => ControlError::Internal(other.to_string()),
    }
}

fn no_orchestrator() -> ControlError {
    ControlError::NotSupported(
        "investigations are not running (no `inference` section, or `investigations.enabled: \
         false`)"
            .into(),
    )
}

fn no_gateway() -> ControlError {
    ControlError::NotSupported("no inference is configured (no `inference` section)".into())
}

fn changed_inference(current: &Value, change: &InferenceChange) -> Result<Value, String> {
    let cfg = if current.is_null() {
        InferenceConfig::default()
    } else {
        InferenceConfig::from_value(current.clone()).map_err(|e| e.to_string())?
    };
    fn parse<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
        serde_json::from_value(v.clone()).map_err(|e| e.to_string())
    }
    let next = match change {
        InferenceChange::PutProvider { id, definition } => {
            cfg.with_provider(id, parse(definition)?)
        }
        InferenceChange::PatchProvider { id, patch } => cfg
            .patch_provider(id, &parse(patch)?)
            .map_err(|e| e.to_string())?,
        InferenceChange::PutRole { id, definition } => cfg.with_role(id, parse(definition)?),
        InferenceChange::PutPolicy { id, definition } => cfg.with_policy(id, parse(definition)?),
        InferenceChange::PutEscalationPolicy { id, definition } => {
            if id != "default" {
                return Err(format!(
                    "the runtime has one escalation policy, `default` (not {id:?})"
                ));
            }
            sfd_investigation::EscalationConfig::from_value(definition.clone())
                .map_err(|e| e.to_string())?;
            let mut c = cfg;
            c.escalation = Some(definition.clone());
            c
        }
    };
    serde_json::to_value(next).map_err(|e| e.to_string())
}

impl Control {
    fn orchestrator(&self) -> Option<sfd_investigation::Orchestrator> {
        self.active().orchestrator.clone()
    }

    fn gateway(&self) -> Option<sfd_inference::InferenceGateway> {
        self.active().gateway.clone()
    }

    async fn inference_document(
        &self,
        proposal: &InferenceProposal,
    ) -> Result<(Value, Option<u64>), ControlError> {
        let (rev, doc) = self.current_document().await?;
        if proposal.base_revision != rev {
            return Err(ControlError::Conflict { current: rev });
        }
        let current = doc.get("inference").cloned().unwrap_or(Value::Null);
        let next = changed_inference(&current, &proposal.change).map_err(|m| {
            ControlError::Invalid(Box::new(ValidationReport {
                valid: false,
                base_revision: rev,
                issues: vec![sfd_api::control::ValidationIssue {
                    level: sfd_api::control::IssueLevel::Error,
                    path: "inference".into(),
                    message: m,
                }],
                changes: Vec::new(),
                coverage_impact: Default::default(),
                restart_required: false,
            }))
        })?;
        let mut doc = doc;
        doc["inference"] = next;
        Ok((doc, rev))
    }
}

#[async_trait]
impl AnalysisPlane for Control {
    async fn knowledge_sources(&self) -> Option<Vec<sfd_api::analysis::KnowledgeSourceSettings>> {
        let k = self.active().knowledge.clone()?;
        let status = k.status().await.ok()?;
        Some(
            status
                .into_iter()
                .map(|s| sfd_api::analysis::KnowledgeSourceSettings {
                    id: s.id,
                    kind: s.kind,
                    enabled: s.enabled,
                    mode: s.mode,
                    max_classification: sfd_contracts::Classification::from(s.max_classification)
                        .as_str()
                        .to_owned(),
                    stale: s.stale,
                    reachable: (s.breaker.is_some() || !s.egress.is_empty()).then(|| {
                        s.egress_blocked.is_none() && s.breaker.as_deref() != Some("open")
                    }),
                    breaker: s.breaker,
                    refreshable: s.refreshable,
                })
                .collect(),
        )
    }

    async fn refresh_knowledge_source(
        &self,
        source_id: &str,
    ) -> Result<sfd_api::analysis::KnowledgeRefresh, ControlError> {
        let k = self.active().knowledge.clone().ok_or_else(|| {
            ControlError::NotSupported(
                "no knowledge sources are configured (no `knowledge` section)".into(),
            )
        })?;
        match k.refresh(source_id).await {
            Ok(report) => Ok(sfd_api::analysis::KnowledgeRefresh {
                source_id: source_id.to_owned(),
                refreshed: report.is_some(),
                outcome: report.as_ref().map(|r| r.outcome.clone()),
                records: report.as_ref().map(|r| r.records),
            }),
            Err(sfd_knowledge::KnowledgeError::UnknownSource(_)) => Err(ControlError::NotFound {
                kind: "knowledge source".into(),
                id: source_id.to_owned(),
            }),
            Err(e) => Err(ControlError::Unavailable(e.to_string())),
        }
    }

    fn investigations_available(&self) -> bool {
        self.orchestrator().is_some()
    }

    async fn list_investigations(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
    ) -> Result<InvestigationList, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.list(filter, after, limit, sampled_only)
            .await
            .map_err(map)
    }

    async fn list_investigations_cleared(
        &self,
        filter: &InvestigationFilter,
        after: Option<&InvestigationCursor>,
        limit: u32,
        sampled_only: bool,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<InvestigationList, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.list_cleared(filter, after, limit, sampled_only, max)
            .await
            .map_err(map)
    }

    async fn get_investigation(
        &self,
        id: &InvestigationId,
    ) -> Result<Option<InvestigationView>, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.get(id).await.map_err(map)
    }

    async fn start_investigation(
        &self,
        request: StartRequest,
        by: &str,
    ) -> Result<StartOutcome, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.start(request, by).await.map_err(map)
    }

    async fn cancel_investigation(
        &self,
        id: &InvestigationId,
        actor: &str,
    ) -> Result<CancelOutcome, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.cancel(id, actor).await.map_err(map)
    }

    async fn request_escalation(
        &self,
        id: &InvestigationId,
        by: &str,
    ) -> Result<EscalationRequestOutcome, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.request_escalation(id, by).await.map_err(map)
    }

    async fn decide_escalation(
        &self,
        escalation_id: &EscalationId,
        approve: bool,
        actor: &str,
        reason_codes: Vec<ReasonCode>,
        comment: Option<String>,
    ) -> Result<DecisionOutcome, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.decide(escalation_id, approve, actor, reason_codes, comment)
            .await
            .map_err(map)
    }

    async fn investigation_metrics(
        &self,
        range: TimeRange,
    ) -> Result<MetricsSnapshot, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.metrics(range).await.map_err(map)
    }

    async fn investigation_metrics_cleared(
        &self,
        range: TimeRange,
        max: sfd_contracts::EffectiveClassification,
    ) -> Result<sfd_investigation::ops::ClearedInvestigationMetrics, ControlError> {
        let o = self.orchestrator().ok_or_else(no_orchestrator)?;
        o.investigation_metrics_cleared(range, max)
            .await
            .map_err(map)
    }

    fn inference_available(&self) -> bool {
        self.gateway().is_some()
    }

    async fn providers(&self) -> Result<Vec<sfd_inference::gateway::ProviderView>, ControlError> {
        Ok(self.gateway().ok_or_else(no_gateway)?.providers_view())
    }

    async fn roles(&self) -> Result<Vec<sfd_inference::admin::RoleView>, ControlError> {
        Ok(self.gateway().ok_or_else(no_gateway)?.roles_view())
    }

    async fn inference_config(&self) -> Result<InferenceConfigState, ControlError> {
        let gw = self.gateway().ok_or_else(no_gateway)?;
        let view = gw.config_view();
        let (_, doc) = self.current_document().await?;
        Ok(InferenceConfigState {
            revision: view.revision.to_string(),
            document: doc.get("inference").cloned().unwrap_or(Value::Null),
            limits: serde_json::to_value(view.limits).unwrap_or_default(),
            network_mode: serde_json::to_value(view.network_mode)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
        })
    }

    async fn test_provider(
        &self,
        id: &str,
        proposed: Option<&Value>,
    ) -> Result<sfd_inference::gateway::ProviderTestReport, ControlError> {
        let gw = self.gateway().ok_or_else(no_gateway)?;
        let r = match proposed {
            None => gw.test_provider(id).await,
            Some(p) => {
                let cfg = serde_json::from_value(p.clone())
                    .map_err(|e| ControlError::Unavailable(format!("provider definition: {e}")))?;
                gw.test_provider_config(id, &cfg).await
            }
        };
        r.map_err(|e| match e {
            sfd_inference::InferenceFailure::NoEligibleRoute { .. } => ControlError::NotFound {
                kind: "provider".into(),
                id: id.into(),
            },
            other => ControlError::Unavailable(other.to_string()),
        })
    }

    async fn test_provider_with_credential(
        &self,
        id: &str,
        proposed: &Value,
    ) -> Result<sfd_inference::gateway::ProviderTestReport, ControlError> {
        let gw = self.gateway().ok_or_else(no_gateway)?;
        let cfg = serde_json::from_value(proposed.clone())
            .map_err(|e| ControlError::Unavailable(format!("provider definition: {e}")))?;
        gw.test_provider_config_with_credential(id, &cfg)
            .await
            .map_err(|e| match e {
                sfd_inference::InferenceFailure::NoEligibleRoute { .. } => ControlError::NotFound {
                    kind: "provider".into(),
                    id: id.into(),
                },
                other => ControlError::Unavailable(other.to_string()),
            })
    }

    async fn validate_inference(
        &self,
        proposal: &InferenceProposal,
    ) -> Result<sfd_inference::admin::ValidationReport, ControlError> {
        let (doc, _) = match self.inference_document(proposal).await {
            Ok(x) => x,
            Err(ControlError::Invalid(r)) => {
                return Ok(sfd_inference::admin::ValidationReport {
                    valid: false,
                    errors: r
                        .issues
                        .iter()
                        .map(|i| sfd_inference::admin::ConfigIssue {
                            path: i.path.clone(),
                            message: i.message.clone(),
                        })
                        .collect(),
                    warnings: Vec::new(),
                    routes: Vec::new(),
                    coverage: Vec::new(),
                });
            }
            Err(e) => return Err(e),
        };
        let cfg = InferenceConfig::from_value(doc["inference"].clone())
            .map_err(|e| ControlError::Internal(e.to_string()))?;
        match self.gateway() {
            Some(gw) => Ok(gw.validate_config(&cfg).await),
            None => {
                let c = crate::config::DaemonConfig::from_document(&doc)
                    .map_err(|e| ControlError::Internal(e.to_string()))?;
                let deps =
                    crate::analysis::gateway_deps(&c, self.tenant(), self.store(), self.clock())
                        .map_err(ControlError::Unavailable)?;
                Ok(sfd_inference::admin::validate_config_with(&deps, &cfg).await)
            }
        }
    }

    async fn apply_inference(
        &self,
        proposal: &InferenceProposal,
        author: &ChangeAuthor,
    ) -> Result<InferenceApplyOutcome, ControlError> {
        let (doc, rev) = self.inference_document(proposal).await?;
        let outcome = self
            .apply_document(doc, rev, author)
            .await
            .map_err(|e| match e {
                ControlError::Invalid(_) => ControlError::Invalid(Box::new(ValidationReport {
                    valid: false,
                    base_revision: rev,
                    issues: Vec::new(),
                    changes: Vec::new(),
                    coverage_impact: Default::default(),
                    restart_required: false,
                })),
                other => other,
            })?;
        Ok(InferenceApplyOutcome {
            revision: outcome.revision,
            activation: outcome.activation,
            message: outcome.message,
            warnings: outcome
                .report
                .issues
                .iter()
                .filter(|i| i.level == sfd_api::control::IssueLevel::Warning)
                .map(|i| format!("{}: {}", i.path, i.message))
                .collect(),
        })
    }

    async fn inference_runtime(&self) -> Result<InferenceRuntime, ControlError> {
        let gw = self.gateway().ok_or_else(no_gateway)?;
        Ok(InferenceRuntime {
            providers: serde_json::to_value(gw.health_snapshot()).unwrap_or_default(),
            scheduler: serde_json::to_value(gw.scheduler_snapshot()).unwrap_or(json!({})),
        })
    }
}
