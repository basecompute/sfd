#![allow(dead_code)]

pub mod fake;
pub mod raw;

use chrono::{TimeZone, Utc};
use serde_json::{Map, Value, json};
use sfd_connectors::egress::{EgressGuard, EgressPolicy, EgressPolicyConfig, StaticResolver};
use sfd_connectors::{AddressClass, EgressRuleConfig, InMemorySecretResolver, NetworkMode};
use sfd_contracts::{
    Classification, ConfigRevision, EvidenceId, ManualClock, ProviderId, SharedClock, TenantId,
};
use sfd_inference::budget::TokioMonotonic;
use sfd_inference::config::InferenceConfig;
use sfd_inference::gateway::{GatewayDeps, InferenceGateway};
use sfd_inference::mock::MockProvider;
use sfd_inference::{ContentPart, InferenceProvider, PartSource};
use sfd_state::Store;
use std::net::IpAddr;
use std::sync::Arc;

pub fn tenant() -> TenantId {
    TenantId::new("acme").unwrap()
}

pub fn rev(s: &str) -> ConfigRevision {
    ConfigRevision::new(s).unwrap()
}

pub fn pid(s: &str) -> ProviderId {
    ProviderId::new(s).unwrap()
}

pub fn evidence(n: u32) -> EvidenceId {
    EvidenceId::new(format!("ev_{n:03}")).unwrap()
}

pub fn ev_part(text: &str, c: Classification, n: u32) -> ContentPart {
    ContentPart::text(
        text,
        c,
        PartSource::Evidence {
            evidence_id: evidence(n),
        },
    )
}

pub fn fields_part(fields: Value, c: Classification, n: u32) -> ContentPart {
    let m: Map<String, Value> = fields.as_object().unwrap().clone();
    ContentPart::fields(
        m,
        c,
        PartSource::Evidence {
            evidence_id: evidence(n),
        },
    )
}

pub fn prompt(text: &str) -> ContentPart {
    ContentPart::text(
        text,
        Classification::Public,
        PartSource::static_prompt("test"),
    )
}

pub struct Env {
    pub clock: ManualClock,
    pub store: Store,
    pub resolver: Arc<StaticResolver>,
    pub secrets: Arc<InMemorySecretResolver>,
    pub mode: NetworkMode,
    pub loopback_ports: Vec<u16>,
}

pub fn rule(host: &str, class: AddressClass, ports: Vec<u16>) -> EgressRuleConfig {
    EgressRuleConfig {
        host: Some(host.into()),
        cidr: None,
        ports,
        class,
        allow_plaintext: false,
    }
}

impl Env {
    pub async fn new(mode: NetworkMode) -> Self {
        let clock = ManualClock::new(Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap());
        let shared: SharedClock = Arc::new(clock.clone());
        let store = Store::open_temporary(shared).await.unwrap();
        let resolver = Arc::new(StaticResolver::new());
        resolver.set("local.test", vec![IpAddr::from([127, 0, 0, 1])]);
        resolver.set("dc.test", vec![IpAddr::from([10, 0, 0, 5])]);
        resolver.set("hosted.test", vec![IpAddr::from([8, 8, 8, 8])]);
        Self {
            clock,
            store,
            resolver,
            secrets: Arc::new(InMemorySecretResolver::new()),
            mode,
            loopback_ports: Vec::new(),
        }
    }

    pub fn guard(&self) -> Arc<EgressGuard> {
        let mut allow = vec![
            rule("local.test", AddressClass::Loopback, vec![8453]),
            rule("dc.test", AddressClass::Private, vec![]),
            rule("hosted.test", AddressClass::Public, vec![]),
        ];
        if !self.loopback_ports.is_empty() {
            allow.push(rule(
                "127.0.0.1",
                AddressClass::Loopback,
                self.loopback_ports.clone(),
            ));
        }
        let policy = EgressPolicy::from_config(&EgressPolicyConfig {
            network_mode: self.mode,
            allow,
        })
        .unwrap();
        Arc::new(EgressGuard::new(policy, self.resolver.clone()))
    }

    pub fn deps(&self) -> GatewayDeps {
        GatewayDeps {
            tenant: tenant(),
            store: self.store.clone(),
            clock: Arc::new(self.clock.clone()),
            egress: self.guard(),
            secrets: self.secrets.clone(),
            monotonic: Arc::new(TokioMonotonic::new()),
        }
    }

    pub async fn gateway(
        &self,
        yaml: &str,
        overrides: Vec<(&str, Arc<dyn InferenceProvider>)>,
    ) -> InferenceGateway {
        self.try_gateway(yaml, overrides).await.unwrap()
    }

    pub async fn try_gateway(
        &self,
        yaml: &str,
        overrides: Vec<(&str, Arc<dyn InferenceProvider>)>,
    ) -> Result<InferenceGateway, sfd_inference::ActivationError> {
        let cfg = InferenceConfig::from_yaml(yaml).unwrap();
        let mut b = InferenceGateway::builder(self.deps());
        for (id, p) in overrides {
            b = b.provider_override(id, p);
        }
        b.build(cfg, rev("r1")).await.map(|(g, _)| g)
    }
}

pub fn mock(id: &str, models: &[(&str, &[sfd_inference::Capability])]) -> Arc<MockProvider> {
    let mut m = MockProvider::new(pid(id));
    for (model, caps) in models {
        m = m.with_model(model, caps.iter().copied(), Some(100_000));
    }
    Arc::new(m)
}

pub use sfd_inference::Capability::{
    Embeddings as EMB, Generation as GEN, Reranking as RER, StructuredOutput as SO,
    ToolCalling as TOOLS,
};

pub const ALL: &[sfd_inference::Capability] = &[GEN, SO, TOOLS, EMB, RER];

pub fn three_zone_yaml(extra_roles: &str, policies: &str, budgets: &str) -> String {
    let opt = |s: &str| {
        if s.trim().is_empty() {
            " {}".to_owned()
        } else {
            format!("\n{s}")
        }
    };
    let (extra_roles, policies, budgets) = (opt(extra_roles), opt(policies), opt(budgets));
    format!(
        r#"
providers:
  local:
    type: superfluid
    endpoint: http://local.test:8453
    trust_zone: local
    enabled: true
  datacentre:
    type: openai-compatible
    endpoint: https://dc.test/v1
    trust_zone: private-datacentre
    enabled: true
    models:
      dc-model: {{capabilities: [generation, structured-output, tool-calling, embeddings, reranking]}}
  hosted:
    type: anthropic
    endpoint: https://hosted.test
    trust_zone: external-hosted
    enabled: true
    models:
      frontier: {{capabilities: [generation, structured-output, tool-calling, embeddings, reranking]}}
    pricing:
      frontier: {{input_usd_per_mtok: 3.0, output_usd_per_mtok: 15.0}}
roles:{extra_roles}
policies:{policies}
budgets:{budgets}
"#
    )
}

pub fn three_mocks() -> (Arc<MockProvider>, Arc<MockProvider>, Arc<MockProvider>) {
    (
        mock("local", &[("small", ALL)]),
        mock("datacentre", &[("dc-model", ALL)]),
        mock("hosted", &[("frontier", ALL)]),
    )
}

pub fn overrides(
    l: &Arc<MockProvider>,
    d: &Arc<MockProvider>,
    h: &Arc<MockProvider>,
) -> Vec<(&'static str, Arc<dyn InferenceProvider>)> {
    vec![
        ("local", l.clone() as Arc<dyn InferenceProvider>),
        ("datacentre", d.clone() as Arc<dyn InferenceProvider>),
        ("hosted", h.clone() as Arc<dyn InferenceProvider>),
    ]
}

pub fn schema_json() -> Value {
    json!({
        "type": "object",
        "properties": {"decision": {"type": "string", "enum": ["dismiss", "emit_finding"]}},
        "required": ["decision"],
        "additionalProperties": false
    })
}

pub async fn local_superfluid_serves(models: &[&str]) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
    else {
        return false;
    };
    let Ok(resp) = client.get("http://127.0.0.1:8453/v1/models").send().await else {
        return false;
    };
    let Ok(body) = resp.text().await else {
        return false;
    };
    models.iter().all(|m| body.contains(&format!("\"{m}\"")))
}
