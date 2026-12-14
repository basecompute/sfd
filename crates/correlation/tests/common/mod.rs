#![allow(dead_code)]

use chrono::{DateTime, Utc};
use serde_json::Value;
use sfd_contracts::{Observation, Severity};
use sfd_correlation::testing::{CorrelationHarness, at, observation, plus_min};
use sfd_correlation::{CorrelationDefinition, DeclarativeCorrelator};

pub const ACCOUNT_COMPROMISE: &str = include_str!("../fixtures/account_compromise.yaml");
pub const PROCESS_FILE: &str = include_str!("../fixtures/process_and_file_access.yaml");

pub fn def(yaml: &str) -> CorrelationDefinition {
    CorrelationDefinition::from_yaml_str(yaml).expect("fixture parses")
}

pub fn harness(d: CorrelationDefinition) -> CorrelationHarness {
    CorrelationHarness::declarative(vec![
        DeclarativeCorrelator::from_definition(d).expect("valid"),
    ])
    .expect("harness")
}

pub fn t0() -> DateTime<Utc> {
    at("2026-12-12T06:00:00Z")
}

pub fn m(min: i64) -> DateTime<Utc> {
    plus_min(t0(), min)
}

pub struct Scenario {
    pub login: Observation,
    pub process: Observation,
    pub docs: Observation,
    pub outbound: Observation,
}

pub fn scenario(login: i64, process: i64, docs: i64, outbound: i64) -> Scenario {
    Scenario {
        login: observation("obs_login")
            .detector("idp-anomaly")
            .signal("identity.login.unfamiliar_device")
            .entity("account", "alice")
            .entity("host", "ws-17")
            .at(m(login))
            .build(),
        process: observation("obs_process")
            .detector("edr-process")
            .signal("endpoint.process.unusual")
            .entity("host", "ws-17")
            .at(m(process))
            .build(),
        docs: observation("obs_docs")
            .detector("file-audit")
            .signal("file.access.abnormal_volume")
            .entity("account", "alice")
            .window(m(docs), m(docs + 10))
            .build(),
        outbound: observation("obs_outbound")
            .detector("netflow-volume")
            .signal("network.outbound.unusual")
            .entity("host", "ws-17")
            .window(m(outbound), m(outbound + 10))
            .severity(Severity::High)
            .build(),
    }
}

impl Scenario {
    pub fn all(&self) -> Vec<Observation> {
        vec![
            self.login.clone(),
            self.process.clone(),
            self.docs.clone(),
            self.outbound.clone(),
        ]
    }
}

pub fn corr(o: &Observation) -> &Value {
    &o.attributes["correlation"]
}

pub fn refs(o: &Observation) -> Vec<&str> {
    o.observation_refs.iter().map(|r| r.as_str()).collect()
}

pub const CROSS_TYPE: &str = include_str!("../fixtures/account_host_activity.yaml");
