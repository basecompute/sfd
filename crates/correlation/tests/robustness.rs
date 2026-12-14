//! Bounded work, lookback, tenant isolation, graph validation, registry and definition validation.

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use common::*;
use serde_json::json;
use sfd_contracts::{ManualClock, Observation, TenantId};
use sfd_correlation::testing::{MemoryObservations, MemoryState, observation};
use sfd_correlation::{
    CorrelationDefinition, CorrelationError, CorrelatorRegistry, DeclarativeCorrelator,
    build_correlator, evaluation_order,
};
use sfd_plugins::{Correlator, CorrelatorInput, ObservationLookup, ObservationQuery, PluginError};

#[tokio::test]
async fn burst_for_one_host_is_bounded_and_counted() {
    let mut h = harness(def(PROCESS_FILE));
    let mut batch: Vec<Observation> = (0..600)
        .map(|k| {
            let mut o = observation(&format!("obs_p{k:04}"))
                .detector("edr")
                .signal("endpoint.process.unusual")
                .entity("host", "h1")
                .at(m(0))
                .build();
            o.window.start += chrono::Duration::milliseconds(k * 400);
            o.window.end = o.window.start;
            o
        })
        .collect();
    batch.push(
        observation("obs_f")
            .detector("fim")
            .signal("file.access.abnormal_volume")
            .entity("host", "h1")
            .at(m(5))
            .build(),
    );
    let out = h.ingest(batch).await.unwrap();
    assert_eq!(out.len(), 1, "one incident, not one composite per process");
    let stats = h.stats("host-process-file");
    assert!(stats.candidates_capped > 0, "{stats:?}");
    assert!(
        stats.queries_truncated > 0,
        "600 rows exceed the 256 limit: {stats:?}"
    );
    assert!(
        stats.evaluations_skipped > 500,
        "dropped burst members are not re-evaluated: {stats:?}"
    );
    assert!(stats.evaluations < 50, "{stats:?}");
    let queries = h.store.queries().len();
    assert!(queries < 50, "{queries} lookups for 601 inputs");
    assert!(h.store.queries().iter().all(|q| q.limit == 256));
}

#[tokio::test]
async fn lookups_never_exceed_max_lookback() {
    let d = def(ACCOUNT_COMPROMISE);
    let lookback = d.compile().unwrap().descriptor().max_lookback;
    let mut h = harness(d);
    let s = scenario(0, 15, 30, 50);
    let maint = observation("obs_maint")
        .signal("ops.maintenance_window")
        .entity("host", "ws-17")
        .window(m(-600), m(600))
        .build();
    for o in s.all().into_iter().chain([maint]) {
        let (start, end) = (o.window.start, o.window.end);
        h.store.clear_queries();
        h.ingest(vec![o]).await.unwrap();
        assert!(!h.store.queries().is_empty());
        for q in h.store.queries() {
            assert!(q.window.start >= start - lookback, "{q:?}");
            assert!(q.window.end <= end + lookback, "{q:?}");
            assert!(q.limit <= 256);
            assert!(q.entity.is_some());
        }
    }
}

#[tokio::test]
async fn other_tenants_observations_are_never_referenced() {
    let mut h = harness(def(ACCOUNT_COMPROMISE));
    for o in scenario(0, 15, 30, 50).all() {
        let mut b = o.clone();
        b.tenant_id = TenantId::new("tenant_b").unwrap();
        b.observation_id =
            sfd_contracts::ObservationId::new(format!("{}_b", o.observation_id.as_str())).unwrap();
        h.store.insert(b);
    }
    let s = scenario(0, 15, 30, 50);
    // Only the login of tenant A: tenant B's process and outbound must not complete it.
    let out = h.ingest(vec![s.login.clone()]).await.unwrap();
    assert!(out.is_empty());
    let out = h.ingest(vec![s.process, s.outbound]).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].tenant_id.as_str(), "tenant_a");
    assert!(refs(&out[0]).iter().all(|r| !r.ends_with("_b")));
}

struct LeakyLookup(Vec<Observation>);

#[async_trait]
impl ObservationLookup for LeakyLookup {
    async fn find(&mut self, q: &ObservationQuery) -> Result<Vec<Observation>, PluginError> {
        Ok(self
            .0
            .iter()
            .filter(|o| MemoryObservations::matches(q, o))
            .cloned()
            .collect())
    }
}

#[tokio::test]
async fn a_cross_tenant_lookup_result_fails_the_batch() {
    let c = DeclarativeCorrelator::from_definition(def(ACCOUNT_COMPROMISE)).unwrap();
    let s = scenario(0, 15, 30, 50);
    let mut foreign = s.login.clone();
    foreign.tenant_id = TenantId::new("tenant_b").unwrap();
    foreign.observation_id = sfd_contracts::ObservationId::new("obs_foreign").unwrap();
    let mut lookup = LeakyLookup(vec![foreign, s.process.clone(), s.outbound.clone()]);
    let mut state = MemoryState::new();
    let tenant = TenantId::new("tenant_a").unwrap();
    // The clock must be after the inputs: input ending after clock + 5m is refused as future.
    let clock = ManualClock::new(m(120));
    let inputs = vec![s.process.clone(), s.outbound.clone()];
    let input = CorrelatorInput {
        tenant: &tenant,
        observations: &inputs,
        clock: &clock,
        low_watermark: Some(m(24 * 60)),
    };
    let err = c
        .correlate(&input, &mut lookup, &mut state)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("tenant_b"), "{err}");

    let mut lookup = MemoryObservations::new(tenant.clone());
    let mut wrong = s.login.clone();
    wrong.tenant_id = TenantId::new("tenant_b").unwrap();
    let inputs = vec![wrong];
    let input = CorrelatorInput {
        tenant: &tenant,
        observations: &inputs,
        clock: &clock,
        low_watermark: None,
    };
    assert!(c.correlate(&input, &mut lookup, &mut state).await.is_err());
}

const CHAIN_A: &str = r#"
id: stage-a
version: "1"
output_signal: chain.a
subject: {entity_type: host}
pattern:
  type: co_occurrence
  within: 10m
  min_matches: 1
  slots: [{name: x, signals: [chain.c]}]
"#;
const CHAIN_B: &str = r#"
id: stage-b
version: "1"
output_signal: chain.b
subject: {entity_type: host}
pattern:
  type: co_occurrence
  within: 10m
  min_matches: 1
  slots: [{name: x, signals: [chain.a]}]
"#;
const CHAIN_C: &str = r#"
id: stage-c
version: "1"
output_signal: chain.c
subject: {entity_type: host}
pattern:
  type: co_occurrence
  within: 10m
  min_matches: 1
  slots: [{name: x, signals: [chain.b]}]
"#;

#[test]
fn cyclic_correlator_graphs_are_rejected() {
    let descs: Vec<_> = [CHAIN_A, CHAIN_B, CHAIN_C]
        .iter()
        .map(|y| def(y).compile().unwrap().descriptor().clone())
        .collect();
    match evaluation_order(&descs) {
        Err(CorrelationError::Cycle { cycle }) => {
            assert_eq!(cycle, ["stage-a", "stage-b", "stage-c", "stage-a"]);
        }
        other => panic!("{other:?}"),
    }
    let correlators: Vec<Arc<dyn Correlator>> = [CHAIN_A, CHAIN_B, CHAIN_C]
        .iter()
        .map(|y| {
            Arc::new(DeclarativeCorrelator::from_definition(def(y)).unwrap()) as Arc<dyn Correlator>
        })
        .collect();
    assert!(sfd_correlation::testing::CorrelationHarness::new(correlators).is_err());
}

#[tokio::test]
async fn chained_correlators_run_in_graph_order() {
    let a = CHAIN_A.replace("[chain.c]", "[endpoint.process.unusual]");
    let correlators: Vec<Arc<dyn Correlator>> = [CHAIN_B, a.as_str()]
        .iter()
        .map(|y| {
            Arc::new(DeclarativeCorrelator::from_definition(def(y)).unwrap()) as Arc<dyn Correlator>
        })
        .collect();
    let mut h = sfd_correlation::testing::CorrelationHarness::new(correlators).unwrap();
    let out = h
        .ingest(vec![
            observation("obs_p")
                .signal("endpoint.process.unusual")
                .entity("host", "h1")
                .at(m(0))
                .build(),
        ])
        .await
        .unwrap();
    let signals: Vec<&str> = out.iter().map(|o| o.signal_type.as_str()).collect();
    assert_eq!(signals, ["chain.a", "chain.b"]);
    assert_eq!(out[1].observation_refs, vec![out[0].observation_id.clone()]);
}

#[test]
fn registry_builds_from_type_name_and_json() {
    let config: serde_json::Value = yaml_to_json(PROCESS_FILE);
    let c = build_correlator("declarative", &config).unwrap();
    assert_eq!(c.descriptor().id.as_str(), "host-process-file");
    assert_eq!(
        c.descriptor()
            .input_signals
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>(),
        [
            "endpoint.process.rare_parent",
            "endpoint.process.unusual",
            "file.access.abnormal_volume"
        ]
    );
    let r = CorrelatorRegistry::with_builtins();
    assert!(matches!(
        r.build("sigma", &config),
        Err(CorrelationError::UnknownType(_))
    ));
    let mut bad = config.clone();
    bad["unexpected"] = json!(1);
    assert!(matches!(
        r.build("declarative", &bad),
        Err(CorrelationError::Parse(_))
    ));
    assert_eq!(r.types().collect::<Vec<_>>(), ["declarative"]);
}

fn yaml_to_json(y: &str) -> serde_json::Value {
    serde_json::to_value(CorrelationDefinition::from_yaml_str(y).unwrap()).unwrap()
}

#[test]
fn definitions_round_trip_through_json() {
    let d = def(ACCOUNT_COMPROMISE);
    let back = CorrelationDefinition::from_json_value(&serde_json::to_value(&d).unwrap()).unwrap();
    assert_eq!(d, back);
}

#[test]
fn invalid_definitions_are_rejected_at_load() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "    - name: unusual_process\n      signals: [endpoint.process.unusual]",
            "    - name: unusual_process\n      signals: [identity.login.unfamiliar_device]",
            "more than one step",
        ),
        (
            "between: [account, host]",
            "between: [host, process]",
            "subject type",
        ),
        (
            "output_signal: security.suspected_account_compromise",
            "output_signal: network.outbound.unusual",
            "own input",
        ),
        (
            "entity_types: [host]\n      max_gap: 30m",
            "entity_types: [process]\n      max_gap: 30m",
            "neither",
        ),
        ("max_gap: 30m", "max_gap: 3h", "within"),
        ("base: 0.7", "base: 1.7", "score.base"),
        ("within: 2h", "within: 2x", "unknown unit"),
    ];
    for (from, to, expect) in cases {
        assert!(ACCOUNT_COMPROMISE.contains(from), "fixture lacks {from}");
        let y = ACCOUNT_COMPROMISE.replacen(from, to, 1);
        let err = CorrelationDefinition::from_yaml_str(&y)
            .and_then(|d| d.compile().map(|_| ()))
            .expect_err(expect);
        assert!(err.to_string().contains(expect), "{expect}: {err}");
    }
}
