//! OpenTelemetry Collector (OTLP/JSON) fixtures: what a production Collector feeds the packs.

mod support;

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use sfd_contracts::{Classification, EventKind, SourceId, TenantId};
use sfd_ingest::otlp::{OtlpRecordContext, decode_otlp_json, presets};
use sfd_ingest::{OtlpMappingConfig, OtlpNormaliser};
use sfd_packs::{EvalOptions, otlp_mapping_kinds, run_fixture};
use support::*;

fn expand(mapping: &OtlpMappingConfig, line: &str) -> Vec<sfd_contracts::Event> {
    let payload = decode_otlp_json(line.as_bytes()).unwrap();
    let norm = OtlpNormaliser::new(
        TenantId::new("fixture").unwrap(),
        SourceId::new("otel-collector").unwrap(),
        mapping.clone(),
    )
    .unwrap();
    let rc = OtlpRecordContext {
        ingest_time: DateTime::<Utc>::UNIX_EPOCH,
        default_classification: Classification::Internal,
        line_offset: None,
    };
    let out = norm.expand(&payload, &rc).unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    out.events
}

#[test]
fn collector_exports_reach_the_pack_kinds() {
    let packs = presets::packs();
    let span = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agent-runtime"}}]},"scopeSpans":[{"spans":[{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","name":"chat gpt-4o-mini","kind":3,"startTimeUnixNano":"1796101200000000000","endTimeUnixNano":"1796101203000000000","attributes":[{"key":"gen_ai.operation.name","value":{"stringValue":"chat"}},{"key":"gen_ai.agent.id","value":{"stringValue":"agent-3"}},{"key":"gen_ai.request.model","value":{"stringValue":"gpt-4o-mini"}},{"key":"gen_ai.usage.output_tokens","value":{"intValue":"256"}}]}]}]}]}"#;
    let ev = expand(&packs, span);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].kind.as_str(), "genai.chat");
    let path =
        sfd_detection::FieldPath::parse(r#"attributes["gen_ai.usage.output_tokens"]"#).unwrap();
    assert_eq!(path.number(&ev[0]), Some(256.0));
    assert_eq!(ev[0].attributes["duration_ms"], 3000);
    assert!(
        ev[0]
            .entities
            .iter()
            .any(|e| e.entity_type.as_str() == "agent" && e.id.as_str() == "agent-3")
    );

    let metric = r#"{"resourceMetrics":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"node-1"}},{"key":"service.name","value":{"stringValue":"inference-server"}}]},"scopeMetrics":[{"metrics":[{"name":"inference.throughput","unit":"tokens/s","gauge":{"dataPoints":[{"timeUnixNano":"1796101200000000000","asDouble":1012.5,"attributes":[{"key":"model","value":{"stringValue":"llm-70b"}}]}]}}]}]}]}"#;
    let ev = expand(&packs, metric);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].kind.as_str(), "inference.throughput");
    assert_eq!(ev[0].attributes["value"], 1012.5);
    assert_eq!(ev[0].attributes["unit"], "tokens/s");
    assert!(
        ev[0]
            .entities
            .iter()
            .any(|e| e.entity_type.as_str() == "inference_node" && e.id.as_str() == "node-1")
    );

    let ev = expand(&OtlpMappingConfig::default(), span);
    assert_eq!(ev[0].kind.as_str(), "otel.span");
}

fn otlp_fixtures() -> Vec<(String, String, OtlpMappingConfig, String)> {
    let mut out = Vec::new();
    for pack in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        let p = must_load(pack);
        for fx in p.fixtures().values() {
            for i in &fx.inputs {
                if let Some(m) = &i.otlp_mapping {
                    out.push((
                        pack.to_string(),
                        fx.id.clone(),
                        m.clone(),
                        i.content.clone(),
                    ));
                }
            }
        }
    }
    assert_eq!(out.len(), 6);
    out
}

#[test]
fn pack_owned_mappings_match_the_ingest_presets() {
    // Each pack owns the OTLP mapping its fixtures assume (fixtures/mappings/*.otlp.json); it must
    // not drift from the ingest crate's preset.
    for (pack, fixture, mapping, content) in otlp_fixtures() {
        let preset = match pack.as_str() {
            "network-security" => presets::network_security(),
            "compute-infrastructure" => presets::compute_infrastructure(),
            _ => presets::ai_operations(),
        };
        let mut labelled = 0;
        let mut n = 0;
        for line in content.lines().filter(|l| !l.trim().is_empty()) {
            let a = expand(&mapping, line);
            let mut b = expand(&preset, line);
            assert_eq!(a.len(), b.len(), "{pack}/{fixture}");
            for (x, y) in a.iter().zip(b.iter_mut()) {
                n += 1;
                if y.attributes.remove("labels.classification").is_some() {
                    labelled += 1;
                    assert_eq!(x.classification, Classification::Confidential);
                    assert_eq!(y.classification, Classification::Internal);
                    y.classification = x.classification;
                }
                assert!(
                    sfd_contracts::canonical::canonical_eq_as_json(x, &*y),
                    "{pack}/{fixture}: pack mapping and preset differ:\n{x:?}\n{y:?}"
                );
            }
        }
        assert!(n > 1000, "{pack}/{fixture}: {n} events");
        let expected_labelled = usize::from(fixture == "otlp-unexpected-tool-access") * 2;
        assert_eq!(labelled, expected_labelled, "{pack}/{fixture}");
    }
}

#[tokio::test]
async fn json_and_otlp_forms_of_a_scenario_yield_the_same_findings() {
    for (pack, twin) in [
        ("network-security", "exfil-burst"),
        ("network-security", "benign-data-gap"),
        ("compute-infrastructure", "thermal-throttle"),
        ("compute-infrastructure", "benign-load-drop"),
        ("ai-operations", "unexpected-tool-access"),
        ("ai-operations", "benign-data-gap"),
    ] {
        let p = must_load(pack);
        let json = run_fixture(&p, twin, &EvalOptions::default())
            .await
            .unwrap();
        let otlp = run_fixture(&p, &format!("otlp-{twin}"), &EvalOptions::default())
            .await
            .unwrap();
        let key = |r: &sfd_packs::FixtureRun| -> Vec<_> {
            let mut v: Vec<_> = r
                .findings
                .iter()
                .map(|f| {
                    let mut e = f.entities.clone();
                    e.sort();
                    (
                        f.finding_type.clone(),
                        e,
                        f.severity,
                        f.delivered_to.clone(),
                    )
                })
                .collect();
            v.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
            v
        };
        assert_eq!(key(&json), key(&otlp), "{pack}/{twin}");
        for f in &json.findings {
            let g = otlp
                .findings
                .iter()
                .find(|g| g.finding_type == f.finding_type && g.dedupe_key == f.dedupe_key)
                .unwrap_or_else(|| panic!("{pack}/{twin}: no OTLP twin of {f:?}"));
            assert!(
                (f.first_observed_at - g.first_observed_at).abs() <= chrono::Duration::minutes(5),
                "{pack}/{twin}: {} vs {}",
                f.first_observed_at,
                g.first_observed_at
            );
            if pack == "ai-operations" {
                assert_eq!(f.finding_id, g.finding_id, "{pack}/{twin}");
            }
        }
    }
}

#[tokio::test]
async fn optional_content_is_classified_in_the_otlp_shape_too() {
    let ai = must_load("ai-operations");
    let r = run_fixture(&ai, "otlp-unexpected-tool-access", &EvalOptions::default())
        .await
        .unwrap();
    let f = r
        .finding_documents
        .iter()
        .find(|f| f.finding_type.as_str() == "ai.privileged_tool_call")
        .unwrap();
    assert_eq!(f.classification, Classification::Confidential);
    assert!(!serde_json::to_string(f).unwrap().contains("/etc/shadow"));
}

#[test]
fn an_otlp_mapping_says_which_pack_kinds_it_can_produce() {
    let k = |s: &str| EventKind::new(s).unwrap();
    let kinds = otlp_mapping_kinds(&presets::packs());
    assert!(kinds.produces_fixed(&k("network.flow")));
    assert!(kinds.produces_fixed(&k("system.gpu")));
    assert!(kinds.may_produce(&k("genai.chat")) && !kinds.produces_fixed(&k("genai.chat")));
    assert!(kinds.may_produce(&k("inference.throughput")));
    assert!(!kinds.may_produce(&k("auth.login")));
    for pack in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        let p = must_load(pack);
        let fit = p.otlp_source_fit(&presets::packs());
        assert!(fit.required_missing.is_empty(), "{fit:?}");
        assert!(!fit.feeds_none_required);
        let own = p
            .fixtures()
            .values()
            .flat_map(|f| f.inputs.iter())
            .find_map(|i| i.otlp_mapping.clone())
            .unwrap();
        assert_eq!(
            p.otlp_source_fit(&own).required_missing,
            Vec::<EventKind>::new()
        );
        let default = p.otlp_source_fit(&OtlpMappingConfig::default());
        assert!(default.feeds_none_required, "{default:?}");
    }
    let ai = must_load("ai-operations").otlp_source_fit(&presets::ai_operations());
    let dd: BTreeSet<&str> = ai.data_dependent.iter().map(|k| k.as_str()).collect();
    assert!(
        dd.contains("genai.chat") && dd.contains("genai.invoke_agent"),
        "{dd:?}"
    );
    let net = must_load("network-security").otlp_source_fit(&presets::compute_infrastructure());
    assert!(net.feeds_none_required);
}
