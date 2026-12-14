//! Byte-identity pins: existing mapping configs must keep producing exactly these events.

mod common;

use common::otlp_data::*;
use common::*;
use sfd_contracts::{Classification, Event};
use sfd_ingest::otlp::{OtlpPayload, OtlpRecordContext};
use sfd_ingest::{MappingConfig, Normaliser, OtlpMappingConfig, OtlpNormaliser, RecordContext};

fn mapped(m: MappingConfig, rec: serde_json::Value) -> Event {
    Normaliser::new(tenant(), source_id("pinned"), m)
        .unwrap()
        .normalise(
            &rec,
            &RecordContext {
                ingest_time: t("2026-12-12T07:00:00Z"),
                default_classification: Classification::Internal,
                offset: None,
            },
        )
        .unwrap()
}

fn otlp(p: OtlpPayload) -> Vec<Event> {
    let out = OtlpNormaliser::new(tenant(), source_id("pinned"), OtlpMappingConfig::default())
        .unwrap()
        .expand(
            &p,
            &OtlpRecordContext {
                ingest_time: t("2026-12-12T07:00:00Z"),
                default_classification: Classification::Internal,
                line_offset: None,
            },
        )
        .unwrap();
    assert!(out.rejected.is_empty());
    out.events
}

fn json(e: &Event) -> String {
    serde_json::to_string(e).unwrap()
}

fn current() -> Vec<String> {
    let mut out = vec![format!(
        "MAPPED_NATIVE {}",
        json(&mapped(mapping(), record(7)))
    )];
    let mut r = record(8);
    r.as_object_mut().unwrap().remove("id");
    out.push(format!("MAPPED_CONTENT {}", json(&mapped(mapping(), r))));
    for e in otlp(OtlpPayload::Logs(logs(1, false))) {
        out.push(format!("OTLP_LOG {}", json(&e)));
    }
    for e in otlp(OtlpPayload::Traces(traces(1))) {
        out.push(format!("OTLP_SPAN {}", json(&e)));
    }
    for e in otlp(OtlpPayload::Metrics(metrics())) {
        out.push(format!("OTLP_METRIC {}", json(&e)));
    }
    out
}

#[test]
fn existing_configs_produce_byte_identical_events() {
    let golden: Vec<&str> = include_str!("data/pins.golden").lines().collect();
    let now = current();
    assert_eq!(now.len(), golden.len());
    for (a, b) in now.iter().zip(golden) {
        assert_eq!(a, b);
    }
}

#[test]
fn configs_without_new_features_serialise_to_the_same_bytes() {
    assert_eq!(
        serde_json::to_string(&OtlpMappingConfig::default()).unwrap(),
        include_str!("data/otlp_default_config.golden.json").trim_end()
    );
    assert_eq!(
        serde_json::to_string(&mapping()).unwrap(),
        include_str!("data/mapping_config.golden.json").trim_end()
    );
    let old_only = r#"{"entities":[{"type":"agent","attribute":"gen_ai.agent.id","qualifier":"service.name","from":"record"}],"classification_attribute":"sfd.classification","unrecognised_label":"default","missing_time":"ingest_time","log_native_id_attribute":null,"span_identity":"content","limits":{"record":{"max_record_bytes":1000,"max_depth":8,"max_object_keys":16,"max_array_len":16,"max_string_bytes":100,"max_entities":4,"max_id_bytes":64},"max_items_per_request":10,"max_histogram_buckets":8,"max_summary_quantiles":8,"max_span_events":8,"max_span_links":8}}"#;
    let c: OtlpMappingConfig = serde_json::from_str(old_only).unwrap();
    assert_eq!(serde_json::to_string(&c).unwrap(), old_only);
    let old_mapping = r#"{"kind":"network.flow","event_time":{"field":"ts","formats":["epoch_seconds"],"missing":"ingest_time"},"entities":[{"type":"host","field":"id.orig_h","required":true}],"attributes":{"include":["proto"],"exclude":["x"]},"identity":{"basis":"native","native_id_field":"uid"},"classification":{"field":"/labels/c","unrecognised":"default"},"payload":"reference","limits":{"max_record_bytes":1000,"max_depth":8,"max_object_keys":16,"max_array_len":16,"max_string_bytes":100,"max_entities":4,"max_id_bytes":64}}"#;
    let m: MappingConfig = serde_json::from_str(old_mapping).unwrap();
    assert_eq!(serde_json::to_string(&m).unwrap(), old_mapping);
}
