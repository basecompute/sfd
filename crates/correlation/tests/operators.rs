//! Co-occurrence and link operators, positive and negative, with boundary times.

mod common;

use common::*;
use serde_json::json;
use sfd_correlation::testing::observation;
use sfd_correlation::{CorrelationDefinition, DistinctBy};

fn process(id: &str, host: &str, min: i64, detector: &str) -> sfd_contracts::Observation {
    observation(id)
        .detector(detector)
        .signal("endpoint.process.unusual")
        .entity("host", host)
        .at(m(min))
        .build()
}

fn file_access(id: &str, host: &str, min: i64, detector: &str) -> sfd_contracts::Observation {
    observation(id)
        .detector(detector)
        .signal("file.access.abnormal_volume")
        .entity("host", host)
        .at(m(min))
        .build()
}

#[tokio::test]
async fn co_occurrence_on_the_same_host_within_bound() {
    let mut h = harness(def(PROCESS_FILE));
    let out = h
        .ingest(vec![
            process("obs_p", "h1", 0, "edr"),
            file_access("obs_f", "h1", 10, "fim"),
        ])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    let c = &out[0];
    assert_eq!(refs(c), ["obs_p", "obs_f"]);
    assert_eq!(
        c.signal_type.as_str(),
        "endpoint.suspicious_process_file_activity"
    );
    assert_eq!(c.join_confidence, Some(0.833333));
    assert_eq!(c.score, 0.4);
    assert_eq!(corr(c)["pattern"], json!("co_occurrence"));
    assert_eq!(corr(c)["missing_steps"], json!(["rare_parent"]));
}

#[tokio::test]
async fn co_occurrence_order_does_not_matter() {
    let mut h = harness(def(PROCESS_FILE));
    let out = h
        .ingest(vec![
            file_access("obs_f", "h1", 0, "fim"),
            process("obs_p", "h1", 10, "edr"),
        ])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
}

#[tokio::test]
async fn co_occurrence_boundary() {
    let mut d = def(PROCESS_FILE);
    d.confidence.min_join_confidence = 0.0;
    let mut h = harness(d.clone());
    let out = h
        .ingest(vec![
            process("obs_p", "h1", 0, "edr"),
            file_access("obs_f", "h1", 30, "fim"),
        ])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].join_confidence, Some(0.5));
    let mut h = harness(d);
    let mut f = file_access("obs_f", "h1", 30, "fim");
    f.window.start += chrono::Duration::seconds(1);
    f.window.end = f.window.start;
    let out = h
        .ingest(vec![process("obs_p", "h1", 0, "edr"), f])
        .await
        .unwrap();
    assert!(out.is_empty());
}

#[tokio::test]
async fn co_occurrence_negative_cases() {
    let mut h = harness(def(PROCESS_FILE));
    let out = h
        .ingest(vec![
            process("obs_p", "h1", 0, "edr"),
            file_access("obs_f", "h2", 5, "fim"),
        ])
        .await
        .unwrap();
    assert!(out.is_empty());
    let mut h = harness(def(PROCESS_FILE));
    let out = h
        .ingest(vec![
            process("obs_p", "h1", 0, "edr"),
            file_access("obs_f", "h1", 5, "edr"),
        ])
        .await
        .unwrap();
    assert!(out.is_empty());
    let mut d = def(PROCESS_FILE);
    if let sfd_correlation::Pattern::CoOccurrence { distinct_by, .. } = &mut d.pattern {
        *distinct_by = DistinctBy::None;
    }
    let mut h = harness(d);
    let out = h
        .ingest(vec![
            process("obs_p", "h1", 0, "edr"),
            file_access("obs_f", "h1", 5, "edr"),
        ])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
}

#[tokio::test]
async fn co_occurrence_distinct_by_attribute() {
    let mut d = def(PROCESS_FILE);
    if let sfd_correlation::Pattern::CoOccurrence { distinct_by, .. } = &mut d.pattern {
        *distinct_by = DistinctBy::Attribute("source_id".into());
    }
    let with_src = |o: sfd_contracts::Observation, src: &str| {
        let mut o = o;
        o.attributes.insert("source_id".into(), json!(src));
        o
    };
    let mut h = harness(d.clone());
    let out = h
        .ingest(vec![
            with_src(process("obs_p", "h1", 0, "edr"), "sysmon"),
            with_src(file_access("obs_f", "h1", 5, "fim"), "sysmon"),
        ])
        .await
        .unwrap();
    assert!(out.is_empty(), "same source");
    let mut h = harness(d);
    let out = h
        .ingest(vec![
            with_src(process("obs_p", "h1", 0, "edr"), "sysmon"),
            with_src(file_access("obs_f", "h1", 5, "fim"), "auditd"),
        ])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
}

#[tokio::test]
async fn co_occurrence_required_slot() {
    let mut d = def(PROCESS_FILE);
    if let sfd_correlation::Pattern::CoOccurrence { slots, .. } = &mut d.pattern {
        slots[2].required = true;
    }
    let mut h = harness(d);
    let out = h
        .ingest(vec![
            process("obs_p", "h1", 0, "edr"),
            file_access("obs_f", "h1", 5, "fim"),
        ])
        .await
        .unwrap();
    assert!(out.is_empty(), "required slot missing");
    let rare = observation("obs_r")
        .detector("edr-tree")
        .signal("endpoint.process.rare_parent")
        .entity("host", "h1")
        .at(m(6))
        .build();
    let out = h.ingest(vec![rare]).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(refs(&out[0]), ["obs_p", "obs_f", "obs_r"]);
}

#[tokio::test]
async fn shared_attribute_links_account_and_host_in_either_order() {
    for host_first in [false, true] {
        let mut h = harness(CorrelationDefinition::from_yaml_str(CROSS_TYPE).unwrap());
        let login = observation("obs_login")
            .signal("identity.login.risky")
            .detector("idp")
            .entity("account", "bob")
            .attr("session_id", json!("s-1"))
            .at(m(if host_first { 10 } else { 0 }))
            .build();
        let proc_ = observation("obs_proc")
            .signal("endpoint.process.unusual")
            .detector("edr")
            .entity("host", "ws-2")
            .attr("session_id", json!("s-1"))
            .at(m(if host_first { 0 } else { 10 }))
            .build();
        // Separate transactions, so the second arrival must find the link from state.
        let (first, second) = if host_first {
            (proc_, login)
        } else {
            (login, proc_)
        };
        assert!(h.ingest(vec![first]).await.unwrap().is_empty());
        let out = h.ingest(vec![second]).await.unwrap();
        assert_eq!(out.len(), 1, "host_first={host_first}");
        let c = &out[0];
        assert_eq!(corr(c)["links"][0]["rule"], json!("session"));
        assert_eq!(c.join_confidence, Some(0.641667));
    }
}

#[tokio::test]
async fn different_attribute_values_do_not_link() {
    let mut h = harness(CorrelationDefinition::from_yaml_str(CROSS_TYPE).unwrap());
    let login = observation("obs_login")
        .signal("identity.login.risky")
        .entity("account", "bob")
        .attr("session_id", json!("s-1"))
        .at(m(0))
        .build();
    let proc_ = observation("obs_proc")
        .signal("endpoint.process.unusual")
        .entity("host", "ws-2")
        .attr("session_id", json!("s-2"))
        .at(m(10))
        .build();
    assert!(h.ingest(vec![login, proc_]).await.unwrap().is_empty());
}

#[tokio::test]
async fn attribute_ref_links_and_is_found_from_the_host_side() {
    let mut h = harness(CorrelationDefinition::from_yaml_str(CROSS_TYPE).unwrap());
    let login = observation("obs_login")
        .signal("identity.login.risky")
        .detector("idp")
        .entity("account", "bob")
        .attr("workstation", json!("ws-9"))
        .at(m(0))
        .build();
    assert!(h.ingest(vec![login]).await.unwrap().is_empty());
    let proc_ = observation("obs_proc")
        .signal("endpoint.process.unusual")
        .detector("edr")
        .entity("host", "ws-9")
        .at(m(20))
        .build();
    let out = h.ingest(vec![proc_]).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(corr(&out[0])["links"][0]["rule"], json!("workstation"));
    assert_eq!(corr(&out[0])["steps"][1]["match"], json!("relationship"));
}

#[tokio::test]
async fn alias_link_uses_its_confidence_and_does_not_merge_subjects() {
    let mut d = CorrelationDefinition::from_yaml_str(CROSS_TYPE).unwrap();
    if let sfd_correlation::Pattern::CoOccurrence { slots, .. } = &mut d.pattern {
        slots[1].entity_types = vec![sfd_contracts::EntityType::new("account").unwrap()];
    }
    d.confidence.min_join_confidence = 0.4;
    let mut h = harness(d);
    let alias = observation("obs_alias")
        .signal("identity.possibly_same_as")
        .detector("entity-resolution")
        .entity("account", "bob")
        .entity("account", "robert")
        .attr("confidence", json!(0.75))
        .at(m(0))
        .build();
    let login = observation("obs_login")
        .signal("identity.login.risky")
        .detector("idp")
        .entity("account", "bob")
        .at(m(5))
        .build();
    let proc_ = observation("obs_proc")
        .signal("endpoint.process.unusual")
        .detector("edr")
        .entity("account", "robert")
        .at(m(10))
        .build();
    let out = h.ingest(vec![alias, login, proc_]).await.unwrap();
    // Two subjects, two incidents: never merged.
    let keys: Vec<&str> = out.iter().map(|o| o.dedupe_key.as_str()).collect();
    assert_eq!(out.len(), 2, "{keys:?}");
    assert!(keys[0].contains(":account:robert:") || keys[1].contains(":account:robert:"));
    assert!(keys[0].contains(":account:bob:") || keys[1].contains(":account:bob:"));
    for c in &out {
        assert_eq!(corr(c)["links"][0]["kind"], json!("alias"));
        assert_eq!(corr(c)["links"][0]["strength"], json!(0.45));
        assert_eq!(c.join_confidence, Some(0.43125));
    }
}

#[tokio::test]
async fn bound_is_inclusive_from_either_side_despite_half_open_lookups() {
    // The lookup from the process must still see an instant exactly `within` later, although lookup
    // windows are half-open.
    let mut d = def(PROCESS_FILE);
    d.confidence.min_join_confidence = 0.0;
    let mut h = harness(d);
    assert!(
        h.ingest(vec![file_access("obs_f", "h1", 30, "fim")])
            .await
            .unwrap()
            .is_empty()
    );
    let out = h
        .ingest(vec![process("obs_p", "h1", 0, "edr")])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert!(corr(&out[0]).get("late_input").is_none());
    assert_eq!(h.stats("host-process-file").late_inputs, 1);
}
