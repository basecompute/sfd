use chrono::{TimeZone, Utc};
use serde_json::json;
use sfd_contracts::canonical::canonical_json;
use sfd_contracts::{
    CitedRef, ContentHash, DedupeKey, EntityId, EventId, EventIdBasis, EventKind, EvidenceId,
    FindingId, InvestigationId, ManualClock, ObservationId, ReasonCode, SourceId, TenantId,
};

fn tenant() -> TenantId {
    TenantId::new("tenant_a").unwrap()
}
fn source() -> SourceId {
    SourceId::new("zeek-office").unwrap()
}

#[test]
fn prefixed_ids_validate_prefix_and_body() {
    assert!(EventId::new("evt_001").is_ok());
    assert!(FindingId::new("fnd_001").is_ok());
    assert!(InvestigationId::new("inv_001").is_ok());
    assert!(ObservationId::new("obs_x-1").is_ok());
    assert!(EvidenceId::new("ev_001").is_ok());
    assert_eq!(EvidenceId::new("ev_001").unwrap().body(), "001");

    assert!(EvidenceId::new("ev-101").is_err());
    assert!(
        EvidenceId::new("evt_001").is_err(),
        "event id is not an evidence id"
    );
    assert!(EventId::new("evt_").is_err());
    assert!(EventId::new("fnd_001").is_err());
    assert!(EventId::new("evt_ABC").is_err());
    assert!(EventId::new(format!("evt_{}", "a".repeat(97))).is_err());
    assert!(serde_json::from_str::<FindingId>("\"inv_001\"").is_err());
    let id: FindingId = serde_json::from_str("\"fnd_001\"").unwrap();
    assert_eq!(serde_json::to_string(&id).unwrap(), "\"fnd_001\"");
}

#[test]
fn name_and_opaque_ids_validate() {
    assert!(SourceId::new("zeek-office").is_ok());
    assert!(SourceId::new("Zeek").is_err());
    assert!(SourceId::new("a.b").is_err());
    assert!(SourceId::new("").is_err());
    assert!(EventKind::new("network.flow").is_ok());
    assert!(EventKind::new("network..flow").is_err());
    assert!(EventKind::new(".flow").is_err());
    assert!(EntityId::new("alice@example.com").is_ok());
    assert!(EntityId::new(" host").is_err());
    assert!(EntityId::new("a\nb").is_err());
    assert!(DedupeKey::new("network-security:host_042:outbound-volume").is_ok());
    assert!(ReasonCode::new("cross_source_complexity").is_ok());
    assert!(ReasonCode::new("Cross").is_err());
    assert!(ReasonCode::new("1abc").is_err());
    assert!(CitedRef::new("ev-101").is_ok());
    assert!(CitedRef::new("ev 101").is_err());
}

#[test]
fn generated_ids_use_the_injected_clock() {
    let t = Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap();
    let clock = ManualClock::new(t);
    let a = FindingId::generate(&clock);
    let b = FindingId::generate(&clock);
    assert_ne!(a, b);
    assert!(a.as_str().starts_with("fnd_"));
    assert_eq!(a.body().len(), 32);
    let uuid = uuid::Uuid::parse_str(a.body()).unwrap();
    let (secs, _) = uuid.get_timestamp().unwrap().to_unix();
    assert_eq!(secs, t.timestamp() as u64);
    FindingId::new(a.as_str()).unwrap();
}

#[test]
fn event_id_from_native_record_is_deterministic() {
    let a = EventId::derive(
        &tenant(),
        &source(),
        EventIdBasis::NativeRecordId("flow_123"),
    )
    .unwrap();
    let b = EventId::derive(
        &tenant(),
        &source(),
        EventIdBasis::NativeRecordId("flow_123"),
    )
    .unwrap();
    assert_eq!(a, b);
    assert!(a.as_str().starts_with("evt_"));
    assert_eq!(a.body().len(), 32);
    EventId::new(a.as_str()).unwrap();

    let other_record = EventId::derive(
        &tenant(),
        &source(),
        EventIdBasis::NativeRecordId("flow_124"),
    )
    .unwrap();
    let other_tenant = EventId::derive(
        &TenantId::new("tenant_b").unwrap(),
        &source(),
        EventIdBasis::NativeRecordId("flow_123"),
    )
    .unwrap();
    let other_source = EventId::derive(
        &tenant(),
        &SourceId::new("zeek-lab").unwrap(),
        EventIdBasis::NativeRecordId("flow_123"),
    )
    .unwrap();
    assert_ne!(a, other_record);
    assert_ne!(a, other_tenant);
    assert_ne!(a, other_source);

    assert!(EventId::derive(&tenant(), &source(), EventIdBasis::NativeRecordId("")).is_err());
}

#[test]
fn event_id_fields_are_unambiguous() {
    let a = EventId::derive(
        &TenantId::new("ab").unwrap(),
        &SourceId::new("c").unwrap(),
        EventIdBasis::NativeRecordId("x"),
    )
    .unwrap();
    let b = EventId::derive(
        &TenantId::new("a").unwrap(),
        &SourceId::new("bc").unwrap(),
        EventIdBasis::NativeRecordId("x"),
    )
    .unwrap();
    assert_ne!(a, b);
    // A native id and an offset never collide by construction.
    let n = EventId::derive(&tenant(), &source(), EventIdBasis::NativeRecordId("p")).unwrap();
    let o = EventId::derive(
        &tenant(),
        &source(),
        EventIdBasis::Offset {
            partition: "p",
            offset: 0,
        },
    )
    .unwrap();
    assert_ne!(n, o);
}

#[test]
fn event_id_from_offset_is_deterministic() {
    let basis = |offset| EventIdBasis::Offset {
        partition: "/var/log/zeek/conn.log",
        offset,
    };
    let a = EventId::derive(&tenant(), &source(), basis(4096)).unwrap();
    assert_eq!(
        a,
        EventId::derive(&tenant(), &source(), basis(4096)).unwrap()
    );
    assert_ne!(
        a,
        EventId::derive(&tenant(), &source(), basis(4097)).unwrap()
    );
}

#[test]
fn event_id_from_content_ignores_key_order_and_formatting() {
    let t = Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap();
    let p1: serde_json::Value =
        serde_json::from_str(r#"{"b": 1, "a": {"y": [1, 2.0, "x"], "x": null}}"#).unwrap();
    let p2: serde_json::Value =
        serde_json::from_str(r#"{"a":{"x":null,"y":[1,2,"x"]},"b":1.0}"#).unwrap();
    let id = |p: &serde_json::Value, t| {
        EventId::derive(
            &tenant(),
            &source(),
            EventIdBasis::Content {
                payload: p,
                event_time: t,
            },
        )
        .unwrap()
    };
    assert_eq!(id(&p1, t), id(&p2, t));
    assert_ne!(id(&p1, t), id(&p1, t + chrono::Duration::nanoseconds(1)));
    let p3 = json!({"b": 1, "a": {"y": [2, 1, "x"], "x": null}});
    assert_ne!(id(&p1, t), id(&p3, t), "array order is significant");
}

#[test]
fn event_id_golden_vectors_are_stable() {
    let native = EventId::derive(
        &tenant(),
        &source(),
        EventIdBasis::NativeRecordId("flow_123"),
    )
    .unwrap();
    let offset = EventId::derive(
        &tenant(),
        &source(),
        EventIdBasis::Offset {
            partition: "conn.log",
            offset: 42,
        },
    )
    .unwrap();
    let payload = json!({"direction": "outbound", "bytes_sent": 10485760});
    let content = EventId::derive(
        &tenant(),
        &source(),
        EventIdBasis::Content {
            payload: &payload,
            event_time: Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(native.as_str(), GOLDEN_NATIVE);
    assert_eq!(offset.as_str(), GOLDEN_OFFSET);
    assert_eq!(content.as_str(), GOLDEN_CONTENT);
}

const GOLDEN_NATIVE: &str = "evt_636ae273d88ff38c8bd38edf5475f0dc";
const GOLDEN_OFFSET: &str = "evt_69cb7ec15652c7cf23225a22d39f5fe0";
const GOLDEN_CONTENT: &str = "evt_6c5725ccf76ba862c030faad9db39cfd";

#[test]
fn canonical_json_rules() {
    let v: serde_json::Value = serde_json::from_str(
        r#"{ "z": 1, "a": [3, 1.0, -0.0, 0.5, 1e300], "é": "q\"\n\u0001", "B": true, "m": {"b": null, "a": {}} }"#,
    )
    .unwrap();
    assert_eq!(
        canonical_json(&v),
        r#"{"B":true,"a":[3,1,0,0.5,1e+300],"m":{"a":{},"b":null},"z":1,"é":"q\"\n\u0001"}"#
    );
    assert_eq!(canonical_json(&json!(u64::MAX)), u64::MAX.to_string());
    assert_eq!(canonical_json(&json!(-5)), "-5");
    assert_eq!(canonical_json(&json!([])), "[]");
}

#[test]
fn content_hash_format() {
    let h = ContentHash::sha256(b"abc");
    assert_eq!(
        h.as_str(),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        ContentHash::of_json(&json!({"b":1,"a":2})),
        ContentHash::of_json(&json!({"a":2,"b":1}))
    );
    assert!(ContentHash::parse("sha256:abc").is_err());
    assert!(ContentHash::parse(h.as_str().to_uppercase()).is_err());
    let back: ContentHash = serde_json::from_value(serde_json::to_value(&h).unwrap()).unwrap();
    assert_eq!(back, h);
}
