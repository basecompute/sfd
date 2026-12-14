use super::*;
use serde_json::json;

fn tenant() -> TenantId {
    TenantId::new("tenant-a").unwrap()
}

fn source() -> SourceId {
    SourceId::new("zeek-office").unwrap()
}

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn rc() -> RecordContext<'static> {
    RecordContext {
        ingest_time: t("2026-12-12T07:00:00Z"),
        default_classification: Classification::Internal,
        offset: None,
    }
}

fn mapping(yaml_like: Value) -> MappingConfig {
    serde_json::from_value(yaml_like).unwrap()
}

fn base() -> Value {
    json!({
        "kind": "network.flow",
        "event_time": {"field": "ts"},
        "entities": [
            {"type": "host", "field": "id.orig_h", "required": true},
            {"type": "destination", "field": "id.resp_h"}
        ],
        "identity": {"native_id_field": "uid"},
        "classification": {"field": "label"}
    })
}

fn norm(m: Value) -> Normaliser {
    Normaliser::new(tenant(), source(), mapping(m)).unwrap()
}

#[test]
fn maps_a_zeek_record() {
    let n = norm(base());
    let rec = json!({"ts": 1797055200.5, "uid": "C1", "id.orig_h": "10.0.0.1",
        "id.resp_h": "10.0.0.2", "orig_bytes": 10});
    let e = n.normalise(&rec, &rc()).unwrap();
    assert_eq!(e.kind.as_str(), "network.flow");
    assert_eq!(e.event_time, t("2026-12-12T06:00:00.5Z"));
    assert_eq!(e.ingest_time, t("2026-12-12T07:00:00Z"));
    assert_eq!(
        e.event_id,
        EventId::derive(&tenant(), &source(), EventIdBasis::NativeRecordId("C1")).unwrap()
    );
    assert_eq!(e.entities.len(), 2);
    assert_eq!(e.entities[0].id.as_str(), "10.0.0.1");
    assert_eq!(e.attributes.get("orig_bytes"), Some(&json!(10)));
    assert_eq!(e.payload.as_ref(), Some(&rec));
    assert_eq!(e.classification, Classification::Internal);
    e.validate().unwrap();
}

#[test]
fn identity_auto_falls_back_to_content_and_is_key_order_independent() {
    let n = norm(base());
    let a: Value =
        serde_json::from_str(r#"{"ts": 1797055200, "id.orig_h": "h", "x": 1, "y": 2}"#).unwrap();
    let b: Value =
        serde_json::from_str(r#"{"y": 2, "x": 1, "id.orig_h": "h", "ts": 1797055200}"#).unwrap();
    let ea = n.normalise(&a, &rc()).unwrap();
    let eb = n.normalise(&b, &rc()).unwrap();
    assert_eq!(ea.event_id, eb.event_id);
    assert_eq!(
        ea.event_id,
        EventId::derive(
            &tenant(),
            &source(),
            EventIdBasis::Content {
                payload: &a,
                event_time: ea.event_time
            }
        )
        .unwrap()
    );
    let later = RecordContext {
        ingest_time: t("2027-01-01T00:00:00Z"),
        ..rc()
    };
    assert_eq!(n.normalise(&a, &later).unwrap().event_id, ea.event_id);
}

#[test]
fn identity_native_requires_the_field_and_offset_requires_an_offset() {
    let mut m = base();
    m["identity"] = json!({"basis": "native", "native_id_field": "uid"});
    let n = norm(m);
    let rec = json!({"ts": 1, "id.orig_h": "h"});
    assert!(n.normalise(&rec, &rc()).unwrap_err().0.contains("native"));
    let bad = json!({"ts": 1, "id.orig_h": "h", "uid": {"x": 1}});
    assert!(n.normalise(&bad, &rc()).is_err());

    let mut m = base();
    m["identity"] = json!({"basis": "offset"});
    let n = norm(m);
    assert!(n.normalise(&rec, &rc()).is_err());
    let with_offset = RecordContext {
        offset: Some(RecordOffset {
            partition: "file:/x",
            offset: 42,
        }),
        ..rc()
    };
    let e = n.normalise(&rec, &with_offset).unwrap();
    assert_eq!(
        e.event_id,
        EventId::derive(
            &tenant(),
            &source(),
            EventIdBasis::Offset {
                partition: "file:/x",
                offset: 42
            }
        )
        .unwrap()
    );

    assert!(
        Normaliser::new(
            tenant(),
            source(),
            mapping(json!({"kind": "a", "event_time": {"field": "ts"},
                "identity": {"basis": "native"}}))
        )
        .is_err()
    );
}

#[test]
fn each_time_format() {
    let cases = [
        ("rfc3339", json!("2026-12-12T06:00:00.001Z")),
        ("epoch_seconds", json!(1797055200.001)),
        ("epoch_millis", json!(1797055200001_i64)),
        ("epoch_micros", json!("1797055200001000")),
        ("epoch_nanos", json!(1797055200001000000_i64)),
    ];
    for (fmt, v) in cases {
        let mut m = base();
        m["event_time"] = json!({"field": "ts", "formats": [fmt]});
        let e = norm(m)
            .normalise(&json!({"ts": v, "id.orig_h": "h"}), &rc())
            .unwrap();
        assert_eq!(e.event_time, t("2026-12-12T06:00:00.001Z"), "{fmt}");
    }
    let mut m = base();
    m["event_time"] = json!({"field": "ts", "formats": ["epoch_seconds", "epoch_millis"]});
    assert!(Normaliser::new(tenant(), source(), mapping(m)).is_err());
}

#[test]
fn missing_time_policy() {
    let rec = json!({"id.orig_h": "h"});
    let err = norm(base()).normalise(&rec, &rc()).unwrap_err();
    assert!(err.0.contains("missing event time"), "{err}");
    let null_time = json!({"ts": null, "id.orig_h": "h"});
    assert!(norm(base()).normalise(&null_time, &rc()).is_err());
    let bad_time = json!({"ts": "not a time", "id.orig_h": "h"});
    assert!(norm(base()).normalise(&bad_time, &rc()).is_err());

    let mut m = base();
    m["event_time"]["missing"] = json!("ingest_time");
    let n = norm(m);
    let e = n.normalise(&rec, &rc()).unwrap();
    assert_eq!(e.event_time, rc().ingest_time);
    assert_eq!(
        e.attributes.get(EVENT_TIME_SOURCE_ATTR),
        Some(&json!("ingest_time"))
    );
    assert!(n.normalise(&bad_time, &rc()).is_err());
}

#[test]
fn classification_is_raise_only() {
    let n = norm(base());
    let with = |label: Value| json!({"ts": 1, "id.orig_h": "h", "label": label});
    let cls = |label: Value, default: Classification| {
        let c = RecordContext {
            default_classification: default,
            ..rc()
        };
        n.normalise(&with(label), &c).unwrap().classification
    };
    use Classification::*;
    assert_eq!(cls(json!("confidential"), Internal), Confidential);
    assert_eq!(cls(json!("public"), Internal), Internal, "cannot lower");
    assert_eq!(
        cls(json!("public"), Unknown),
        Unknown,
        "cannot lower unknown"
    );
    assert_eq!(cls(json!("restricted"), Unknown), Restricted);
    assert_eq!(
        cls(json!("TOP-SECRET"), Internal),
        Unknown,
        "unrecognised is unknown"
    );
    assert_eq!(cls(json!(7), Internal), Unknown);
    assert_eq!(cls(json!("weird"), Restricted), Restricted);
    let none = json!({"ts": 1, "id.orig_h": "h"});
    assert_eq!(n.normalise(&none, &rc()).unwrap().classification, Internal);

    let mut m = base();
    m["classification"]["unrecognised"] = json!("default");
    let n2 = norm(m);
    assert_eq!(
        n2.normalise(&with(json!("TOP-SECRET")), &rc())
            .unwrap()
            .classification,
        Internal
    );
}

#[test]
fn kind_from_field() {
    let mut m = base();
    m["kind"] = json!({"field": "_path", "prefix": "zeek."});
    let n = norm(m.clone());
    let rec = json!({"ts": 1, "id.orig_h": "h", "_path": "conn"});
    assert_eq!(n.normalise(&rec, &rc()).unwrap().kind.as_str(), "zeek.conn");
    let bad = json!({"ts": 1, "id.orig_h": "h", "_path": "Has Spaces"});
    assert!(n.normalise(&bad, &rc()).is_err());
    m["kind"]["default"] = json!("zeek.other");
    let n = norm(m);
    assert_eq!(
        n.normalise(&bad, &rc()).unwrap().kind.as_str(),
        "zeek.other"
    );
}

#[test]
fn entities_attributes_and_payload_ref() {
    let m = json!({
        "kind": "app.login",
        "event_time": {"field": "time", "formats": ["rfc3339"]},
        "entities": [{"type": "user", "field": "users"}],
        "attributes": {"include": ["user.agent", "result", "absent"], "exclude": ["user.agent"]},
        "identity": {"native_id_field": "id"},
        "payload": "reference"
    });
    let n = norm(m);
    let rec = json!({"time": "2026-12-12T06:00:00Z", "id": 77, "users": ["a", "b", "a"],
        "user": {"agent": "curl"}, "result": "ok", "secret": "x"});
    let e = n.normalise(&rec, &rc()).unwrap();
    assert_eq!(e.entities.len(), 2, "duplicates removed");
    assert_eq!(
        e.attributes,
        json!({"result": "ok"}).as_object().unwrap().clone()
    );
    assert!(e.payload.is_none());
    let r = e.payload_ref.unwrap();
    assert_eq!((r.source.as_str(), r.id.as_str()), ("zeek-office", "77"));

    let n = norm(base());
    assert!(n.normalise(&json!({"ts": 1}), &rc()).is_err());
    assert!(
        n.normalise(&json!({"ts": 1, "id.orig_h": " padded "}), &rc())
            .is_err()
    );
    assert!(
        n.normalise(&json!({"ts": 1, "id.orig_h": {"o": 1}}), &rc())
            .is_err()
    );
}

#[test]
fn hostile_input_is_rejected_not_panicking() {
    let n = norm(base());
    for v in [json!([1, 2]), json!("x"), json!(null), json!(1)] {
        assert!(n.normalise(&v, &rc()).is_err());
    }
    let mut deep = json!(1);
    for _ in 0..100 {
        deep = json!({ "d": deep });
    }
    let rec = json!({"ts": 1, "id.orig_h": "h", "deep": deep});
    assert!(
        n.normalise(&rec, &rc())
            .unwrap_err()
            .0
            .contains("max_depth")
    );
    let text = format!("{}1{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(serde_json::from_str::<Value>(&text).is_err());
    let rec = json!({"ts": 1, "id.orig_h": "h", "big": "x".repeat(100_000)});
    assert!(n.normalise(&rec, &rc()).is_err());
    let rec = json!({"ts": 1, "id.orig_h": "h".repeat(1000)});
    assert!(n.normalise(&rec, &rc()).is_err());
    let mut many = serde_json::Map::new();
    for i in 0..600 {
        many.insert(format!("k{i}"), json!(i));
    }
    many.insert("ts".into(), json!(1));
    many.insert("id.orig_h".into(), json!("h"));
    assert!(n.normalise(&Value::Object(many), &rc()).is_err());
    let rec = json!({"ts": 1, "id.orig_h": "a\u{0000}b"});
    assert!(n.normalise(&rec, &rc()).is_err());
    let rec = json!({"ts": "1e300", "id.orig_h": "h"});
    assert!(n.normalise(&rec, &rc()).is_err());
    let rec = json!({"ts": -99999999999999999_i64, "id.orig_h": "h"});
    assert!(n.normalise(&rec, &rc()).is_err());
}

#[test]
fn config_round_trips_and_rejects_unknown_fields() {
    let m = mapping(base());
    let back: MappingConfig = serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
    assert_eq!(back, m);
    let mut bad = base();
    bad["evnt_time"] = json!({});
    assert!(serde_json::from_value::<MappingConfig>(bad).is_err());
}
