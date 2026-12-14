//! The hand-maintained Rust bindings (`src/proto.rs`) agree with the `.proto` on the wire.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use prost::Message;
use sfd_worker::proto as pb;

fn golden(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/golden/{name}.bin"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn check<M: Message + Default + PartialEq + std::fmt::Debug>(name: &str, expected: M) {
    let bytes = golden(name);
    let decoded = M::decode(&bytes[..]).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(decoded, expected, "{name}: decoded value differs");
    assert_eq!(
        expected.encode_to_vec(),
        bytes,
        "{name}: Rust encoding differs from protoc's"
    );
}

fn entity() -> pb::EntityRef {
    pb::EntityRef {
        r#type: "host".into(),
        id: "h-1".into(),
    }
}

#[test]
fn golden_messages_round_trip_byte_for_byte() {
    check(
        "HandshakeRequest",
        pb::HandshakeRequest {
            protocol_major: 1,
            protocol_minor: 2,
            host_version: "sfd/0.1.0".into(),
            expected_detector_id: "det-1".into(),
            config_json: "{\"k\":1}".into(),
        },
    );
    check(
        "HandshakeResponse",
        pb::HandshakeResponse {
            protocol_major: 1,
            protocol_minor: 3,
            plugin_id: "plug".into(),
            plugin_version: "1.2.3".into(),
            descriptor: Some(pb::DetectorDescriptor {
                id: "det-1".into(),
                version: "7".into(),
                required_kinds: vec!["dns.query".into(), "dns.answer".into()],
                optional_kinds: vec!["net.flow".into()],
                signals: vec!["dns.tunnel".into(), "dns.other".into()],
                state: Some(pb::StateNeeds {
                    prefixes: vec!["m".into(), "w/".into()],
                    max_keys: 11,
                    max_bytes: 1 << 40,
                }),
                needs_payload: true,
            }),
            sdk: "sfd_worker-python/0.1.0".into(),
            inherited_fds: vec![3, 70000, -1],
            refusal: "no".into(),
        },
    );
    check(
        "DetectRequest",
        pb::DetectRequest {
            tenant_id: "tenant_a".into(),
            clock_now_unix_nanos: 42,
            events: vec![pb::Event {
                event_id: "evt_abc".into(),
                source_id: "src-1".into(),
                kind: "dns.query".into(),
                event_time_unix_nanos: 1_767_571_200_123_456_789,
                ingest_time_unix_nanos: -5,
                entities: vec![
                    entity(),
                    pb::EntityRef {
                        r#type: "domain".into(),
                        id: "example.org".into(),
                    },
                ],
                attributes_json: "{\"query\":\"a.example.org\"}".into(),
                payload_json: Some("{\"raw\":1}".into()),
                payload_ref: Some(pb::PayloadRef {
                    source: "src-1".into(),
                    id: "rec-9".into(),
                }),
                classification: "confidential".into(),
                corrects: Some("evt_old".into()),
                timeliness: pb::Timeliness::Late as i32,
                watermark_unix_nanos: Some(0),
            }],
            gaps: vec![pb::DataGap {
                source_id: "src-2".into(),
                last_ingest_time_unix_nanos: 1,
                last_event_time_unix_nanos: 2,
                idle_deadline_unix_nanos: 3,
                watermark_before_unix_nanos: 4,
                watermark_after_unix_nanos: 5,
                resumed_at_unix_nanos: Some(6),
            }],
            state: vec![pb::StateEntry {
                key: "m".into(),
                value: vec![0, 0xff],
            }],
            request_id: 1 << 63,
        },
    );
    check(
        "DetectResponse",
        pb::DetectResponse {
            drafts: vec![pb::ObservationDraft {
                window_start_unix_nanos: 100,
                window_end_unix_nanos: 200,
                entities: vec![entity()],
                signal_type: "dns.tunnel".into(),
                score: -1.25,
                score_calibrated: true,
                dedupe_key: "det-1:h-1".into(),
                expected_value_json: Some("1".into()),
                observed_value_json: Some("2".into()),
                threshold_json: Some("3".into()),
                severity: "high".into(),
                classification: "restricted".into(),
                evidence: vec![pb::EvidenceDraft {
                    source_id: "src-1".into(),
                    event_id: Some("evt_abc".into()),
                    time_range_start_unix_nanos: Some(10),
                    time_range_end_unix_nanos: Some(20),
                    excerpt_json: Some("{\"q\":\"x\"}".into()),
                    classification: "internal".into(),
                }],
                attributes_json: "{\"a\":true}".into(),
            }],
            writes: vec![pb::StateWrite {
                key: "w/1".into(),
                value: b"v".to_vec(),
                delete: true,
            }],
            diagnostics_json: "{\"n\":1}".into(),
        },
    );
    check("HealthRequest", pb::HealthRequest {});
    check(
        "HealthResponse",
        pb::HealthResponse {
            serving: true,
            detail: "ok".into(),
            requests_served: 9,
        },
    );
}

fn proto_fields() -> BTreeMap<String, BTreeMap<u64, String>> {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("proto/sfd/worker/v1/worker.proto"),
    )
    .unwrap();
    let mut out: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap().trim();
        if let Some(rest) = line.strip_prefix("message ") {
            let name = rest.split([' ', '{']).next().unwrap().to_string();
            out.entry(name.clone()).or_default();
            current = Some(name);
        } else if line.starts_with('}') {
            current = None;
        } else if let Some(m) = &current
            && let Some((lhs, rhs)) = line.split_once('=')
        {
            let number: u64 = rhs.trim().trim_end_matches(';').trim().parse().unwrap();
            let ty = lhs
                .split_whitespace()
                .find(|w| !matches!(*w, "repeated" | "optional"))
                .unwrap()
                .to_string();
            out.get_mut(m).unwrap().insert(number, ty);
        }
    }
    out
}

fn varint(b: &[u8], i: &mut usize) -> u64 {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let byte = b[*i];
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

fn seen_fields(
    msg: &str,
    bytes: &[u8],
    schema: &BTreeMap<String, BTreeMap<u64, String>>,
    seen: &mut BTreeMap<String, BTreeSet<u64>>,
) {
    let mut i = 0;
    while i < bytes.len() {
        let key = varint(bytes, &mut i);
        let (field, wire) = (key >> 3, key & 7);
        seen.entry(msg.to_string()).or_default().insert(field);
        match wire {
            0 => {
                varint(bytes, &mut i);
            }
            1 => i += 8,
            5 => i += 4,
            2 => {
                let len = varint(bytes, &mut i) as usize;
                let body = &bytes[i..i + len];
                if let Some(ty) = schema[msg].get(&field)
                    && schema.contains_key(ty)
                {
                    seen_fields(ty, body, schema, seen);
                }
                i += len;
            }
            w => panic!("unexpected wire type {w} in {msg}"),
        }
    }
}

#[test]
fn golden_messages_cover_every_proto_field() {
    let schema = proto_fields();
    assert_eq!(schema.len(), 16, "parsed {:?}", schema.keys());
    assert!(schema.contains_key("HealthRequest"));
    let mut seen = BTreeMap::new();
    for top in [
        "HandshakeRequest",
        "HandshakeResponse",
        "DetectRequest",
        "DetectResponse",
        "HealthRequest",
        "HealthResponse",
    ] {
        seen_fields(top, &golden(top), &schema, &mut seen);
    }
    for (msg, fields) in &schema {
        for (n, ty) in fields {
            assert!(
                seen.get(msg).is_some_and(|s| s.contains(n)),
                "{msg} field {n} ({ty}) is not covered by a golden message"
            );
        }
    }
}
