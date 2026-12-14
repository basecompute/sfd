//! Native input presets: golden outputs, equivalence with the Collector-based OTLP presets and the
//! packs' expectations, determinism, and hostile input.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, ArrayValue, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use serde_json::{Value, json};
use sfd_contracts::{Classification, Event};
use sfd_ingest::loop_guard::Arrival;
use sfd_ingest::metrics::RecordLocation;
use sfd_ingest::otlp::{OtlpPayload, presets as otlp_presets};
use sfd_ingest::{LineShape, MappingConfig, RecordInput, RecordPipeline, presets};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/presets")
        .join(name)
}

fn pipeline(preset: &str) -> RecordPipeline {
    RecordPipeline::json(
        tenant(),
        source_id(preset.replace('_', "-").as_str()),
        presets::mapping(preset).unwrap(),
        Classification::Internal,
        None,
    )
    .unwrap()
}

fn input(i: usize) -> RecordInput<'static> {
    RecordInput {
        ingest_time: t("2026-12-12T07:00:00Z"),
        arrival: Arrival::JsonlFile,
        location: RecordLocation::Request { index: i },
        offset: None,
    }
}

async fn run_lines(p: &RecordPipeline, lines: &[&str]) -> (Vec<Event>, Vec<String>) {
    let (mut events, mut rejected) = (Vec::new(), Vec::new());
    for (i, l) in lines.iter().enumerate() {
        let out = p
            .finish(p.prepare_line(l.as_bytes(), &input(i)), None)
            .await
            .unwrap();
        events.extend(out.events);
        rejected.extend(out.rejected.into_iter().map(|(at, r)| format!("{at}: {r}")));
    }
    (events, rejected)
}

fn golden(name: &str, events: &[Event], rejected: &[String]) {
    let mut text = String::new();
    for e in events {
        text.push_str(&serde_json::to_string(e).unwrap());
        text.push('\n');
    }
    for r in rejected {
        text.push_str(&serde_json::to_string(&json!({"rejected": r})).unwrap());
        text.push('\n');
    }
    let path = data(&format!("{name}.golden.jsonl"));
    if std::env::var_os("SFD_UPDATE_GOLDENS").is_some() {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("{} missing: run with SFD_UPDATE_GOLDENS=1", path.display()));
    for (i, (a, b)) in text.lines().zip(want.lines()).enumerate() {
        assert_eq!(a, b, "{name} golden line {}", i + 1);
    }
    assert_eq!(
        text.lines().count(),
        want.lines().count(),
        "{name} golden length"
    );
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(data(name)).unwrap()
}

#[tokio::test]
async fn zeek_fixture_matches_its_golden_output() {
    let text = fixture("zeek.jsonl");
    let lines: Vec<&str> = text.lines().collect();
    let (events, rejected) = run_lines(&pipeline("zeek"), &lines).await;
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "network.flow",
            "dns.query",
            "http.request",
            "tls.handshake",
            "tls.certificate",
            "file.transfer",
            "ids.notice",
            "network.weird",
            "ssh.session",
            "email.smtp",
            "zeek.dhcp",
            "network.flow",
        ]
    );
    assert_eq!(rejected.len(), 2, "{rejected:?}");
    assert!(
        rejected[0].contains("invalid event time in ts"),
        "{rejected:?}"
    );
    assert!(
        rejected[1].contains("missing required entity field id.resp_h"),
        "{rejected:?}"
    );
    golden("zeek", &events, &rejected);
}

fn collector_request(line: &Value, file: &str) -> ExportLogsServiceRequest {
    fn any(v: &Value) -> AnyValue {
        let value = match v {
            Value::String(s) => any_value::Value::StringValue(s.clone()),
            Value::Bool(b) => any_value::Value::BoolValue(*b),
            Value::Number(n) if n.is_i64() || n.is_u64() => {
                any_value::Value::IntValue(n.as_i64().unwrap())
            }
            Value::Number(n) => any_value::Value::DoubleValue(n.as_f64().unwrap()),
            Value::Array(a) => any_value::Value::ArrayValue(ArrayValue {
                values: a.iter().map(any).collect(),
            }),
            other => any_value::Value::StringValue(other.to_string()),
        };
        AnyValue { value: Some(value) }
    }
    let obj = line.as_object().unwrap();
    let mut attributes = vec![KeyValue {
        key: "log.file.name".into(),
        value: Some(any(&json!(file))),
        ..Default::default()
    }];
    for (k, v) in obj {
        if k != "ts" {
            attributes.push(KeyValue {
                key: k.clone(),
                value: Some(any(v)),
                ..Default::default()
            });
        }
    }
    let ts = obj["ts"].to_string();
    let (secs, frac) = ts.split_once('.').unwrap_or((&ts, ""));
    let frac = format!("{frac:0<9}");
    let nanos: u64 =
        secs.parse::<u64>().unwrap() * 1_000_000_000 + frac[..9].parse::<u64>().unwrap();
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            scope_logs: vec![ScopeLogs {
                log_records: vec![LogRecord {
                    time_unix_nano: nanos,
                    attributes,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
}

fn comparable_parts(e: &Event) -> Value {
    let mut entities: Vec<(String, String)> = e
        .entities
        .iter()
        .map(|r| (r.entity_type.to_string(), r.id.to_string()))
        .collect();
    entities.sort();
    json!({
        "kind": e.kind,
        "event_time": e.event_time,
        "entities": entities,
        "attributes": e.attributes,
        "classification": e.classification,
        "tenant": e.tenant_id,
    })
}

#[tokio::test]
async fn zeek_native_and_collector_routes_agree_on_the_pack_fixtures() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs/network-security/fixtures");
    let native = pipeline("zeek");
    let otlp = RecordPipeline::otlp(
        tenant(),
        source_id("zeek"),
        otlp_presets::network_security(),
        Classification::Internal,
        None,
    )
    .unwrap();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_str().unwrap();
            n.ends_with(".conn.jsonl") || n.ends_with(".dns.jsonl")
        })
        .collect();
    files.sort();
    let mut compared = 0;
    for f in files {
        let name = f.file_name().unwrap().to_str().unwrap().to_owned();
        let log_type = if name.ends_with(".conn.jsonl") {
            "conn"
        } else {
            "dns"
        };
        let lines = native.with_line_shape(LineShape {
            text: false,
            inject: Some(("_path".into(), log_type.into())),
        });
        for (i, l) in std::fs::read_to_string(&f).unwrap().lines().enumerate() {
            if l.trim().is_empty() {
                continue;
            }
            let a = lines
                .finish(lines.prepare_line(l.as_bytes(), &input(i)), None)
                .await
                .unwrap();
            let rec: Value = serde_json::from_str(l).unwrap();
            let req = collector_request(&rec, &format!("{log_type}.log"));
            let b = otlp
                .finish(
                    otlp.prepare_otlp(&OtlpPayload::Logs(req), &input(i))
                        .unwrap(),
                    None,
                )
                .await
                .unwrap();
            assert!(a.rejected.is_empty() && b.rejected.is_empty(), "{name}:{i}");
            assert_eq!(a.events.len(), 1);
            assert_eq!(b.events.len(), 1);
            assert_eq!(
                comparable_parts(&a.events[0]),
                comparable_parts(&b.events[0]),
                "{name} line {}",
                i + 1
            );
            compared += 1;
        }
    }
    assert!(compared > 100, "compared {compared} records");
}

#[tokio::test]
async fn presets_are_deterministic_across_batch_splits() {
    for (preset, file) in [("zeek", "zeek.jsonl"), ("suricata", "suricata.jsonl")] {
        let text = fixture(file);
        let lines: Vec<&str> = text.lines().collect();
        let p = pipeline(preset);
        let (one_by_one, _) = run_lines(&p, &lines).await;
        let mut reversed = Vec::new();
        for l in lines.iter().rev() {
            let v: Value = serde_json::from_str(l).unwrap();
            let out = p
                .finish(p.prepare_record(&v, &input(0)), None)
                .await
                .unwrap();
            reversed.extend(out.events);
        }
        reversed.reverse();
        assert_eq!(one_by_one, reversed, "{preset}");
    }
}

#[tokio::test]
async fn suricata_fixture_matches_its_golden_output() {
    let text = fixture("suricata.jsonl");
    let lines: Vec<&str> = text.lines().collect();
    let (events, rejected) = run_lines(&pipeline("suricata"), &lines).await;
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "network.flow",
            "dns.query",
            "dns.answer",
            "dns.query",
            "ids.alert",
            "http.request",
            "tls.handshake",
            "file.transfer",
            "network.anomaly",
            "ssh.session",
            "email.smtp",
            "suricata.rdp",
        ]
    );
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    golden("suricata", &events, &rejected);
}

#[tokio::test]
async fn suricata_flows_and_dns_look_like_zeeks_to_the_network_pack() {
    let zeek_text = fixture("zeek.jsonl");
    let suri_text = fixture("suricata.jsonl");
    let (zeek, _) = run_lines(&pipeline("zeek"), &zeek_text.lines().collect::<Vec<_>>()).await;
    let (suri, _) = run_lines(
        &pipeline("suricata"),
        &suri_text.lines().collect::<Vec<_>>(),
    )
    .await;
    let pick = |events: &[Event], kind: &str| {
        events
            .iter()
            .find(|e| e.kind.as_str() == kind)
            .cloned()
            .unwrap()
    };
    for kind in ["network.flow", "dns.query"] {
        let (z, s) = (pick(&zeek, kind), pick(&suri, kind));
        let keys = |e: &Event| {
            let mut k: Vec<String> = e.attributes.keys().cloned().collect();
            k.sort();
            k
        };
        let (zk, sk) = (keys(&z), keys(&s));
        assert!(
            sk.iter().all(|k| zk.contains(k)),
            "{kind}: {sk:?} vs {zk:?}"
        );
        let needed: &[&str] = if kind == "dns.query" {
            &["proto", "query", "qtype_name"]
        } else {
            &[
                "proto",
                "service",
                "duration",
                "orig_bytes",
                "resp_bytes",
                "conn_state",
                "id.resp_p",
            ]
        };
        for k in needed {
            assert!(sk.iter().any(|x| x == k), "{kind}: {k} missing from {sk:?}");
        }
        let types = |e: &Event| {
            e.entities
                .iter()
                .map(|r| r.entity_type.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(types(&z), types(&s), "{kind}");
    }
    let flow = pick(&suri, "network.flow");
    assert_eq!(flow.attributes["proto"], json!("tcp"));
    assert_eq!(flow.attributes["orig_bytes"], json!(30257));
    let alert = pick(&suri, "ids.alert");
    assert_eq!(alert.attributes["signature_id"], json!(2001219));
    assert_eq!(
        alert.attributes["signature"],
        json!("ET SCAN Potential SSH Scan")
    );
    assert_eq!(
        alert.attributes["category"],
        json!("Attempted Information Leak")
    );
    assert_eq!(alert.attributes["severity"], json!(2));
}

#[test]
fn presets_are_selected_by_name_in_every_json_mapped_source() {
    use sfd_ingest::kafka::KafkaConfig;
    let jsonl: sfd_ingest::JsonlConfig = serde_json::from_value(json!({
        "path": "/var/log/zeek/conn.log", "format": {"json": {"preset": "zeek"}},
        "log_type_field": "_path"
    }))
    .unwrap();
    let sfd_ingest::RecordFormat::Json(m) = &jsonl.format else {
        panic!()
    };
    assert_eq!(m.preset.as_deref(), Some("zeek"));
    assert_eq!(
        jsonl.line_shape().inject,
        Some(("_path".to_owned(), "conn".to_owned()))
    );
    let kafka: KafkaConfig = serde_json::from_value(json!({
        "bootstrap": ["k:9092"],
        "topics": [{"name": "eve", "format": {"json": {"preset": "suricata", "classification": {"default": "confidential"}}}}]
    }))
    .unwrap();
    kafka.validate().unwrap();
    let http: sfd_ingest::HttpIngestConfig =
        serde_json::from_value(json!({"mapping": {"preset": "zeek"}})).unwrap();
    http.validate().unwrap();
    let e = serde_json::from_value::<sfd_ingest::HttpIngestConfig>(
        json!({"mapping": {"preset": "nope"}}),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("unknown preset") && e.contains("zeek"), "{e}");
    let m: MappingConfig = presets::mapping("suricata").unwrap();
    let again: MappingConfig = serde_json::from_value(serde_json::to_value(&m).unwrap()).unwrap();
    assert_eq!(m, again);
}

pub struct Rng(u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n.max(1) as u64) as usize
    }
}

fn mutate(v: &mut Value, rng: &mut Rng, depth: usize) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            let keys: Vec<String> = m.keys().cloned().collect();
            let k = &keys[rng.below(keys.len())];
            match rng.below(6) {
                0 => {
                    m.remove(k);
                }
                1 => {
                    m.insert(k.clone(), json!(null));
                }
                2 => {
                    m.insert(k.clone(), json!(rng.next_u64() as i64));
                }
                3 => {
                    m.insert(k.clone(), json!("x".repeat(rng.below(300))));
                }
                4 if depth < 40 => {
                    let inner = m.remove(k).unwrap_or(Value::Null);
                    m.insert(k.clone(), json!([inner, {"k": inner_clone_hint()}]));
                }
                _ => {
                    if let Some(x) = m.get_mut(k) {
                        mutate(x, rng, depth + 1);
                    }
                }
            }
        }
        Value::Array(a) if !a.is_empty() => {
            let i = rng.below(a.len());
            mutate(&mut a[i], rng, depth + 1);
        }
        Value::String(s) => {
            let bytes = ["\u{0}", "\\", "\"", "\u{1}", "é", "\u{202e}", "{{", "%s"];
            s.push_str(bytes[rng.below(bytes.len())]);
        }
        _ => *v = json!({"nested": [1, 2, {"deep": "x"}]}),
    }
}

fn inner_clone_hint() -> Value {
    json!("hint")
}

#[tokio::test]
async fn presets_survive_random_mutations() {
    for (preset, file) in [
        ("zeek", "zeek.jsonl"),
        ("suricata", "suricata.jsonl"),
        ("cloudtrail", "cloudtrail.jsonl"),
        ("kubernetes_audit", "kubernetes_audit.jsonl"),
        ("windows_event", "windows_event.jsonl"),
        ("osquery", "osquery.jsonl"),
        ("falco", "falco.jsonl"),
    ] {
        let p = pipeline(preset);
        let text = fixture(file);
        let records: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let mut rng = Rng(0x5eed_0000 ^ preset.len() as u64);
        for round in 0..3000 {
            let mut v = records[round % records.len()].clone();
            for _ in 0..1 + rng.below(4) {
                mutate(&mut v, &mut rng, 0);
            }
            let out = p
                .finish(p.prepare_record(&v, &input(round)), None)
                .await
                .unwrap();
            for e in &out.events {
                assert!(serde_json::to_vec(e).unwrap().len() < 1_000_000);
            }
        }
        for round in 0..2000 {
            let len = rng.below(512);
            let bytes: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
            let _ = p
                .finish(p.prepare_line(&bytes, &input(round)), None)
                .await
                .unwrap();
        }
    }
}

async fn via_syslog(preset: &str, file: &str) -> (Vec<Event>, Vec<String>) {
    use sfd_ingest::syslog::{ParseOptions, parse_message};
    let p = pipeline(preset);
    let text = fixture(file);
    let (mut events, mut rejected) = (Vec::new(), Vec::new());
    for (i, l) in text.lines().enumerate() {
        let rec = parse_message(
            l.as_bytes(),
            t("2026-12-12T06:30:00Z"),
            &ParseOptions::default(),
        );
        let out = p
            .finish(p.prepare_record(&rec, &input(i)), None)
            .await
            .unwrap();
        events.extend(out.events);
        rejected.extend(out.rejected.into_iter().map(|(at, r)| format!("{at}: {r}")));
    }
    (events, rejected)
}

#[tokio::test]
async fn cef_over_syslog_matches_its_golden_output() {
    let (events, rejected) = via_syslog("cef", "cef.log").await;
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "cef.palo_alto_networks.pan-os",
            "cef.trend_micro.deep_security_agent",
            "cef.check_point.vpn-1___firewall-1",
            "cef.acme.mail_gateway",
        ]
    );
    let first = &events[0];
    assert_eq!(first.event_time, t("2026-12-12T06:00:00Z"));
    assert_eq!(first.attributes["src_user"], json!("corp\\alice"));
    assert_eq!(first.attributes["dst_port"], json!(443));
    assert_eq!(first.attributes["proto"], json!("tcp"));
    assert_eq!(
        first.attributes["cef.ext"]["msg"],
        json!("blocked by policy = web-filter")
    );
    let ents: Vec<(String, String)> = first
        .entities
        .iter()
        .map(|r| (r.entity_type.to_string(), r.id.to_string()))
        .collect();
    assert!(
        ents.contains(&("host".into(), "10.0.0.12".into())),
        "{ents:?}"
    );
    assert!(ents.contains(&("destination".into(), "203.0.113.80".into())));
    assert!(ents.contains(&("user".into(), "corp\\alice".into())));
    assert!(ents.contains(&("device".into(), "fw1".into())));
    assert_eq!(
        events[2].attributes["message_text"],
        json!("Line one\nline two with a pipe | inside")
    );
    assert_eq!(rejected.len(), 2, "{rejected:?}");
    assert!(rejected[0].contains("not CEF"), "{rejected:?}");
    golden("cef", &events, &rejected);
}

#[tokio::test]
async fn leef_over_syslog_matches_its_golden_output() {
    let (events, rejected) = via_syslog("leef", "leef.log").await;
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "leef.microsoft.msexchange",
            "leef.lancope.stealthwatch",
            "leef.fortinet.fortigate",
            "leef.ibm.guardium",
        ]
    );
    assert_eq!(events[1].event_time, t("2026-12-12T06:00:01.250Z"));
    assert_eq!(events[1].attributes["leef.attrs"]["msg"], json!("a^b"));
    assert_eq!(events[2].attributes["src_ip"], json!("172.16.0.4"));
    assert_eq!(events[2].attributes["dst_port"], json!(53));
    assert_eq!(events[3].event_time, t("2026-12-12T06:00:03Z"));
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    assert!(
        rejected[0].contains("unsupported LEEF version"),
        "{rejected:?}"
    );
    golden("leef", &events, &rejected);
}

#[tokio::test]
async fn cef_from_text_lines() {
    let p = pipeline("cef").with_line_shape(LineShape {
        text: true,
        inject: None,
    });
    let line = "CEF:0|Acme|Mail Gateway|2.3|spam|Spam detected|Very-High|suser=attacker@example.com msg=x rt=1796104803000";
    let out = p
        .finish(p.prepare_line(line.as_bytes(), &input(0)), None)
        .await
        .unwrap();
    assert!(out.rejected.is_empty(), "{:?}", out.rejected);
    assert_eq!(out.events[0].kind.as_str(), "cef.acme.mail_gateway");
    assert_eq!(out.events[0].attributes["cef.severity_number"], json!(10));
}

#[test]
fn cef_and_leef_parsers_survive_arbitrary_input() {
    use sfd_ingest::formats::{Bounds, cef, leef};
    let bounds = Bounds {
        max_input_bytes: 8192,
        max_keys: 32,
        max_key_bytes: 32,
        max_value_bytes: 256,
    };
    let mut rng = Rng(0xcef1eef);
    let alphabet = b"CEFLEF:|=\\ \t^x0129abcnr.-_[]\n\xc3\xa9";
    for round in 0..20_000 {
        let len = rng.below(600);
        let mut bytes: Vec<u8> = (0..len)
            .map(|_| {
                if rng.below(4) == 0 {
                    rng.next_u64() as u8
                } else {
                    alphabet[rng.below(alphabet.len())]
                }
            })
            .collect();
        if round % 3 == 0 {
            let prefix: &[u8] = if round % 2 == 0 {
                b"CEF:0|"
            } else {
                b"LEEF:2.0|"
            };
            bytes.splice(0..0, prefix.iter().copied());
        }
        let s = String::from_utf8_lossy(&bytes);
        for out in [cef::parse(&s, &bounds), leef::parse(&s, &bounds)]
            .into_iter()
            .flatten()
        {
            for (k, v) in &out {
                assert!(k.len() <= 32);
                if let Some(inner) = v.as_object() {
                    assert!(inner.len() <= bounds.max_keys);
                    for (ik, iv) in inner {
                        assert!(ik.len() <= bounds.max_key_bytes);
                        assert!(
                            iv.as_str()
                                .is_none_or(|s| s.len() <= bounds.max_value_bytes)
                        );
                    }
                }
            }
        }
    }
}

async fn json_fixture(preset: &str) -> (Vec<Event>, Vec<String>) {
    let text = fixture(&format!("{preset}.jsonl"));
    let lines: Vec<&str> = text.lines().collect();
    run_lines(&pipeline(preset), &lines).await
}

fn entity_list(e: &Event) -> Vec<(String, String)> {
    e.entities
        .iter()
        .map(|r| (r.entity_type.to_string(), r.id.to_string()))
        .collect()
}

#[tokio::test]
async fn cloudtrail_matches_its_golden_output() {
    let (events, rejected) = json_fixture("cloudtrail").await;
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.kind.as_str() == "cloud.audit"));
    assert_eq!(rejected.len(), 2, "{rejected:?}");
    assert!(
        rejected[0].contains("record 0") && rejected[1].contains("record 1"),
        "{rejected:?}"
    );
    let denied = &events[1];
    assert_eq!(denied.attributes["errorCode"], json!("AccessDenied"));
    assert_eq!(denied.attributes["readOnly"], json!(false));
    let ents = entity_list(denied);
    assert!(ents.contains(&(
        "cloud.identity".into(),
        "arn:aws:sts::111122223333:assumed-role/deploy/ci-runner".into()
    )));
    assert!(ents.contains(&("cloud.account".into(), "111122223333".into())));
    assert!(ents.contains(&("ip".into(), "198.51.100.33".into())));
    assert!(ents.contains(&("cloud.resource".into(), "arn:aws:s3:::prod-backups".into())));
    assert_eq!(denied.classification, Classification::Confidential);
    golden("cloudtrail", &events, &rejected);
}

#[tokio::test]
async fn kubernetes_audit_matches_its_golden_output() {
    let (events, rejected) = json_fixture("kubernetes_audit").await;
    assert_eq!(events.len(), 4, "{rejected:?}");
    assert!(events.iter().all(|e| e.kind.as_str() == "k8s.audit"));
    assert_ne!(events[1].event_id, events[2].event_id);
    let sa = entity_list(&events[1]);
    assert!(sa.contains(&(
        "k8s.service_account".into(),
        "system:serviceaccount:ci:deployer".into()
    )));
    assert!(sa.contains(&(
        "k8s.resource".into(),
        "pods/kube-system/coredns-5d78c9869d-abcde".into()
    )));
    assert!(entity_list(&events[0]).contains(&("user".into(), "alice@example.com".into())));
    assert!(entity_list(&events[3]).contains(&("k8s.resource".into(), "nodes/node-1".into())));
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    golden("kubernetes_audit", &events, &rejected);
}

#[tokio::test]
async fn windows_events_from_both_shippers_match_their_golden_output() {
    let (events, rejected) = json_fixture("windows_event").await;
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "endpoint.process",
            "endpoint.network",
            "auth.logon",
            "endpoint.registry",
            "endpoint.file",
            "windows.event",
            "endpoint.process",
        ]
    );
    assert!(rejected.is_empty(), "{rejected:?}");
    let ps = &events[0];
    assert_eq!(ps.attributes["EventID"], json!(1));
    assert_eq!(
        ps.attributes["Channel"],
        json!("Microsoft-Windows-Sysmon/Operational")
    );
    assert_eq!(
        ps.attributes["CommandLine"],
        json!("powershell.exe -nop -w hidden -enc SQBFAFgA")
    );
    assert_eq!(
        ps.attributes["ParentImage"],
        json!("C:\\Windows\\explorer.exe")
    );
    assert_eq!(ps.attributes["ProcessId"], json!(4412));
    let logon = &events[2];
    assert_eq!(logon.attributes["EventID"], json!(4625));
    assert_eq!(logon.attributes["LogonType"], json!(3));
    assert_eq!(logon.event_time, t("2026-12-12T06:00:05Z"));
    assert!(entity_list(logon).contains(&("ip".into(), "198.51.100.200".into())));
    assert_eq!(
        events[3].attributes["TargetObject"],
        json!("HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater")
    );
    assert_eq!(events[3].classification, Classification::Confidential);
    golden("windows_event", &events, &rejected);
}

#[tokio::test]
async fn osquery_results_match_their_golden_output() {
    let (events, rejected) = json_fixture("osquery").await;
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "endpoint.osquery.pack_incident-response_listening_ports",
            "endpoint.osquery.suspicious_cron_entries",
            "endpoint.osquery.processes_snapshot",
            "endpoint.osquery.processes_snapshot",
        ]
    );
    assert_eq!(events[3].attributes["columns"]["name"], json!("nc"));
    assert_eq!(
        entity_list(&events[3]),
        vec![("host".to_owned(), "web-07".to_owned())]
    );
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    golden("osquery", &events, &rejected);
}

#[tokio::test]
async fn falco_alerts_match_their_golden_output() {
    let (events, rejected) = json_fixture("falco").await;
    assert_eq!(events.len(), 2);
    assert!(rejected.is_empty(), "{rejected:?}");
    let shell = &events[0];
    assert_eq!(shell.kind.as_str(), "runtime.alert");
    assert_eq!(
        shell.attributes["rule"],
        json!("Terminal shell in container")
    );
    assert_eq!(shell.attributes["priority"], json!("Notice"));
    let ents = entity_list(shell);
    for want in [
        ("host", "node-3"),
        ("container", "3f2a1b0c9d8e"),
        ("k8s.pod", "payments/api-7d9f"),
        ("k8s.namespace", "payments"),
        ("user", "root"),
        ("process", "/bin/bash"),
    ] {
        assert!(
            ents.contains(&(want.0.to_owned(), want.1.to_owned())),
            "{ents:?}"
        );
    }
    golden("falco", &events, &rejected);
}

#[tokio::test]
async fn presets_keep_the_event_time_bounds() {
    let p = pipeline("falco");
    let mut rec: Value =
        serde_json::from_str(fixture("falco.jsonl").lines().next().unwrap()).unwrap();
    rec["time"] = json!("2099-01-01T00:00:00Z");
    let out = p
        .finish(p.prepare_record(&rec, &input(0)), None)
        .await
        .unwrap();
    assert_eq!(out.events[0].event_time, t("2026-12-12T07:00:00Z"));
    assert_eq!(
        out.events[0].attributes["sfd.event_time_adjusted"]["original"],
        json!("2099-01-01T00:00:00Z")
    );
}
