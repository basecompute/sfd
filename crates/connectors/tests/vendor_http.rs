mod common;

use base64::Engine;
use common::vendor::*;
use common::*;
use serde_json::{Value, json};
use sfd_connectors::OutputSink;
use sfd_connectors::egress::NetworkMode;
use sfd_connectors::sinks::elasticsearch::ElasticsearchSink;
use sfd_connectors::sinks::opsgenie::OpsgenieSink;
use sfd_connectors::sinks::pagerduty::PagerDutySink;
use sfd_connectors::sinks::splunk::SplunkSink;
use sfd_connectors::sinks::teams::TeamsSink;
use sfd_contracts::FindingStatus;
use sfd_plugins::{FindingEventType, Sink};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PD_KEY: &str = "R0utingKey0123456789abcdefABCDEF";
const HEC_TOKEN: &str = "hec-0b5c-SECRET-TOKEN-1111";
const GENIE_KEY: &str = "genie-SECRET-KEY-2222";
const ES_KEY: &str = "ZXNrZXk6U0VDUkVUX0tFWV8zMzMz";
const ES_PASSWORD: &str = "es-SECRET-PASSWORD-4444";
const TEAMS_SIG: &str = "SIGSECRET5555";

const KINDS: [&str; 5] = ["pagerduty", "splunk", "teams", "opsgenie", "elasticsearch"];

fn teams_url(base: &str) -> String {
    format!("{base}/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig={TEAMS_SIG}")
}

fn env_for(port: u16, base: &str) -> Env {
    let env = vendor_env(
        port,
        &[
            ("secret://pd-key", PD_KEY),
            ("secret://hec-token", HEC_TOKEN),
            ("secret://genie-key", GENIE_KEY),
            ("secret://es-key", ES_KEY),
            ("secret://es-password", ES_PASSWORD),
        ],
    );
    env.secrets.insert(
        &sfd_connectors::SecretRef::parse("secret://teams-url").unwrap(),
        teams_url(base),
    );
    env
}

fn config_of(kind: &str, base: &str, extra: Value) -> Value {
    let mut v = match kind {
        "pagerduty" => json!({"routing_key": "secret://pd-key", "api_base": base}),
        "splunk" => json!({"endpoint": base, "token": "secret://hec-token", "index": "security"}),
        "teams" => json!({"endpoint": base, "webhook_url": "secret://teams-url"}),
        "opsgenie" => json!({"api_key": "secret://genie-key", "api_base": base}),
        "elasticsearch" => json!({
            "endpoint": base, "index": "sfd-findings",
            "auth": {"type": "api_key", "api_key": "secret://es-key"}
        }),
        _ => unreachable!(),
    };
    let o = v.as_object_mut().unwrap();
    o.insert("id".into(), json!("hook"));
    o.insert("type".into(), json!(kind));
    o.insert("timeout".into(), json!("3s"));
    o.insert("connect_timeout".into(), json!("1s"));
    o.insert("rate_limit".into(), Value::Null);
    if let Value::Object(e) = extra {
        o.extend(e);
    }
    v
}

fn build(kind: &str, env: &Env, base: &str, extra: Value) -> OutputSink {
    OutputSink::from_value(config_of(kind, base, extra), env.deps.clone())
        .unwrap_or_else(|e| panic!("{kind}: {e}"))
}

fn internal() -> Value {
    json!({"redaction": {"max_classification": "internal", "on_exceed": "omit"}})
}

fn accept(c: &Captured) -> axum::response::Response {
    match c.path.as_str() {
        "/v2/enqueue" => json_response(
            202,
            json!({"status": "success", "message": "Event processed", "dedup_key": "x"}),
        ),
        p if p.starts_with("/services/collector") => {
            json_response(200, json!({"text": "Success", "code": 0}))
        }
        p if p.starts_with("/v2/alerts") => json_response(
            202,
            json!({"result": "Request will be processed", "took": 0.1, "requestId": "req-1"}),
        ),
        p if p.starts_with("/workflows") => response(202, &[], ""),
        _ => json_response(201, json!({"_id": "x", "result": "created"})),
    }
}

#[tokio::test]
async fn pagerduty_exact_request() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let mut extra = internal();
    extra["dashboard_base_url"] = json!("https://sfd.internal:8081");
    extra["component"] = json!("network");
    let s = build("pagerduty", &env, &b, extra);
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id.as_deref(), Some("sfd-fnd_001"));
    let reqs = srv.requests();
    assert_eq!(reqs.len(), 1);
    let c = &reqs[0];
    assert_eq!(c.method, "POST");
    assert_eq!(c.path, "/v2/enqueue");
    assert_eq!(c.query, "");
    assert_eq!(header(c, "content-type"), "application/json");
    assert_eq!(header(c, "accept"), "application/json");
    assert!(header(c, "user-agent").starts_with("sfd-connectors/"));
    assert!(
        c.headers.get("authorization").is_none(),
        "the key travels in the body only"
    );
    let body = body_json(c);
    assert_eq!(
        body,
        json!({
            "routing_key": PD_KEY,
            "event_action": "trigger",
            "dedup_key": "sfd-fnd_001",
            "client": "Superfluid Defence",
            "client_url": "https://sfd.internal:8081/findings/fnd_001",
            "links": [{"href": "https://sfd.internal:8081/findings/fnd_001", "text": "Open in SFD"}],
            "payload": {
                "summary": "[HIGH] Unusual outbound data transfer",
                "source": "host_042",
                "severity": "error",
                "timestamp": "2026-12-12T06:16:00Z",
                "class": "security.suspected_data_exfiltration",
                "component": "network",
                "custom_details": {
                    "details": body["payload"]["custom_details"]["details"].clone(),
                    "finding_id": "fnd_001",
                    "revision": 1,
                    "status": "open",
                    "analysis_state": "pending",
                    "pack_id": "network-security",
                    "event_id": "evt_5f2c9a0d1e",
                    "deployment_id": "dep-lab-1",
                    "test": false,
                    "redacted": false,
                }
            }
        })
    );
    let details = body["payload"]["custom_details"]["details"]
        .as_str()
        .unwrap();
    assert!(details.contains("Severity: high"));
    assert!(details.contains("Outbound volume exceeded the configured baseline."));
    assert!(details.contains("[UNCONFIRMED] Possible unauthorised data transfer"));
}

#[test]
fn pagerduty_severity_mapping() {
    use sfd_connectors::sinks::pagerduty::severity;
    use sfd_contracts::Severity::*;
    assert_eq!(
        [Info, Low, Medium, High, Critical].map(severity),
        ["info", "warning", "warning", "error", "critical"]
    );
}

#[derive(Default)]
struct PdState {
    open: HashMap<String, bool>,
    incidents: usize,
}

#[tokio::test]
async fn pagerduty_lifecycle_and_retry_address_one_alert() {
    let state = Arc::new(Mutex::new(PdState::default()));
    let st = state.clone();
    let srv = fake(move |c| {
        let b: Value = serde_json::from_slice(&c.body).unwrap();
        let key = b["dedup_key"].as_str().unwrap().to_owned();
        let mut s = st.lock().unwrap();
        match b["event_action"].as_str().unwrap() {
            "trigger" => {
                if !s.open.get(&key).copied().unwrap_or(false) {
                    s.incidents += 1;
                }
                s.open.insert(key.clone(), true);
            }
            "resolve" => {
                s.open.insert(key.clone(), false);
            }
            _ => {}
        }
        json_response(202, json!({"status": "success", "dedup_key": key}))
    })
    .await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("pagerduty", &env, &b, internal());
    let [created, updated, resolved, reopened] = lifecycle();

    let mut ids = vec![];
    for r in [&created, &created, &updated] {
        ids.push(s.deliver(r).await.unwrap().external_id);
    }
    assert_eq!(
        state.lock().unwrap().incidents,
        1,
        "a retried trigger is not a new incident"
    );
    ids.push(s.deliver(&resolved).await.unwrap().external_id);
    assert!(!state.lock().unwrap().open["sfd-fnd_001"]);
    ids.push(s.deliver(&reopened).await.unwrap().external_id);
    assert_eq!(
        state.lock().unwrap().incidents,
        2,
        "reopen raises the same alert again"
    );
    assert!(ids.iter().all(|i| i.as_deref() == Some("sfd-fnd_001")));

    let actions: Vec<(String, String)> = srv
        .requests()
        .iter()
        .map(|c| {
            let b = body_json(c);
            (
                b["event_action"].as_str().unwrap().to_owned(),
                b["dedup_key"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        actions.iter().map(|a| a.0.as_str()).collect::<Vec<_>>(),
        ["trigger", "trigger", "trigger", "resolve", "trigger"]
    );
    assert!(actions.iter().all(|a| a.1 == "sfd-fnd_001"));
    let resolve = body_json(&srv.requests()[3]);
    assert_eq!(
        resolve,
        json!({"routing_key": PD_KEY, "event_action": "resolve", "dedup_key": "sfd-fnd_001"})
    );
    assert_eq!(
        body_json(&srv.requests()[2])["payload"]["summary"],
        "[HIGH] Unusual outbound data transfer (revision 2)"
    );
}

#[tokio::test]
async fn pagerduty_acknowledge_is_optional() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let ack = revision(2, FindingEventType::Updated, FindingStatus::Acknowledged);
    build("pagerduty", &env, &b, internal())
        .deliver(&ack)
        .await
        .unwrap();
    let mut extra = internal();
    extra["send_acknowledge"] = json!(true);
    build("pagerduty", &env, &b, extra)
        .deliver(&ack)
        .await
        .unwrap();
    let r = srv.requests();
    assert_eq!(body_json(&r[0])["event_action"], "trigger");
    assert_eq!(
        body_json(&r[1]),
        json!({"routing_key": PD_KEY, "event_action": "acknowledge", "dedup_key": "sfd-fnd_001"})
    );
}

#[tokio::test]
async fn pagerduty_test_notification_is_triggered_then_resolved() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let mut req = request(finding());
    req.synthetic_test = true;
    let r = build("pagerduty", &env, &b, internal())
        .deliver(&req)
        .await
        .unwrap();
    assert!(r.detail.unwrap().contains("test"));
    let reqs = srv.requests();
    assert_eq!(reqs.len(), 2);
    let t = body_json(&reqs[0]);
    assert!(
        t["payload"]["summary"]
            .as_str()
            .unwrap()
            .starts_with("[SFD TEST] [HIGH] ")
    );
    assert_eq!(t["payload"]["custom_details"]["test"], true);
    assert_eq!(body_json(&reqs[1])["event_action"], "resolve");
}

#[tokio::test]
async fn pagerduty_rejects_a_routing_key_that_is_not_one() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    env.secrets.insert(
        &sfd_connectors::SecretRef::parse("secret://pd-key").unwrap(),
        "bad key\r\nX: 1",
    );
    let e = permanent(
        build("pagerduty", &env, &b, internal())
            .deliver(&request(finding()))
            .await,
    );
    assert!(e.contains("not a PagerDuty integration key"), "{e}");
    assert!(!e.contains("bad key"));
    assert_eq!(srv.count(), 0);
}

#[tokio::test]
async fn splunk_exact_request() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("splunk", &env, &b, json!({"host": "sfd-lab"}));
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id, None);
    let c = &srv.requests()[0];
    assert_eq!(c.method, "POST");
    assert_eq!(c.path, "/services/collector/event");
    assert_eq!(header(c, "authorization"), format!("Splunk {HEC_TOKEN}"));
    assert_eq!(header(c, "content-type"), "application/json");
    assert!(c.headers.get("x-splunk-request-channel").is_none());
    let body = body_json(c);
    let created = finding().created_at.timestamp() as f64;
    assert_eq!(body["time"].as_f64().unwrap(), created);
    assert_eq!(body["host"], "sfd-lab");
    assert_eq!(body["source"], "sfd");
    assert_eq!(body["sourcetype"], "sfd:finding");
    assert_eq!(body["index"], "security");
    assert_eq!(
        body["fields"],
        json!({
            "sfd_event_id": "evt_5f2c9a0d1e",
            "sfd_event_type": "finding.created",
            "sfd_finding_id": "fnd_001",
            "sfd_revision": "1",
            "sfd_severity": "high",
            "sfd_status": "open",
            "sfd_test": "false",
        })
    );
    let ev = &body["event"];
    assert_eq!(ev["schema_version"], "1.0");
    assert_eq!(
        ev["origin"],
        json!({"deployment_id": "dep-lab-1", "finding_id": "fnd_001", "revision": 1})
    );
    assert_eq!(ev["idempotency_key"], "delivery:tenant_a:fnd_001:1:hook");
    assert_eq!(ev["finding"]["title"], "Unusual outbound data transfer");
    assert_eq!(ev["redaction"]["applied"], false);
    assert_eq!(
        body.as_object().unwrap().keys().collect::<Vec<_>>(),
        [
            "event",
            "fields",
            "host",
            "index",
            "source",
            "sourcetype",
            "time"
        ]
    );
}

#[tokio::test]
async fn splunk_one_event_per_revision_with_stable_keys() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("splunk", &env, &b, json!({}));
    let lc = lifecycle();
    for r in &lc {
        s.deliver(r).await.unwrap();
    }
    s.deliver(&lc[0]).await.unwrap();
    let fields: Vec<Value> = srv
        .requests()
        .iter()
        .map(|c| body_json(c)["fields"].clone())
        .collect();
    assert_eq!(fields.len(), 5);
    assert!(fields.iter().all(|f| f["sfd_finding_id"] == "fnd_001"));
    assert_eq!(
        fields
            .iter()
            .map(|f| f["sfd_event_type"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "finding.created",
            "finding.updated",
            "finding.resolved",
            "finding.updated",
            "finding.created"
        ]
    );
    assert_eq!(fields[0]["sfd_event_id"], fields[4]["sfd_event_id"]);
    assert_eq!(fields[2]["sfd_status"], "resolved");
}

#[tokio::test]
async fn splunk_indexer_acknowledgement() {
    const CHANNEL: &str = "0f6e4c1a-1b2c-4d5e-8f90-123456789abc";
    let polls = Arc::new(Mutex::new(0));
    let p2 = polls.clone();
    let srv = fake(move |c| {
        if c.path == "/services/collector/ack" {
            let mut n = p2.lock().unwrap();
            *n += 1;
            json_response(200, json!({"acks": {"7": *n >= 2}}))
        } else {
            json_response(200, json!({"text": "Success", "code": 0, "ackId": 7}))
        }
    })
    .await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build(
        "splunk",
        &env,
        &b,
        json!({"indexer_ack": true, "ack_channel": CHANNEL, "ack_timeout": "5s"}),
    );
    let r = s.deliver(&request(finding())).await.unwrap();
    assert!(r.detail.unwrap().contains("acknowledged (ackId 7)"));
    let reqs = srv.requests();
    assert_eq!(reqs.len(), 3);
    for c in &reqs {
        assert_eq!(header(c, "x-splunk-request-channel"), CHANNEL);
        assert_eq!(header(c, "authorization"), format!("Splunk {HEC_TOKEN}"));
    }
    assert_eq!(reqs[1].path, "/services/collector/ack");
    assert_eq!(reqs[1].query, format!("channel={CHANNEL}"));
    assert_eq!(body_json(&reqs[1]), json!({"acks": [7]}));

    // Never acknowledged: retried after ack_timeout.
    let srv = fake(|c| {
        if c.path == "/services/collector/ack" {
            json_response(200, json!({"acks": {"7": false}}))
        } else {
            json_response(200, json!({"text": "Success", "code": 0, "ackId": 7}))
        }
    })
    .await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build(
        "splunk",
        &env,
        &b,
        json!({"indexer_ack": true, "ack_channel": CHANNEL, "ack_timeout": "300ms"}),
    );
    let (m, _) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("did not acknowledge"), "{m}");
}

#[tokio::test]
async fn teams_exact_request() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let mut extra = internal();
    extra["dashboard_base_url"] = json!("https://sfd.internal:8081");
    let s = build("teams", &env, &b, extra);
    s.deliver(&request(finding())).await.unwrap();
    let c = &srv.requests()[0];
    assert_eq!(c.method, "POST");
    assert_eq!(c.path, "/workflows/abc/triggers/manual/paths/invoke");
    assert_eq!(c.query, format!("api-version=1&sig={TEAMS_SIG}"));
    assert_eq!(header(c, "content-type"), "application/json");
    assert!(c.headers.get("authorization").is_none());
    let body = body_json(c);
    assert_eq!(body["type"], "message");
    let att = &body["attachments"][0];
    assert_eq!(
        att["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    assert_eq!(att["contentUrl"], Value::Null);
    let card = &att["content"];
    assert_eq!(card["type"], "AdaptiveCard");
    assert_eq!(card["version"], "1.4");
    assert_eq!(card["body"][0]["text"], "New finding: high severity");
    assert_eq!(
        card["body"][1]["inlines"][0]["text"],
        "Unusual outbound data transfer"
    );
    assert_eq!(
        card["actions"],
        json!([{"type": "Action.OpenUrl", "title": "Open in SFD", "url": "https://sfd.internal:8081/findings/fnd_001"}])
    );
}

#[tokio::test]
async fn teams_card_shows_priority_and_the_disposition() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("teams", &env, &b, internal());
    let mut v = serde_json::to_value(finding()).unwrap();
    v["priority"] = json!("low");
    v["disposition"] = json!({
        "kind": "likely_benign", "state": "confirmed",
        "basis": {"kind": "change_record", "change_id": "CHG-1042",
            "change_kind": "deployment", "starts_at": "2026-12-12T05:30:00Z",
            "ends_at": "2026-12-12T07:00:00Z", "source_id": "ci"},
        "recommended_by": {"stage": "triage"}, "fact_ref": "g1",
        "set_at": "2026-12-12T06:17:00Z",
        "confirmed": {"at": "2026-12-12T06:20:00Z", "by": "user:u1"},
    });
    for (f, priority, disposition) in [
        (serde_json::from_value(v).unwrap(), "low", true),
        (finding(), "normal", false),
    ] {
        s.deliver(&request(f)).await.unwrap();
        let body = body_json(srv.requests().last().unwrap());
        let card = &body["attachments"][0]["content"];
        let facts = card["body"][2]["facts"].as_array().unwrap();
        assert!(
            facts.contains(&json!({"title": "Priority", "value": priority})),
            "{facts:?}"
        );
        let text = card["body"].to_string();
        assert_eq!(
            text.contains("likely benign (confirmed); basis: change record CHG-1042 (deployment) from ci, 2026-12-12T05:30:00Z to 2026-12-12T07:00:00Z (host fact g1)"),
            disposition,
            "{text}"
        );
        assert_eq!(text.contains("Disposition"), disposition);
    }
}

#[tokio::test]
async fn teams_one_card_per_event_and_retry_only_when_refused() {
    let n = Arc::new(Mutex::new(0));
    let n2 = n.clone();
    let srv = fake(move |_| {
        let mut n = n2.lock().unwrap();
        *n += 1;
        if *n == 2 {
            response(429, &[("retry-after", "3")], "")
        } else {
            response(202, &[], "")
        }
    })
    .await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("teams", &env, &b, internal());
    let [created, updated, resolved, reopened] = lifecycle();
    s.deliver(&created).await.unwrap();
    let (_, after) = retryable(s.deliver(&updated).await);
    assert_eq!(after, Some(Duration::from_secs(3)));
    s.deliver(&updated).await.unwrap();
    s.deliver(&resolved).await.unwrap();
    s.deliver(&reopened).await.unwrap();
    let heads: Vec<String> = srv
        .requests()
        .iter()
        .map(|c| {
            body_json(c)["attachments"][0]["content"]["body"][0]["text"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        heads,
        [
            "New finding: high severity",
            "Updated: high severity",
            "Updated: high severity",
            "Resolved: high severity",
            "Updated: high severity"
        ]
    );
}

#[tokio::test]
async fn teams_legacy_webhook_answers() {
    for (body, ok, retry) in [
        ("1", true, false),
        (
            "Webhook message delivery failed with error: Microsoft Teams endpoint returned HTTP error 429",
            false,
            true,
        ),
        (
            "Webhook message delivery failed with error: Bad payload",
            false,
            false,
        ),
    ] {
        let srv = fake(move |_| response(200, &[], body)).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        let r = build("teams", &env, &b, internal())
            .deliver(&request(finding()))
            .await;
        match (ok, retry) {
            (true, _) => assert!(r.is_ok(), "{body}: {r:?}"),
            (false, true) => drop(retryable(r)),
            (false, false) => drop(permanent(r)),
        }
    }
}

#[tokio::test]
async fn teams_secret_url_must_be_on_the_approved_origin() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    env.secrets.insert(
        &sfd_connectors::SecretRef::parse("secret://teams-url").unwrap(),
        format!("https://elsewhere.example/hook?sig={TEAMS_SIG}"),
    );
    let s = build("teams", &env, &b, internal());
    let e = permanent(s.deliver(&request(finding())).await);
    assert!(
        e.contains("not an http(s) URL on the configured endpoint"),
        "{e}"
    );
    assert!(!e.contains(TEAMS_SIG) && !e.contains("elsewhere"), "{e}");
    assert_eq!(srv.count(), 0);
    let e = s.check_health().await.unwrap_err().to_string();
    assert!(!e.contains(TEAMS_SIG), "{e}");
}

#[tokio::test]
async fn teams_config_requires_an_origin_only_endpoint() {
    let env = env_for(9, "http://127.0.0.1:9");
    let e = OutputSink::from_value(
        config_of("teams", "http://127.0.0.1:9/workflows/abc", json!({})),
        env.deps.clone(),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("origin only"), "{e}");
}

#[tokio::test]
async fn opsgenie_exact_request() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let mut extra = internal();
    extra["tags"] = json!(["soc"]);
    let s = build("opsgenie", &env, &b, extra);
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id.as_deref(), Some("sfd-fnd_001"));
    assert!(r.detail.unwrap().contains("req-1"));
    let reqs = srv.requests();
    assert_eq!(reqs.len(), 1, "a created finding is one request");
    let c = &reqs[0];
    assert_eq!(c.method, "POST");
    assert_eq!(c.path, "/v2/alerts");
    assert_eq!(c.query, "");
    assert_eq!(header(c, "authorization"), format!("GenieKey {GENIE_KEY}"));
    let body = body_json(c);
    assert_eq!(body["message"], "Unusual outbound data transfer");
    assert_eq!(body["alias"], "sfd-fnd_001");
    assert_eq!(body["priority"], "P2");
    assert_eq!(body["entity"], "host_042");
    assert_eq!(body["source"], "Superfluid Defence");
    assert_eq!(
        body["tags"],
        json!(["sfd", "severity:high", "pack:network-security", "soc"])
    );
    assert_eq!(body["details"]["finding_id"], "fnd_001");
    assert_eq!(body["details"]["revision"], "1");
    assert!(
        body["description"]
            .as_str()
            .unwrap()
            .contains("Facts (backed by evidence):")
    );
    assert_eq!(
        body.as_object().unwrap().keys().collect::<Vec<_>>(),
        [
            "alias",
            "description",
            "details",
            "entity",
            "message",
            "priority",
            "source",
            "tags"
        ]
    );
}

#[test]
fn opsgenie_priority_mapping() {
    use sfd_connectors::sinks::opsgenie::priority;
    use sfd_contracts::Severity::*;
    assert_eq!(
        [Info, Low, Medium, High, Critical].map(priority),
        ["P5", "P4", "P3", "P2", "P1"]
    );
}

#[derive(Default)]
struct GenieAlert {
    open: bool,
    count: u32,
    message: String,
    priority: String,
}

#[tokio::test]
async fn opsgenie_lifecycle_and_retry_address_one_alias() {
    let alerts: Arc<Mutex<(HashMap<String, GenieAlert>, usize)>> = Arc::default();
    let a2 = alerts.clone();
    let srv = fake(move |c| {
        let b: Value = serde_json::from_slice(&c.body).unwrap_or(Value::Null);
        let mut guard = a2.lock().unwrap();
        let (map, created) = &mut *guard;
        let segs: Vec<&str> = c.path.trim_start_matches('/').split('/').collect();
        match (c.method.as_str(), segs.as_slice()) {
            ("POST", ["v2", "alerts"]) => {
                let alias = b["alias"].as_str().unwrap().to_owned();
                let a = map.entry(alias).or_default();
                if a.open {
                    a.count += 1;
                } else {
                    *created += 1;
                    *a = GenieAlert {
                        open: true,
                        count: 1,
                        message: b["message"].as_str().unwrap().into(),
                        priority: b["priority"].as_str().unwrap().into(),
                    };
                }
            }
            (m, ["v2", "alerts", alias, field]) => {
                assert_eq!(c.query, "identifierType=alias");
                let Some(a) = map.get_mut(*alias) else {
                    return json_response(404, json!({"message": "Alert does not exist"}));
                };
                match (m, *field) {
                    ("POST", "close") => a.open = false,
                    ("PUT", "message") => a.message = b["message"].as_str().unwrap().into(),
                    ("PUT", "priority") => a.priority = b["priority"].as_str().unwrap().into(),
                    ("PUT", "description") => {}
                    other => panic!("unexpected {other:?}"),
                }
            }
            other => panic!("unexpected {other:?}"),
        }
        json_response(
            202,
            json!({"result": "Request will be processed", "requestId": "r"}),
        )
    })
    .await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("opsgenie", &env, &b, internal());
    let [created, mut updated, resolved, reopened] = lifecycle();
    updated.finding.severity = sfd_contracts::Severity::Critical;

    let mut ids = vec![];
    for r in [&created, &created] {
        ids.push(s.deliver(r).await.unwrap().external_id);
    }
    assert_eq!(
        alerts.lock().unwrap().1,
        1,
        "a retried create is de-duplicated by alias"
    );
    ids.push(s.deliver(&updated).await.unwrap().external_id);
    {
        let g = alerts.lock().unwrap();
        let a = &g.0["sfd-fnd_001"];
        assert_eq!(a.message, "Unusual outbound data transfer (revision 2)");
        assert_eq!(a.priority, "P1");
        assert_eq!(g.1, 1);
    }
    ids.push(s.deliver(&resolved).await.unwrap().external_id);
    assert!(!alerts.lock().unwrap().0["sfd-fnd_001"].open);
    ids.push(s.deliver(&reopened).await.unwrap().external_id);
    assert!(alerts.lock().unwrap().0["sfd-fnd_001"].open);
    assert!(ids.iter().all(|i| i.as_deref() == Some("sfd-fnd_001")));

    let calls: Vec<String> = srv
        .requests()
        .iter()
        .map(|c| format!("{} {}", c.method, c.path))
        .collect();
    assert_eq!(
        calls,
        [
            "POST /v2/alerts",
            "POST /v2/alerts",
            "POST /v2/alerts",
            "PUT /v2/alerts/sfd-fnd_001/message",
            "PUT /v2/alerts/sfd-fnd_001/description",
            "PUT /v2/alerts/sfd-fnd_001/priority",
            "POST /v2/alerts/sfd-fnd_001/close",
            "POST /v2/alerts",
            "PUT /v2/alerts/sfd-fnd_001/message",
            "PUT /v2/alerts/sfd-fnd_001/description",
            "PUT /v2/alerts/sfd-fnd_001/priority",
        ]
    );
    assert_eq!(
        body_json(&srv.requests()[6]),
        json!({"source": "Superfluid Defence", "user": "sfd"})
    );
}

#[tokio::test]
async fn opsgenie_update_before_the_alert_exists_is_retried() {
    let srv = fake(|c| {
        if c.method == "PUT" {
            json_response(404, json!({"message": "Alert does not exist"}))
        } else {
            json_response(202, json!({"result": "Request will be processed"}))
        }
    })
    .await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("opsgenie", &env, &b, internal());
    let (m, _) = retryable(s.deliver(&lifecycle()[1]).await);
    assert!(m.contains("not created the alert yet"), "{m}");
}

#[tokio::test]
async fn opsgenie_test_notification_is_created_then_closed() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let mut req = request(finding());
    req.synthetic_test = true;
    build("opsgenie", &env, &b, internal())
        .deliver(&req)
        .await
        .unwrap();
    let r = srv.requests();
    assert_eq!(r.len(), 2);
    assert!(
        body_json(&r[0])["message"]
            .as_str()
            .unwrap()
            .starts_with("[SFD TEST] ")
    );
    assert!(
        body_json(&r[0])["tags"]
            .as_array()
            .unwrap()
            .contains(&json!("test"))
    );
    assert_eq!(r[1].path, "/v2/alerts/sfd-fnd_001/close");
}

#[test]
fn opsgenie_region_selects_the_host() {
    let rule = |h: &str| sfd_connectors::EgressRuleConfig {
        host: Some(h.into()),
        cidr: None,
        ports: vec![443],
        class: sfd_connectors::AddressClass::Public,
        allow_plaintext: false,
    };
    let env = env_with(
        NetworkMode::External,
        vec![rule("api.opsgenie.com"), rule("api.eu.opsgenie.com")],
    );
    for (region, host) in [
        ("us", "https://api.opsgenie.com"),
        ("eu", "https://api.eu.opsgenie.com"),
    ] {
        let s = OpsgenieSink::from_value(
            json!({"id": "hook", "type": "opsgenie", "api_key": "secret://genie-key", "region": region}),
            env.deps.clone(),
        )
        .unwrap();
        let d = s.describe();
        assert_eq!(d.destination, format!("{host}:443"));
        assert!(d.leaves_trust_boundary);
    }
}

#[tokio::test]
async fn elasticsearch_exact_request() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("elasticsearch", &env, &b, json!({"pipeline": "sfd-enrich"}));
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(
        r.external_id.as_deref(),
        Some("delivery:tenant_a:fnd_001:1:hook")
    );
    let c = &srv.requests()[0];
    assert_eq!(c.method, "PUT");
    assert_eq!(
        c.path,
        "/sfd-findings/_create/delivery:tenant_a:fnd_001:1:hook"
    );
    assert_eq!(c.query, "pipeline=sfd-enrich");
    assert_eq!(header(c, "authorization"), format!("ApiKey {ES_KEY}"));
    assert_eq!(header(c, "content-type"), "application/json");
    let doc = body_json(c);
    assert_eq!(doc["@timestamp"], "2026-12-12T06:16:00Z");
    assert_eq!(
        doc["sfd"],
        json!({
            "finding_id": "fnd_001", "revision": 1, "severity": "high", "status": "open",
            "event_type": "finding.created", "deployment_id": "dep-lab-1"
        })
    );
    assert_eq!(doc["schema_version"], "1.0");
    assert_eq!(doc["finding"]["title"], "Unusual outbound data transfer");
    assert_eq!(doc["idempotency_key"], "delivery:tenant_a:fnd_001:1:hook");
}

#[tokio::test]
async fn elasticsearch_auth_forms() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    build(
        "elasticsearch",
        &env,
        &b,
        json!({"auth": {"type": "basic", "username": "sfd_writer", "password": "secret://es-password"}}),
    )
    .deliver(&request(finding()))
    .await
    .unwrap();
    env.secrets.insert(
        &sfd_connectors::SecretRef::parse("secret://es-key").unwrap(),
        "keyid:SECRETKEY",
    );
    build("elasticsearch", &env, &b, json!({}))
        .deliver(&request(finding()))
        .await
        .unwrap();
    let r = srv.requests();
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    assert_eq!(
        header(&r[0], "authorization"),
        format!("Basic {}", b64(&format!("sfd_writer:{ES_PASSWORD}")))
    );
    assert_eq!(
        header(&r[1], "authorization"),
        format!("ApiKey {}", b64("keyid:SECRETKEY"))
    );
}

#[tokio::test]
async fn elasticsearch_one_document_per_revision_and_retries_do_not_duplicate() {
    let docs: Arc<Mutex<HashMap<String, Value>>> = Arc::default();
    let d2 = docs.clone();
    let srv = fake(move |c| {
        let mut d = d2.lock().unwrap();
        if d.contains_key(&c.path) {
            return json_response(
                409,
                json!({"error": {"type": "version_conflict_engine_exception", "reason": "document already exists"}, "status": 409}),
            );
        }
        d.insert(c.path.clone(), serde_json::from_slice(&c.body).unwrap());
        json_response(201, json!({"_id": "x", "result": "created"}))
    })
    .await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let s = build("elasticsearch", &env, &b, json!({}));
    let lc = lifecycle();
    for r in &lc {
        s.deliver(r).await.unwrap();
    }
    let again = s.deliver(&lc[0]).await.unwrap();
    assert!(again.detail.unwrap().contains("already indexed"));
    let d = docs.lock().unwrap();
    assert_eq!(d.len(), 4);
    let statuses: Vec<&str> = (1..=4)
        .map(|n| {
            d[&format!("/sfd-findings/_create/delivery:tenant_a:fnd_001:{n}:hook")]["sfd"]["status"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(statuses, ["open", "open", "resolved", "open"]);
}

#[tokio::test]
async fn elasticsearch_document_id_is_one_path_segment() {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    let mut req = request(finding());
    req.idempotency_key = sfd_contracts::IdempotencyKey::new("a/../_all?x=1#f").unwrap();
    build("elasticsearch", &env, &b, json!({}))
        .deliver(&req)
        .await
        .unwrap();
    assert_eq!(
        srv.requests()[0].path,
        "/sfd-findings/_create/a%2F..%2F_all%3Fx=1%23f"
    );
    assert_eq!(srv.requests()[0].query, "");
}

#[tokio::test]
async fn elasticsearch_errors() {
    for (status, body, retry, needle) in [
        (
            429,
            json!({"error": {"type": "es_rejected_execution_exception", "reason": "rejected execution"}, "status": 429}),
            true,
            "rejected execution",
        ),
        (
            400,
            json!({"error": {"type": "mapper_parsing_exception", "reason": "failed to parse field [x]"}, "status": 400}),
            false,
            "mapper_parsing_exception: failed to parse field [x]",
        ),
        (
            409,
            json!({"error": {"type": "other_conflict", "reason": "nope"}, "status": 409}),
            false,
            "other_conflict",
        ),
        (
            404,
            json!({"error": {"type": "index_not_found_exception", "reason": "no such index [sfd-findings]"}, "status": 404}),
            false,
            "index_not_found_exception",
        ),
    ] {
        let srv = fake(move |_| json_response(status, body.clone())).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        let r = build("elasticsearch", &env, &b, json!({}))
            .deliver(&request(finding()))
            .await;
        let m = if retry { retryable(r).0 } else { permanent(r) };
        assert!(m.contains(needle), "{status}: {m}");
    }
}

async fn first_body(
    kind: &str,
    extra: Value,
    req: &sfd_plugins::DeliveryRequest,
) -> (Value, usize) {
    let srv = fake(accept).await;
    let b = base(srv.port());
    let env = env_for(srv.port(), &b);
    build(kind, &env, &b, extra).deliver(req).await.unwrap();
    let r = srv.requests();
    (body_json(&r[0]), r[0].body.len())
}

#[tokio::test]
async fn errors_are_classified_with_bounded_sanitised_reasons() {
    let reason_body = |kind: &str, text: &str| -> Value {
        match kind {
            "pagerduty" => json!({"status": "invalid event", "message": text, "errors": ["e1"]}),
            "splunk" => json!({"text": text, "code": 6}),
            "teams" => json!({"error": {"code": "BadRequest", "message": text}}),
            "opsgenie" => json!({"message": text, "took": 0.0, "requestId": "r"}),
            _ => json!({"error": {"type": "x_exception", "reason": text}, "status": 400}),
        }
    };
    for kind in KINDS {
        let own = match kind {
            "pagerduty" => PD_KEY,
            "splunk" => HEC_TOKEN,
            "opsgenie" => GENIE_KEY,
            "elasticsearch" => ES_KEY,
            _ => "",
        };
        let teams = if kind == "teams" {
            teams_url("http://x")
        } else {
            String::new()
        };
        let hostile = format!(
            "bad \u{1b}[31mthing\r\nX-Evil: 1 {own} {teams} {}",
            "z".repeat(5000)
        );
        for (status, headers, retry) in [
            (
                429u16,
                vec![("retry-after", "7")],
                Some(Some(Duration::from_secs(7))),
            ),
            (503, vec![], Some(None)),
            (500, vec![], Some(None)),
            (400, vec![], None),
            (401, vec![], None),
            (403, vec![], None),
            (422, vec![], None),
            (302, vec![("location", "http://elsewhere.example/")], None),
        ] {
            let body = reason_body(kind, &hostile).to_string();
            let srv = fake(move |_| {
                let mut r = response(status, &headers, body.clone());
                r.headers_mut()
                    .insert("content-type", "application/json".parse().unwrap());
                r
            })
            .await;
            let b = base(srv.port());
            let env = env_for(srv.port(), &b);
            let r = build(kind, &env, &b, internal())
                .deliver(&request(finding()))
                .await;
            let message = match retry {
                Some(after) => {
                    let (m, a) = retryable(r);
                    if let Some(after) = after {
                        assert_eq!(a, Some(after), "{kind} {status}");
                    }
                    m
                }
                None => permanent(r),
            };
            assert!(
                message.contains(&status.to_string()),
                "{kind} {status}: {message}"
            );
            if status == 302 {
                assert!(message.contains("redirect"), "{kind}: {message}");
            } else if kind != "teams" || status != 302 {
                assert!(
                    message.contains("bad"),
                    "{kind} {status}: the reason is reported: {message}"
                );
            }
            for secret in [PD_KEY, HEC_TOKEN, GENIE_KEY, ES_KEY, TEAMS_SIG] {
                assert!(
                    !message.contains(secret),
                    "{kind} {status} leaks: {message}"
                );
            }
            assert!(
                !message.contains('\r') && !message.contains('\n') && !message.contains('\u{1b}'),
                "{kind}: {message:?}"
            );
            assert!(
                message.chars().count() < 600,
                "{kind} {status}: unbounded ({})",
                message.len()
            );
        }
    }
}

#[tokio::test]
async fn timeouts_and_refused_connections_are_retryable() {
    for kind in KINDS {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let b = base(port);
        let env = env_for(port, &b);
        retryable(
            build(kind, &env, &b, internal())
                .deliver(&request(finding()))
                .await,
        );
        // The server accepts and never answers.
        let addr = raw_server(|_sock| async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
        })
        .await;
        let b = base(addr.port());
        let env = env_for(addr.port(), &b);
        let s = build(
            kind,
            &env,
            &b,
            json!({"timeout": "300ms", "connect_timeout": "200ms"}),
        );
        let t = std::time::Instant::now();
        retryable(s.deliver(&request(finding())).await);
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "{kind}: timeout not honoured"
        );
    }
}

#[tokio::test]
async fn classification_ceiling_omits_or_blocks() {
    for kind in KINDS {
        let srv = fake(accept).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        build(kind, &env, &b, json!({}))
            .deliver(&confidential_request())
            .await
            .unwrap();
        for c in srv.requests() {
            let text = String::from_utf8_lossy(&c.body).to_lowercase();
            assert!(
                !text.contains(&SENTINEL.to_lowercase()),
                "{kind}: confidential content reached the destination: {text}"
            );
        }
        let srv = fake(accept).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        let s = build(
            kind,
            &env,
            &b,
            json!({"redaction": {"max_classification": "internal", "on_exceed": "block"}}),
        );
        let e = permanent(s.deliver(&confidential_request()).await);
        assert!(e.contains("confidential"), "{kind}: {e}");
        assert_eq!(srv.count(), 0, "{kind}: blocked content was sent");
    }
}

#[tokio::test]
async fn block_never_prevents_closing_the_external_object() {
    for kind in ["pagerduty", "opsgenie"] {
        let srv = fake(accept).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        let s = build(
            kind,
            &env,
            &b,
            json!({"redaction": {"max_classification": "public", "on_exceed": "block"}}),
        );
        let mut resolved = lifecycle()[2].clone();
        resolved.finding.classification = sfd_contracts::Classification::Restricted;
        s.deliver(&resolved).await.unwrap();
        let text = String::from_utf8_lossy(&srv.requests()[0].body).into_owned();
        assert!(!text.contains("Unusual outbound"), "{kind}: {text}");
    }
}

#[tokio::test]
async fn hostile_text_is_neutralised_in_every_format() {
    for kind in KINDS {
        let (body, _) = first_body(kind, json!({}), &hostile_request()).await;
        let mut all = vec![];
        strings(&body, &mut all);
        let derived: Vec<&String> = all.iter().filter(|s| s.contains("alert(1)")).collect();
        assert!(!derived.is_empty(), "{kind}: the title is delivered");
        for s in &derived {
            assert_clean(s, true);
            assert!(!s.contains("\nX-Injected") || s.contains("\n"), "{kind}");
        }
        let single: Vec<&Value> = match kind {
            "pagerduty" => vec![&body["payload"]["summary"]],
            "opsgenie" => vec![&body["message"]],
            "teams" => vec![&body["attachments"][0]["content"]["body"][1]["inlines"][0]["text"]],
            "splunk" => vec![&body["event"]["finding"]["title"]],
            _ => vec![&body["finding"]["title"]],
        };
        for v in single {
            let s = v.as_str().unwrap();
            assert!(s.contains("alert(1)"), "{kind}: {s}");
            assert_clean(s, false);
        }
        if kind == "teams" {
            let card = &body["attachments"][0]["content"];
            for block in card["body"].as_array().unwrap() {
                // Markdown-capable elements never carry finding text.
                if block["type"] == "TextBlock" {
                    assert!(
                        !block["text"].as_str().unwrap().contains("alert(1)"),
                        "{block}"
                    );
                }
                if block["type"] == "FactSet" {
                    assert!(!block.to_string().contains("alert(1)"));
                }
            }
            assert!(
                !body.to_string().contains("https://evil.example"),
                "links are defanged"
            );
            assert!(body.to_string().contains("https[:]//evil.example"));
        }
        if kind == "splunk" || kind == "elasticsearch" {
            let doc = if kind == "splunk" {
                &body["event"]
            } else {
                &body
            };
            assert_eq!(
                doc["finding"]["title"].as_str().unwrap(),
                sfd_contracts::text::neutralise_inline(HOSTILE_TITLE)
            );
        }
    }
}

#[tokio::test]
async fn bodies_are_bounded() {
    for kind in KINDS {
        let (body, len) = first_body(kind, json!({}), &huge_request()).await;
        let max = match kind {
            "pagerduty" => 256 * 1024,
            "teams" => 28 * 1024,
            "opsgenie" => 64 * 1024,
            _ => 1024 * 1024,
        };
        assert!(len <= max, "{kind}: {len} > {max}");
        if kind == "pagerduty" {
            assert!(body["payload"]["summary"].as_str().unwrap().chars().count() <= 1024);
        }
        if kind == "opsgenie" {
            assert!(body["message"].as_str().unwrap().chars().count() <= 130);
            assert!(body["description"].as_str().unwrap().chars().count() <= 15000);
        }
        let srv = fake(accept).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        let s = build(kind, &env, &b, json!({"max_body_bytes": 1024}));
        let e = permanent(s.deliver(&huge_request()).await);
        assert!(e.contains("max_body_bytes"), "{kind}: {e}");
        assert_eq!(srv.count(), 0);
    }
}

#[tokio::test]
async fn egress_refuses_before_any_byte() {
    for kind in KINDS {
        let srv = fake(accept).await;
        let other = vendor_env(srv.port() ^ 1, &[]);
        let b = base(srv.port());
        let e = OutputSink::from_value(config_of(kind, &b, json!({})), other.deps.clone())
            .unwrap_err()
            .to_string();
        assert!(e.contains("egress"), "{kind}: {e}");

        let named = named_base(srv.port());
        let env = env_for(srv.port(), &named);
        let s = build(kind, &env, &named, internal());
        env.dns.set(HOST, vec!["10.1.2.3".parse().unwrap()]);
        let r = s.deliver(&request(finding())).await;
        let m = match r {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{kind}: delivered through a denied address"),
        };
        assert!(m.contains("egress") || m.contains("denied"), "{kind}: {m}");
        assert!(s.check_health().await.is_err());
        assert_eq!(srv.count(), 0, "{kind}: bytes were sent");
    }
}

#[tokio::test]
async fn misaddressed_and_cancelled_deliveries_send_nothing() {
    for kind in KINDS {
        let srv = fake(accept).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        let s = build(kind, &env, &b, internal());
        let mut r = request(finding());
        r.sink_id = sfd_contracts::SinkId::new("other").unwrap();
        permanent(s.deliver(&r).await);
        let token = tokio_util::sync::CancellationToken::new();
        let s = build(kind, &env, &b, internal()).with_cancellation(token.clone());
        token.cancel();
        retryable(s.deliver(&request(finding())).await);
        assert_eq!(srv.count(), 0, "{kind}");
    }
}

#[tokio::test]
async fn descriptions_name_the_destination_and_boundary() {
    for (kind, saas, max) in [
        ("pagerduty", true, "public"),
        ("splunk", false, "internal"),
        ("teams", true, "public"),
        ("opsgenie", true, "public"),
        ("elasticsearch", false, "internal"),
    ] {
        let srv = fake(accept).await;
        let b = base(srv.port());
        let env = env_for(srv.port(), &b);
        let s = build(kind, &env, &b, json!({}));
        let d = s.describe();
        assert_eq!(d.kind, kind);
        assert_eq!(d.destination, b);
        assert_eq!(d.leaves_trust_boundary, saas, "{kind}");
        assert_eq!(
            serde_json::to_value(d.max_classification).unwrap(),
            max,
            "{kind}"
        );
        assert!(!d.signed);
        s.check_health().await.unwrap();
        assert_eq!(srv.count(), 0, "{kind}: check_health sends nothing");
        let dbg = format!("{s:?}");
        for secret in [PD_KEY, HEC_TOKEN, GENIE_KEY, ES_KEY, TEAMS_SIG] {
            assert!(!dbg.contains(secret));
        }
    }
}

#[tokio::test]
async fn missing_secret_is_permanent_and_named_without_value() {
    for kind in KINDS {
        let srv = fake(accept).await;
        let b = base(srv.port());
        let env = vendor_env(srv.port(), &[]);
        let s = build(kind, &env, &b, internal());
        let e = s
            .deliver(&request(finding()))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("secret://"), "{kind}: {e}");
        assert_eq!(srv.count(), 0);
    }
}

#[test]
fn concrete_types_are_reachable() {
    fn is_sink<T: Sink>() {}
    is_sink::<PagerDutySink>();
    is_sink::<SplunkSink>();
    is_sink::<TeamsSink>();
    is_sink::<OpsgenieSink>();
    is_sink::<ElasticsearchSink>();
}

#[test]
fn output_metadata_for_the_daemon() {
    use sfd_connectors::output::{
        SUPPORTED_TYPES, default_redaction, destination_fields, destination_of,
    };
    for kind in SUPPORTED_TYPES {
        assert!(default_redaction(kind).is_some(), "{kind}");
        assert!(destination_fields(kind).contains(&"/ca_file"), "{kind}");
    }
    assert_eq!(
        destination_of(&json!({"type": "pagerduty", "routing_key": "secret://k"})).as_deref(),
        Some("https://events.pagerduty.com:443")
    );
    assert_eq!(
        destination_of(&json!({"type": "opsgenie", "region": "eu"})).as_deref(),
        Some("https://api.eu.opsgenie.com:443")
    );
    assert_eq!(
        destination_of(&json!({"type": "splunk", "endpoint": "https://s.internal:8088/x?y"}))
            .as_deref(),
        Some("https://s.internal:8088")
    );
    for kind in KINDS {
        let srv_port = 9;
        let b = base(srv_port);
        let env = env_for(srv_port, &b);
        let d = build(kind, &env, &b, json!({})).describe();
        let p = default_redaction(kind).unwrap();
        assert_eq!(
            (d.max_classification, d.on_exceed),
            (p.max_classification, p.on_exceed),
            "{kind}"
        );
    }
}
