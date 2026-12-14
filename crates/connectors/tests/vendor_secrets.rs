mod common;

use common::vendor::*;
use common::*;
use serde_json::{Value, json};
use sfd_connectors::{OutputSink, SecretRef};
use sfd_plugins::Sink;
use std::io::Write;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const SECRETS: [&str; 7] = [
    "R0utingKey0123456789abcdefABCDEF",
    "hec-SECRET-TOKEN-LOGS",
    "genie-SECRET-KEY-LOGS",
    "es-SECRET-PASSWORD-LOGS",
    "TEAMSSIGLOGS1234",
    "jira-SECRET-TOKEN-LOGS",
    "snow-SECRET-PASSWORD-LOGS",
];

const KINDS: [&str; 7] = [
    "pagerduty",
    "splunk",
    "teams",
    "opsgenie",
    "elasticsearch",
    "jira",
    "servicenow",
];

fn assert_no_secret(what: &str, text: &str) {
    for s in SECRETS {
        assert!(!text.contains(s), "{what} leaks {s}: {text}");
    }
    for s in [SECRETS[3], SECRETS[5], SECRETS[6]] {
        let basic = base64_of(s);
        assert!(
            !text.contains(&basic),
            "{what} leaks an encoded basic credential: {text}"
        );
    }
}

fn config(kind: &str, base: &str) -> Value {
    let mut v = match kind {
        "pagerduty" => json!({"routing_key": "secret://k-pd", "api_base": base}),
        "splunk" => json!({"endpoint": base, "token": "secret://k-hec"}),
        "teams" => json!({"endpoint": base, "webhook_url": "secret://k-teams"}),
        "opsgenie" => json!({"api_key": "secret://k-genie", "api_base": base}),
        "jira" => json!({"base_url": base, "project_key": "SEC",
            "auth": {"type": "basic", "username": "u", "token": "secret://k-jira"}}),
        "servicenow" => json!({"instance_url": base,
            "auth": {"type": "basic", "username": "u", "password": "secret://k-snow"}}),
        _ => json!({"endpoint": base, "index": "sfd",
            "auth": {"type": "basic", "username": "u", "password": "secret://k-es"}}),
    };
    v["id"] = json!("hook");
    v["type"] = json!(kind);
    v["timeout"] = json!("2s");
    v["connect_timeout"] = json!("1s");
    v["rate_limit"] = Value::Null;
    v["redaction"] = json!({"max_classification": "internal", "on_exceed": "omit"});
    v
}

#[tokio::test]
async fn vendor_credentials_never_leak() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let srv = fake(|c| {
        let echo = format!("{:?} {}", c.headers, String::from_utf8_lossy(&c.body));
        json_response(
            400,
            json!({"message": echo, "text": echo, "error": {"type": "x", "reason": echo}}),
        )
    })
    .await;
    let b = base(srv.port());
    let env = vendor_env(
        srv.port(),
        &[
            ("secret://k-pd", SECRETS[0]),
            ("secret://k-hec", SECRETS[1]),
            ("secret://k-genie", SECRETS[2]),
            ("secret://k-es", SECRETS[3]),
            ("secret://k-jira", SECRETS[5]),
            ("secret://k-snow", SECRETS[6]),
        ],
    );
    env.secrets.insert(
        &SecretRef::parse("secret://k-teams").unwrap(),
        format!(
            "{b}/workflows/w/{}/invoke?api-version=1&sig={}",
            SECRETS[4], SECRETS[4]
        ),
    );
    let mut outputs = vec![];
    for kind in KINDS {
        let cfg = config(kind, &b);
        let s = OutputSink::from_value(cfg.clone(), env.deps.clone()).unwrap();
        outputs.push(format!("{s:?}"));
        outputs.push(serde_json::to_string(&s.describe()).unwrap());
        outputs.push(cfg.to_string());
        s.check_health().await.unwrap();
        let e = s.deliver(&request(finding())).await.unwrap_err();
        outputs.push(e.to_string());
        outputs.push(format!("{e:?}"));
        let e = s.deliver(&hostile_request()).await.unwrap_err();
        outputs.push(e.to_string());
    }
    env.dns.set(HOST, vec!["10.9.9.9".parse().unwrap()]);
    for kind in KINDS {
        let s = OutputSink::from_value(config(kind, &named_base(srv.port())), env.deps.clone())
            .unwrap();
        outputs.push(
            s.deliver(&request(finding()))
                .await
                .unwrap_err()
                .to_string(),
        );
        outputs.push(s.check_health().await.unwrap_err().to_string());
    }
    let seen: String = srv
        .requests()
        .iter()
        .map(|c| {
            format!(
                "{:?}{}{}",
                c.headers,
                c.query,
                String::from_utf8_lossy(&c.body)
            )
        })
        .collect();
    for s in SECRETS {
        assert!(
            seen.contains(s) || seen.contains(&base64_of(s)),
            "{s} was never sent"
        );
    }
    for (i, o) in outputs.iter().enumerate() {
        assert_no_secret(&format!("output {i}"), o);
    }
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("vendor sink request"),
        "logging was captured: {text}"
    );
    assert_no_secret("logs", &text);
}

fn base64_of(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(format!("u:{s}"))
}
