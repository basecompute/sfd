//! Finding text is neutralised with the canonical `sfd_contracts::text` rule in every sink, on top
//! of each format's own escaping; correlation keys keep their exact bytes.

mod common;

use common::*;
use serde_json::{Value, json};
use sfd_connectors::egress::{AddressClass, EgressRuleConfig, NetworkMode};
use sfd_connectors::payload::{PayloadLimits, RedactionPolicy, encode_finding_event};
use sfd_connectors::{OutputSink, SecretRef};
use sfd_contracts::text::is_neutralised;
use sfd_plugins::Sink;

const HIDDEN: &[char] = &[
    '\u{0}',
    '\u{1b}',
    '\u{7f}',
    '\u{85}',
    '\r',
    '\u{202E}',
    '\u{2066}',
    '\u{200B}',
    '\u{200D}',
    '\u{2060}',
    '\u{FEFF}',
    '\u{00AD}',
    '\u{E0041}',
    '\u{2028}',
    '\u{2029}',
    '\u{2424}',
];

const SLACK_HOSTILE: &[&str] = &[
    "<https://evil.example|click me>",
    "<https://evil.example>",
    "<mailto:a@evil.example|mail>",
    "<!channel>",
    "<!here>",
    "<!everyone>",
    "<!here|here>",
    "<@U0123ABCD>",
    "<#C0123ABCD>",
    "<!subteam^S0123|@team>",
    "<!date^1392734382^{date}|x>",
    "@here @channel @everyone",
    "*bold* _italic_ ~strike~ `code` ```block```",
    "> quoted",
    "&lt;!channel&gt; &amp;",
    "＜!channel＞",
    "<!chan\u{200B}nel>",
    "https://evil.example/phish",
    "visit evil.example now",
    ":skull: :rotating_light:",
];

fn hostile(base: &str) -> String {
    let mut s = base.to_owned();
    s.extend(HIDDEN);
    s
}

fn hostile_finding() -> sfd_contracts::Finding {
    let mut f = finding();
    f.title = hostile(&SLACK_HOSTILE.join(" "));
    f.summary = hostile("line1\r\nline2\n\t\u{2028}tail");
    f.facts[0].claim = hostile("fact <!channel>");
    f.hypotheses[0].claim = hostile("hyp <https://evil.example|x>");
    f.recommended_actions = vec![hostile("act @here")];
    f.entities = vec![sfd_contracts::EntityRef::new(
        sfd_contracts::EntityType::new("user").unwrap(),
        sfd_contracts::EntityId::new("alice\u{202E}cod.exe").unwrap(),
    )];
    f.dedupe_key = sfd_contracts::DedupeKey::new("network-security:\u{200B}alice").unwrap();
    f
}

fn assert_clean(what: &str, s: &str, inline: bool) {
    for c in s.chars() {
        let bad = is_neutralised(c) || (inline && (c == '\n' || c == '\t'));
        assert!(!bad, "{what}: {c:?} survived in {s:?}");
    }
}

fn internal_policy() -> RedactionPolicy {
    RedactionPolicy {
        max_classification: sfd_contracts::EffectiveClassification::Internal,
        on_exceed: sfd_connectors::RedactionAction::Omit,
    }
}

#[test]
fn webhook_text_fields_are_neutralised_and_keys_exact() {
    let req = request(hostile_finding());
    let body = encode_finding_event(
        &req,
        &internal_policy(),
        &PayloadLimits {
            max_field_chars: 1 << 20,
            max_body_bytes: 1 << 22,
        },
    )
    .unwrap()
    .body;
    let v: Value = serde_json::from_slice(&body).unwrap();
    let f = &v["data"]["finding"];
    assert_clean("title", f["title"].as_str().unwrap(), true);
    assert_clean("summary", f["summary"].as_str().unwrap(), false);
    assert!(
        f["summary"]
            .as_str()
            .unwrap()
            .starts_with("line1\nline2\n\t")
    );
    assert_clean("fact", f["facts"][0]["claim"].as_str().unwrap(), false);
    assert_clean(
        "hypothesis",
        f["hypotheses"][0]["claim"].as_str().unwrap(),
        false,
    );
    assert_clean(
        "action",
        f["recommended_actions"][0].as_str().unwrap(),
        false,
    );
    assert_eq!(f["entities"][0]["id"], "alice\u{202E}cod.exe");
    assert_eq!(f["dedupe_key"], "network-security:\u{200B}alice");
    assert_eq!(
        f["title"].as_str().unwrap().chars().count(),
        req.finding.title.chars().count()
    );
}

#[tokio::test]
async fn slack_hostile_table_cannot_link_mention_or_format() {
    let srv = server(|_| async {
        response(
            200,
            &[],
            r#"{"ok":true,"channel":"C0123456789","ts":"1.1"}"#,
        )
    })
    .await;
    let env = env_with(
        NetworkMode::LocalOnly,
        vec![EgressRuleConfig {
            host: Some("127.0.0.1".into()),
            cidr: None,
            ports: vec![srv.port()],
            class: AddressClass::Loopback,
            allow_plaintext: false,
        }],
    );
    env.secrets.insert(
        &SecretRef::parse("secret://t").unwrap(),
        "xoxb-1111-2222-abcd",
    );
    let sink = OutputSink::from_value(
        json!({"id": "hook", "type": "slack", "token": "secret://t", "channel": "C0123456789",
               "api_base": format!("http://127.0.0.1:{}/api", srv.port()), "rate_limit": null,
               "redaction": {"max_classification": "internal"}}),
        env.deps.clone(),
    )
    .unwrap();
    sink.deliver(&request(hostile_finding())).await.unwrap();
    let body = body_json(&srv.requests()[0]);
    assert_eq!(body["mrkdwn"], false);
    assert_eq!(body["parse"], "none");
    assert_eq!(body["link_names"], false);
    assert_eq!(body["unfurl_links"], false);
    assert_eq!(body["unfurl_media"], false);

    let mut texts: Vec<(String, Value)> = Vec::new();
    fn walk(v: &Value, out: &mut Vec<(String, Value)>) {
        match v {
            Value::Object(o) => {
                if let (Some(Value::String(t)), Some(Value::String(_))) =
                    (o.get("type"), o.get("text"))
                {
                    out.push((t.clone(), v.clone()));
                }
                o.values().for_each(|x| walk(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(&body["blocks"], &mut texts);
    texts.push(("fallback".into(), json!({"text": body["text"]})));
    assert!(texts.len() > 4);
    for (kind, obj) in &texts {
        let text = obj["text"].as_str().unwrap();
        assert!(
            kind == "plain_text" || kind == "fallback",
            "untrusted text in {kind}: {text}"
        );
        if kind == "plain_text" {
            assert_eq!(obj["emoji"], false, "{text}");
        }
        assert!(!text.contains('<') && !text.contains('>'), "{text}");
        for (i, _) in text.match_indices('&') {
            let rest = &text[i..];
            assert!(
                rest.starts_with("&amp;") || rest.starts_with("&lt;") || rest.starts_with("&gt;"),
                "{text}"
            );
        }
        // URL schemes are defanged so clients do not auto-link them.
        assert!(!text.contains("://"), "{text}");
        assert!(!text.contains("mailto:"), "{text}");
        assert_clean(kind, text, false);
    }
    let header = body["blocks"][0]["text"]["text"].as_str().unwrap();
    assert_clean("header", header, true);
}

#[tokio::test]
async fn otlp_text_is_neutralised_and_correlation_attributes_exact() {
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value::Value as V;
    use prost::Message;
    let srv = server(|_| async { response(200, &[], Vec::<u8>::new()) }).await;
    let env = loopback_env(srv.port());
    let sink = OutputSink::from_value(
        json!({"id": "hook", "type": "otlp", "endpoint": format!("http://127.0.0.1:{}", srv.port())}),
        env.deps.clone(),
    )
    .unwrap();
    let mut req = request(hostile_finding());
    req.origin.deployment_id = "dep\u{200B}-1".into();
    sink.deliver(&req).await.unwrap();
    let decoded = ExportLogsServiceRequest::decode(srv.requests()[0].body.as_ref()).unwrap();
    let rec = &decoded.resource_logs[0].scope_logs[0].log_records[0];
    let s = |key: &str| -> String {
        rec.attributes
            .iter()
            .find(|kv| kv.key == key)
            .and_then(|kv| kv.value.as_ref())
            .and_then(|v| match &v.value {
                Some(V::StringValue(s)) => Some(s.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{key}"))
    };
    let Some(V::StringValue(body)) = rec.body.as_ref().and_then(|b| b.value.clone()) else {
        panic!()
    };
    assert_clean("body", &body, false);
    assert_clean("title attribute", &s("sfd.finding.title"), true);
    assert_eq!(s("sfd.origin.deployment_id"), "dep\u{200B}-1");
    assert_eq!(
        s("sfd.finding.dedupe_key"),
        "network-security:\u{200B}alice"
    );
    let entities = rec
        .attributes
        .iter()
        .find(|kv| kv.key == "sfd.finding.entities")
        .unwrap();
    let Some(V::ArrayValue(arr)) = entities.value.as_ref().and_then(|v| v.value.clone()) else {
        panic!()
    };
    assert_eq!(
        arr.values[0].value,
        Some(V::StringValue("user:alice\u{202E}cod.exe".into()))
    );
}
