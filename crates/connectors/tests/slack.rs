//! Slack sink against a local fake Slack Web API.

mod common;

use common::*;
use serde_json::{Value, json};
use sfd_connectors::egress::{EgressRuleConfig, NetworkMode};
use sfd_connectors::slack::{HEADER_MAX, SECTION_MAX};
use sfd_connectors::{
    AddressClass, OutputSink, RedactionAction, RedactionPolicy, SecretRef, SlackSink,
    SlackSinkConfig,
};
use sfd_contracts::{AnalysisState, Classification, EffectiveClassification, SinkId};
use sfd_plugins::{FindingEventType, Sink, SinkError};
use std::time::Duration;

const TOKEN: &str = "xoxb-1111-2222-ABCDEFabcdef";
const CHANNEL: &str = "C0123456789";
const ROOT: &str = "C0123456789:1700000000.000100";

fn token_ref() -> SecretRef {
    SecretRef::parse("secret://slack-bot").unwrap()
}

fn slack_env(port: u16) -> Env {
    let env = env_with(
        NetworkMode::LocalOnly,
        vec![EgressRuleConfig {
            host: Some("127.0.0.1".into()),
            cidr: None,
            ports: vec![port],
            class: AddressClass::Loopback,
            allow_plaintext: false,
        }],
    );
    env.secrets.insert(&token_ref(), TOKEN);
    env
}

fn slack_config(port: u16) -> SlackSinkConfig {
    let mut c = SlackSinkConfig::new(SinkId::new("hook").unwrap(), token_ref(), CHANNEL);
    c.api_base = format!("http://127.0.0.1:{port}/api");
    c.timeout = sfd_connectors::ConfigDuration(Duration::from_secs(3));
    c.connect_timeout = sfd_connectors::ConfigDuration(Duration::from_secs(1));
    c.rate_limit = None;
    c
}

fn slack_sink(env: &Env, port: u16, tweak: impl FnOnce(&mut SlackSinkConfig)) -> SlackSink {
    let mut c = slack_config(port);
    tweak(&mut c);
    SlackSink::new(c, env.deps.clone()).unwrap()
}

fn full_content(c: &mut SlackSinkConfig) {
    c.redaction = RedactionPolicy {
        max_classification: EffectiveClassification::Internal,
        on_exceed: RedactionAction::Omit,
    };
    c.dashboard_base_url = Some("https://sfd.example/ui/".into());
}

async fn ok_slack() -> TestServer {
    server(|_| async {
        response(
            200,
            &[("content-type", "application/json")],
            r#"{"ok":true,"channel":"C0123456789","ts":"1700000000.000100","message":{}}"#,
        )
    })
    .await
}

fn texts(body: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    fn walk(v: &Value, out: &mut Vec<(String, String)>) {
        match v {
            Value::Object(o) => {
                if let (Some(Value::String(t)), Some(Value::String(text))) =
                    (o.get("type"), o.get("text"))
                {
                    out.push((t.clone(), text.clone()));
                }
                o.values().for_each(|v| walk(v, out));
            }
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    walk(&body["blocks"], &mut out);
    out
}

fn all_text(body: &Value) -> String {
    texts(body)
        .into_iter()
        .map(|(_, t)| t)
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn posts_a_readable_message() {
    let srv = ok_slack().await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), full_content);
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id.as_deref(), Some(ROOT));

    let c = srv.requests().remove(0);
    assert_eq!(c.path, "/api/chat.postMessage");
    assert_eq!(header(&c, "authorization"), format!("Bearer {TOKEN}"));
    assert_eq!(
        header(&c, "content-type"),
        "application/json; charset=utf-8"
    );
    let b = body_json(&c);
    assert_eq!(b["channel"], CHANNEL);
    assert_eq!(b["mrkdwn"], false);
    assert_eq!(b["parse"], "none");
    assert_eq!(b["link_names"], false);
    assert_eq!(b["unfurl_links"], false);
    assert!(b.get("thread_ts").is_none());
    assert_eq!(b["blocks"][0]["type"], "header");
    assert_eq!(
        b["blocks"][0]["text"]["text"],
        "[HIGH] Unusual outbound data transfer"
    );
    let text = all_text(&b);
    for needle in [
        "Severity: HIGH | Confidence: medium (uncalibrated) | Status: open | Priority: normal | Analysis: pending | Event: finding.created",
        "ANALYSIS PENDING: automated analysis has not finished. Do not treat this finding as cleared or safe.",
        "Outbound volume materially exceeds the host's baseline.",
        "Facts (backed by evidence):\n• Outbound volume exceeded the configured baseline. (1 evidence item)",
        "Hypotheses (not established facts):\n• [UNCONFIRMED] Possible unauthorised data transfer",
        "Entities:\n• host host_042",
        "Evidence items: 1 · Finding fnd_001 revision 1 · Pack network-security",
        "<https://sfd.example/ui/findings/fnd_001|Open finding fnd_001 in SFD>",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in {text}");
    }
    let mrkdwn: Vec<_> = texts(&b)
        .into_iter()
        .filter(|(t, _)| t == "mrkdwn")
        .collect();
    assert_eq!(mrkdwn.len(), 1);
    assert!(
        b["text"]
            .as_str()
            .unwrap()
            .contains("analysis pending: not cleared")
    );
    assert_eq!(b["metadata"]["event_type"], "sfd_finding");
    assert_eq!(
        b["metadata"]["event_payload"],
        json!({"deployment_id": "dep-lab-1", "finding_id": "fnd_001", "revision": 1,
               "event_id": "evt_5f2c9a0d1e", "test": false})
    );
}

#[tokio::test]
async fn updates_thread_under_the_original_and_resolution_is_broadcast() {
    let srv = server(|_| async {
        response(
            200,
            &[],
            r#"{"ok":true,"channel":"C0123456789","ts":"1700000999.000200"}"#,
        )
    })
    .await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), full_content);

    let mut req = request(finding());
    req.event_type = FindingEventType::Updated;
    req.external_id = Some(ROOT.into());
    let r = s.deliver(&req).await.unwrap();
    assert_eq!(r.external_id.as_deref(), Some(ROOT));
    let b = body_json(&srv.requests()[0]);
    assert_eq!(b["thread_ts"], "1700000000.000100");
    assert!(b.get("reply_broadcast").is_none());
    assert!(
        b["blocks"][0]["text"]["text"]
            .as_str()
            .unwrap()
            .starts_with("[UPDATED] [HIGH]")
    );

    let mut f = finding();
    f.status = sfd_contracts::FindingStatus::Resolved;
    f.closed_at = Some(now());
    let mut req = request(f);
    req.event_type = FindingEventType::Resolved;
    req.external_id = Some(ROOT.into());
    s.deliver(&req).await.unwrap();
    let b = body_json(&srv.requests()[1]);
    assert_eq!(b["thread_ts"], "1700000000.000100");
    assert_eq!(b["reply_broadcast"], true);
    let text = all_text(&b);
    assert!(
        b["blocks"][0]["text"]["text"]
            .as_str()
            .unwrap()
            .starts_with("[RESOLVED] [HIGH]")
    );
    // Resolved while analysis is pending is never presented as cleared.
    assert!(
        text.contains("This is not a confirmation that the activity was safe."),
        "{text}"
    );

    for ext in [
        "C9999999999:1700000000.000100",
        "garbage",
        "C0123456789:notats",
    ] {
        let mut req = request(finding());
        req.event_type = FindingEventType::Updated;
        req.external_id = Some(ext.into());
        let r = s.deliver(&req).await.unwrap();
        assert_eq!(
            r.external_id.as_deref(),
            Some("C0123456789:1700000999.000200")
        );
        let b = body_json(srv.requests().last().unwrap());
        assert!(b.get("thread_ts").is_none(), "{ext}");
    }
}

#[tokio::test]
async fn complete_analysis_has_no_warning() {
    let srv = ok_slack().await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), full_content);
    for (state, warned) in [
        (AnalysisState::Complete, false),
        (AnalysisState::NotRequested, false),
        (AnalysisState::Incomplete, true),
        (AnalysisState::Denied, true),
    ] {
        let mut f = finding();
        f.analysis_state = state;
        s.deliver(&request(f)).await.unwrap();
        let b = body_json(srv.requests().last().unwrap());
        let text = all_text(&b);
        assert_eq!(
            text.contains("Do not treat this finding as cleared"),
            warned,
            "{state:?}"
        );
    }
}

#[tokio::test]
async fn slack_errors_map_to_sink_errors() {
    use std::sync::Mutex;
    type Reply = (u16, Vec<(String, String)>, String);
    let reply: std::sync::Arc<Mutex<Reply>> =
        std::sync::Arc::new(Mutex::new((200, vec![], String::new())));
    let r2 = reply.clone();
    let srv = server(move |_| {
        let (code, headers, body) = r2.lock().unwrap().clone();
        async move {
            let h: Vec<(&str, &str)> = headers
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            response(code, &h, body)
        }
    })
    .await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), full_content);
    let set = |code: u16, headers: &[(&str, &str)], body: &str| {
        *reply.lock().unwrap() = (
            code,
            headers
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
            body.to_owned(),
        );
    };
    let req = request(finding());

    set(429, &[("retry-after", "30")], "");
    match s.deliver(&req).await {
        Err(SinkError::Retryable { retry_after, .. }) => {
            assert_eq!(retry_after, Some(Duration::from_secs(30)))
        }
        other => panic!("{other:?}"),
    }
    for (code, permanent) in [
        ("invalid_auth", true),
        ("not_in_channel", true),
        ("channel_not_found", true),
        ("some_new_error", true),
        ("ratelimited", false),
        ("internal_error", false),
        ("fatal_error", false),
    ] {
        set(200, &[], &format!(r#"{{"ok":false,"error":"{code}"}}"#));
        match s.deliver(&req).await {
            Err(SinkError::Permanent(m)) if permanent => assert!(m.contains(code), "{m}"),
            Err(SinkError::Retryable { message, .. }) if !permanent => {
                assert!(message.contains(code), "{message}")
            }
            other => panic!("{code}: {other:?}"),
        }
    }
    set(200, &[], r#"{"ok":false,"error":"not_in_channel"}"#);
    let Err(SinkError::Permanent(m)) = s.deliver(&req).await else {
        panic!()
    };
    assert!(m.contains("invite the app"), "{m}");
    set(
        200,
        &[],
        r#"{"ok":false,"error":"x\r\nInjected: <!channel>"}"#,
    );
    let Err(SinkError::Permanent(m)) = s.deliver(&req).await else {
        panic!()
    };
    assert!(!m.contains('\n') && !m.contains('<'), "{m}");
    set(500, &[], "oops");
    assert!(matches!(
        s.deliver(&req).await,
        Err(SinkError::Retryable { .. })
    ));
    set(404, &[], "no_service");
    assert!(matches!(
        s.deliver(&req).await,
        Err(SinkError::Permanent(_))
    ));
    set(200, &[], "<html>proxy</html>");
    assert!(matches!(
        s.deliver(&req).await,
        Err(SinkError::Retryable { .. })
    ));
}

#[tokio::test]
async fn synthetic_test_is_marked() {
    let srv = ok_slack().await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), full_content);
    let mut req = request(finding());
    req.synthetic_test = true;
    s.deliver(&req).await.unwrap();
    let b = body_json(&srv.requests()[0]);
    let header_text = b["blocks"][0]["text"]["text"].as_str().unwrap();
    assert!(
        header_text.starts_with("[SFD TEST] [HIGH] Unusual"),
        "{header_text}"
    );
    assert_eq!(header_text.matches("[SFD TEST]").count(), 1);
    assert!(b["text"].as_str().unwrap().starts_with("[SFD TEST]"));
    assert_eq!(b["metadata"]["event_payload"]["test"], true);
}

#[tokio::test]
async fn hostile_text_cannot_forge_mentions_links_or_formatting() {
    let srv = ok_slack().await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), |c| {
        c.redaction = RedactionPolicy {
            max_classification: EffectiveClassification::Internal,
            on_exceed: RedactionAction::Omit,
        };
    });
    let hostile = "<!channel> <!here|here> <@U0123> <#C0123> <https://evil.example|click here> \
                   *bold* _it_ ~strike~ `code` ```block``` &amp; &lt;!everyone&gt; \u{202E}gnp.exe\u{0}\u{1b}[2J\u{200B}";
    let mut f = finding();
    f.title = format!("{hostile}{}", "T".repeat(500));
    f.summary = format!("{hostile}\n{}", "S".repeat(20_000));
    f.facts = (0..25)
        .map(|i| sfd_contracts::finding::Fact {
            claim: format!("{i} {hostile}"),
            evidence_refs: vec![sfd_contracts::EvidenceId::new("ev_001").unwrap()],
        })
        .collect();
    f.entities = vec![sfd_contracts::EntityRef::new(
        sfd_contracts::EntityType::new("user").unwrap(),
        sfd_contracts::EntityId::new("<!everyone> \u{202E}evil").unwrap(),
    )];
    s.deliver(&request(f)).await.unwrap();
    let c = srv.requests().remove(0);
    let b = body_json(&c);

    for (kind, text) in texts(&b) {
        assert_eq!(
            kind, "plain_text",
            "untrusted text in a {kind} object: {text}"
        );
        for bad in ['<', '>', '\u{202E}', '\u{0}', '\u{1b}', '\u{200B}'] {
            assert!(!text.contains(bad), "{bad:?} in {text:?}");
        }
    }
    let fallback = b["text"].as_str().unwrap();
    assert!(
        !fallback.contains('<') && !fallback.contains('>'),
        "{fallback}"
    );
    // Literal & is escaped, so "&lt;" in the source shows as text rather than becoming "<".
    assert!(all_text(&b).contains("&amp;lt;!everyone&amp;gt;"));

    let header_text = b["blocks"][0]["text"]["text"].as_str().unwrap();
    assert!(header_text.chars().count() <= HEADER_MAX);
    assert!(header_text.ends_with("… [truncated]"));
    for (_, text) in texts(&b) {
        assert!(
            text.chars().count() <= SECTION_MAX,
            "{}",
            text.chars().count()
        );
    }
    let all = all_text(&b);
    assert!(all.contains("… and 15 more"), "{all}");
    assert!(all.contains("Some text was truncated."));
    assert!(b["blocks"].as_array().unwrap().len() <= 50);
}

#[tokio::test]
async fn default_policy_is_conservative_and_block_sends_nothing() {
    let srv = ok_slack().await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), |_| {});
    let d = s.describe();
    assert!(d.leaves_trust_boundary);
    assert_eq!(d.max_classification, EffectiveClassification::Public);
    assert_eq!(d.kind, "slack");
    s.deliver(&request(finding())).await.unwrap();
    let b = body_json(&srv.requests()[0]);
    let text = all_text(&b);
    assert!(!text.contains("Outbound volume"), "{text}");
    assert!(!text.contains("host_042"), "{text}");
    assert!(
        text.contains(
            "withheld by this channel's redaction policy: the finding's classification internal"
        ),
        "{text}"
    );
    assert!(text.contains("ANALYSIS PENDING"));

    let s = slack_sink(&env, srv.port(), |c| {
        c.redaction.on_exceed = RedactionAction::Block;
    });
    let mut f = finding();
    f.classification = Classification::Unknown;
    assert!(
        matches!(s.deliver(&request(f)).await, Err(SinkError::Permanent(m)) if m.contains("blocked"))
    );
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn token_never_leaks() {
    let srv =
        server(|_| async { response(200, &[], r#"{"ok":false,"error":"invalid_auth"}"#) }).await;
    let env = slack_env(srv.port());
    let s = slack_sink(&env, srv.port(), full_content);
    let e = s.deliver(&request(finding())).await.unwrap_err();
    for text in [
        format!("{s:?}"),
        format!("{:?}", s.config()),
        e.to_string(),
        format!("{e:?}"),
        serde_json::to_string(s.config()).unwrap(),
    ] {
        assert!(!text.contains(TOKEN), "{text}");
    }
    env.secrets.remove(&token_ref());
    let e = s.deliver(&request(finding())).await.unwrap_err();
    assert!(
        matches!(&e, SinkError::Permanent(m) if m.contains("secret://slack-bot")),
        "{e:?}"
    );
    env.secrets.insert(&token_ref(), "not a token\r\n");
    let e = s.deliver(&request(finding())).await.unwrap_err();
    assert!(
        matches!(&e, SinkError::Permanent(m) if m.contains("not a Slack token")),
        "{e:?}"
    );
}

#[test]
fn config_validation_names_fields() {
    let env = slack_env(9);
    let build = |patch: Value| {
        let mut v = json!({"id": "chat", "type": "slack", "token": "secret://t", "channel": CHANNEL,
                           "api_base": "http://127.0.0.1:9/api"});
        for (k, val) in patch.as_object().unwrap() {
            v[k] = val.clone();
        }
        OutputSink::from_value(v, env.deps.clone())
    };
    assert!(matches!(build(json!({})), Ok(OutputSink::Slack(_))));
    let e = |patch| build(patch).unwrap_err();
    assert_eq!(
        e(json!({"channel": "#general"})).path(),
        "outputs[chat].channel"
    );
    assert_eq!(
        e(json!({"dashboard_base_url": "https://x.example/?a=1"})).path(),
        "outputs[chat].dashboard_base_url"
    );
    assert_eq!(
        e(json!({"api_base": "ftp://127.0.0.1/"})).path(),
        "outputs[chat].api_base"
    );
    assert_eq!(e(json!({"timeout": "0ms"})).path(), "outputs[chat].timeout");
    let unknown = e(json!({"webhook_url": "https://hooks.slack.com/services/T/B/SECRET"}));
    assert!(
        unknown.to_string().contains("webhook_url") && !unknown.to_string().contains("SECRET"),
        "{unknown}"
    );
    let inline = e(json!({"token": "xoxb-inline-token-value"}));
    assert!(!inline.to_string().contains("xoxb-inline"), "{inline}");
    assert_eq!(
        e(json!({"type": "carrier_pigeon"})).path(),
        "outputs[chat].type"
    );
}

fn marked(basis: Value, cleared: Option<&str>) -> sfd_contracts::Finding {
    let mut v = serde_json::to_value(finding()).unwrap();
    let in_force = cleared.is_none();
    v["priority"] = json!(if in_force { "low" } else { "normal" });
    v["disposition"] = json!({
        "kind": "likely_benign",
        "state": if in_force { "active" } else { "cleared" },
        "basis": basis,
        "recommended_by": {"stage": "triage"},
        "fact_ref": if basis["kind"] == "recurrence" { "k1" } else { "g1" },
        "set_at": "2026-12-12T06:17:00Z",
    });
    if let Some(reason) = cleared {
        v["disposition"]["cleared"] = json!({
            "at": "2026-12-12T06:30:00Z",
            "by": {"kind": "engine"},
            "reason": reason,
        });
    }
    serde_json::from_value(v).unwrap()
}

#[tokio::test]
async fn the_message_shows_priority_and_the_disposition_in_one_line() {
    let recurrence = json!({"kind": "recurrence", "signal_type": "network.outbound.volume",
        "prior_occurrences": 14, "distinct_days": 14, "days_at_same_time_of_day": 13,
        "minute_of_day": 360, "time_of_day_tolerance_minutes": 60,
        "peer": "backup.example <!channel>", "magnitude_factor_milli": 2000});
    let change = json!({"kind": "change_record", "change_id": "CHG-1042",
        "change_kind": "scheduled_job", "starts_at": "2026-12-12T05:30:00Z",
        "ends_at": "2026-12-12T07:00:00Z", "source_id": "ci"});
    let table = [
        (
            marked(recurrence.clone(), None),
            "Priority: low",
            Some(
                "Disposition: likely benign (active); basis: seen 14 time(s) before on 14 day(s), 13 at this time of day, same peer backup.example &lt;!channel&gt; (host fact k1)",
            ),
        ),
        (
            marked(change, None),
            "Priority: low",
            Some(
                "Disposition: likely benign (active); basis: change record CHG-1042 (scheduled_job) from ci, 2026-12-12T05:30:00Z to 2026-12-12T07:00:00Z (host fact g1)",
            ),
        ),
        (
            marked(recurrence, Some("concurrent_finding")),
            "Priority: normal",
            Some(
                "Disposition: likely benign (cleared: concurrent_finding); basis: seen 14 time(s) before",
            ),
        ),
        (finding(), "Priority: normal", None),
    ];
    for (f, priority, disposition) in table {
        let srv = ok_slack().await;
        let env = slack_env(srv.port());
        let s = slack_sink(&env, srv.port(), full_content);
        s.deliver(&request(f)).await.unwrap();
        let text = all_text(&body_json(&srv.requests().remove(0)));
        assert!(text.contains(priority), "{text}");
        match disposition {
            Some(d) => assert!(text.contains(d), "missing {d:?} in {text}"),
            None => assert!(!text.contains("Disposition:"), "{text}"),
        }
    }
}
