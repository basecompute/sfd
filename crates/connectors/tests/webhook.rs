//! Webhook sink against real local HTTP servers (loopback only).

mod common;

use axum::body::Body;
use common::*;
use sfd_connectors::egress::{EgressRuleConfig, NetworkMode};
use sfd_connectors::signing::{self, DEFAULT_TOLERANCE, VerifyError};
use sfd_connectors::{AddressClass, ConfigDuration, RedactionAction, RedactionPolicy, WebhookSink};
use sfd_contracts::{Classification, EffectiveClassification, IdempotencyKey};
use sfd_plugins::{Sink, SinkError};
use std::time::{Duration, Instant};

fn ok_server_json() -> impl std::future::Future<Output = TestServer> {
    server(|_| async {
        response(
            201,
            &[("content-type", "application/json")],
            r#"{"id":"EXT-42","url":"https://tracker.example/EXT-42","extra":{"ignored":true}}"#,
        )
    })
}

fn verify(c: &Captured, secrets: &[&[u8]]) -> Result<(), VerifyError> {
    signing::verify(
        secrets,
        header(c, "webhook-id"),
        header(c, "webhook-timestamp"),
        header(c, "webhook-signature"),
        &c.body,
        now(),
        DEFAULT_TOLERANCE,
    )
}

fn permanent(r: Result<sfd_plugins::DeliveryReceipt, SinkError>) -> String {
    match r {
        Err(SinkError::Permanent(m)) => m,
        other => panic!("expected permanent failure, got {other:?}"),
    }
}

fn retryable(r: Result<sfd_plugins::DeliveryReceipt, SinkError>) -> (String, Option<Duration>) {
    match r {
        Err(SinkError::Retryable {
            message,
            retry_after,
        }) => (message, retry_after),
        other => panic!("expected retryable failure, got {other:?}"),
    }
}

#[tokio::test]
async fn delivers_and_parses_receipt() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://{HOST}:{}/hook", srv.port()), |_| {});
    let receipt = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(receipt.external_id.as_deref(), Some("EXT-42"));
    assert_eq!(
        receipt.external_url.as_deref(),
        Some("https://tracker.example/EXT-42")
    );
    assert_eq!(receipt.detail.as_deref(), Some("HTTP 201"));

    let reqs = srv.requests();
    assert_eq!(reqs.len(), 1);
    let c = &reqs[0];
    assert_eq!(c.method, "POST");
    assert_eq!(c.path, "/hook");
    assert_eq!(
        header(c, "content-type"),
        "application/cloudevents+json; charset=utf-8"
    );
    assert_eq!(header(c, "webhook-id"), "evt_5f2c9a0d1e");
    assert_eq!(
        header(c, "webhook-timestamp"),
        now().timestamp().to_string()
    );
    assert_eq!(
        header(c, "idempotency-key"),
        "delivery:tenant_a:fnd_001:1:hook"
    );
    assert_eq!(header(c, "sfd-event-type"), "finding.created");
    assert_eq!(header(c, "sfd-attempt"), "1");
    assert_eq!(header(c, "sfd-test"), "false");
    assert!(header(c, "user-agent").starts_with("sfd-webhook/"));
    verify(c, &[SECRET_A.as_bytes()]).unwrap();

    let v = body_json(c);
    assert_eq!(v["specversion"], "1.0");
    assert_eq!(v["id"], "evt_5f2c9a0d1e");
    assert_eq!(v["type"], "finding.created");
    assert_eq!(
        v["source"],
        "/sfd/deployments/dep%2Dlab%2D1/tenants/tenant_a"
    );
    assert_eq!(v["subject"], "fnd_001");
    assert_eq!(v["time"], "2026-12-12T06:16:00Z");
    assert_eq!(v["datacontenttype"], "application/json");
    assert_eq!(v["sfdschemaversion"], "1.0");
    assert_eq!(v["sfdtenant"], "tenant_a");
    assert_eq!(v["sfdrevision"], 1);
    assert_eq!(v["sfdtest"], false);
    let d = &v["data"];
    assert_eq!(d["schema_version"], "1.0");
    assert_eq!(d["event_type"], "finding.created");
    assert_eq!(d["tenant_id"], "tenant_a");
    assert_eq!(
        d["origin"],
        serde_json::json!({"deployment_id": "dep-lab-1", "finding_id": "fnd_001", "revision": 1})
    );
    assert_eq!(d["idempotency_key"], "delivery:tenant_a:fnd_001:1:hook");
    assert_eq!(d["test"], false);
    // analysis_state is shown, and a pending analysis is never presentable as cleared.
    assert_eq!(d["analysis"]["state"], "pending");
    assert_eq!(d["analysis"]["may_present_as_cleared"], false);
    assert_eq!(d["redaction"]["applied"], false);
    assert_eq!(d["redaction"]["max_classification"], "internal");
    assert!(d.get("truncated_fields").is_none());
    let f: sfd_contracts::Finding = serde_json::from_value(d["finding"].clone()).unwrap();
    assert_eq!(f, finding());
    let text = std::str::from_utf8(&c.body).unwrap();
    assert!(text.starts_with("{\"data\":{\"analysis\":"), "{text}");
    assert!(!text.contains(": "));
}

#[tokio::test]
async fn receipt_ignores_hostile_or_invalid_fields() {
    let srv = server(|_| async {
        response(
            200,
            &[],
            "{\"id\":\"line1\\nline2\",\"url\":\"javascript:alert(1)\"}",
        )
    })
    .await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id, None);
    assert_eq!(r.external_url, None);

    let srv = server(|_| async { response(204, &[], "") }).await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id, None);
    assert_eq!(r.detail.as_deref(), Some("HTTP 204"));

    let srv = server(|_| async { response(200, &[], "not json <html>") }).await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    assert!(
        s.deliver(&request(finding()))
            .await
            .unwrap()
            .external_id
            .is_none()
    );
}

#[tokio::test]
async fn signature_fails_on_any_body_or_timestamp_change() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    s.deliver(&request(finding())).await.unwrap();
    let c = srv.requests().remove(0);
    verify(&c, &[SECRET_A.as_bytes()]).unwrap();

    // Flip each byte of the body in turn (sampled) -> never verifies.
    for i in (0..c.body.len()).step_by(37) {
        let mut tampered = c.clone();
        let mut b = tampered.body.to_vec();
        b[i] ^= 0x01;
        tampered.body = b.into();
        assert_eq!(
            verify(&tampered, &[SECRET_A.as_bytes()]),
            Err(VerifyError::NoMatch)
        );
    }
    let mut tampered = c.clone();
    let mut b = tampered.body.to_vec();
    b.push(b' ');
    tampered.body = b.into();
    assert_eq!(
        verify(&tampered, &[SECRET_A.as_bytes()]),
        Err(VerifyError::NoMatch)
    );

    let ts: i64 = header(&c, "webhook-timestamp").parse().unwrap();
    let mut tampered = c.clone();
    tampered
        .headers
        .insert("webhook-timestamp", (ts - 1).to_string().parse().unwrap());
    assert_eq!(
        verify(&tampered, &[SECRET_A.as_bytes()]),
        Err(VerifyError::NoMatch)
    );
    let mut tampered = c.clone();
    tampered
        .headers
        .insert("webhook-id", "evt_other".parse().unwrap());
    assert_eq!(
        verify(&tampered, &[SECRET_A.as_bytes()]),
        Err(VerifyError::NoMatch)
    );
    assert_eq!(
        verify(&c, &[SECRET_B.as_bytes()]),
        Err(VerifyError::NoMatch)
    );
}

#[tokio::test]
async fn rotation_with_two_active_secrets() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.signing_secrets = vec![secret_a(), secret_b()];
    });
    s.deliver(&request(finding())).await.unwrap();
    let c = srv.requests().remove(0);
    let sigs: Vec<&str> = header(&c, "webhook-signature").split(' ').collect();
    assert_eq!(sigs.len(), 2);
    assert!(sigs.iter().all(|s| s.starts_with("v1,")));
    verify(&c, &[SECRET_A.as_bytes()]).unwrap();
    verify(&c, &[SECRET_B.as_bytes()]).unwrap();
    verify(&c, &[b"some-other-secret-value-xyz", SECRET_B.as_bytes()]).unwrap();
    assert_eq!(
        verify(&c, &[b"some-other-secret-value-xyz"]),
        Err(VerifyError::NoMatch)
    );

    env.secrets
        .insert(&secret_a(), "rotated-signing-secret-0000000000");
    s.deliver(&request(finding())).await.unwrap();
    let c2 = srv.requests().remove(1);
    verify(&c2, &[b"rotated-signing-secret-0000000000"]).unwrap();
    assert_eq!(
        verify(&c2, &[b"rotated-signing-secret-0000000000"]).is_ok(),
        verify(&c2, &[SECRET_B.as_bytes()]).is_ok()
    );
    assert_eq!(
        verify(&c2, &[SECRET_A.as_bytes()]),
        Err(VerifyError::NoMatch)
    );
}

#[tokio::test]
async fn status_codes_map_to_sink_errors() {
    use std::sync::atomic::{AtomicU16, Ordering};
    let status = std::sync::Arc::new(AtomicU16::new(200));
    let st = status.clone();
    let srv = server(move |_| {
        let code = st.load(Ordering::SeqCst);
        async move { response(code, &[], "upstream says \r\n<b>no</b>") }
    })
    .await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let req = request(finding());

    for code in [400u16, 401, 403, 404, 405, 409, 410, 413, 415, 422] {
        status.store(code, Ordering::SeqCst);
        let m = permanent(s.deliver(&req).await);
        assert!(m.contains(&format!("HTTP {code}")), "{m}");
        // Untrusted response text is reduced to printable characters.
        assert!(!m.contains('\r') && !m.contains('\n'), "{m}");
    }
    for code in [408u16, 425, 429, 500, 502, 503, 504] {
        status.store(code, Ordering::SeqCst);
        let (m, retry_after) = retryable(s.deliver(&req).await);
        assert!(m.contains(&format!("HTTP {code}")), "{m}");
        assert_eq!(retry_after, None);
    }
    for code in [200u16, 201, 202, 204] {
        status.store(code, Ordering::SeqCst);
        assert!(s.deliver(&req).await.is_ok(), "{code}");
    }
}

#[tokio::test]
async fn retry_after_is_honoured_and_bounded() {
    use std::sync::Mutex;
    let header_value = std::sync::Arc::new(Mutex::new(String::new()));
    let hv = header_value.clone();
    let srv = server(move |n| {
        let v = hv.lock().unwrap().clone();
        async move {
            let code = if n % 2 == 0 { 503 } else { 429 };
            response(code, &[("retry-after", v.as_str())], "")
        }
    })
    .await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.max_retry_after = ConfigDuration(Duration::from_secs(60));
    });
    let req = request(finding());
    let cases = [
        ("7", Some(Duration::from_secs(7))),
        ("0", Some(Duration::ZERO)),
        ("999999", Some(Duration::from_secs(60))),
        (
            "Sat, 12 Dec 2026 06:20:30 GMT",
            Some(Duration::from_secs(30)),
        ),
        (
            "Sat, 12 Dec 2026 09:00:00 GMT",
            Some(Duration::from_secs(60)),
        ),
        ("Sat, 12 Dec 2026 06:00:00 GMT", None),
        ("later", None),
    ];
    for (value, expected) in cases {
        *header_value.lock().unwrap() = value.to_owned();
        let (_, retry_after) = retryable(s.deliver(&req).await);
        assert_eq!(retry_after, expected, "Retry-After: {value}");
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    for code in [301u16, 302, 303, 307, 308] {
        let srv =
            server(move |_| async move { response(code, &[("location", "/elsewhere")], "") }).await;
        let env = loopback_env(srv.port());
        let s = sink(
            &env,
            &format!("http://127.0.0.1:{}/hook", srv.port()),
            |_| {},
        );
        let m = permanent(s.deliver(&request(finding())).await);
        assert!(m.contains("redirect"), "{m}");
        assert!(m.contains("final URL"), "{m}");
        let reqs = srv.requests();
        assert_eq!(reqs.len(), 1, "redirect was followed for {code}");
        assert_eq!(reqs[0].path, "/hook");
    }
}

#[tokio::test]
async fn times_out_on_slow_server() {
    let srv = server(|_| async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        response(200, &[], "")
    })
    .await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.timeout = ConfigDuration(Duration::from_millis(400));
        c.connect_timeout = ConfigDuration(Duration::from_millis(400));
    });
    let t = Instant::now();
    let (m, _) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("timed out"), "{m}");
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}

#[tokio::test]
async fn slow_loris_body_does_not_hang_past_the_timeout() {
    let addr = raw_server(|mut sock| async move {
        use tokio::io::AsyncWriteExt;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n{\"id\":\"")
            .await;
        write_slowly(&mut sock, &[b'a'; 100_000], 50).await;
    })
    .await;
    let env = loopback_env(addr.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", addr.port()), |c| {
        c.timeout = ConfigDuration(Duration::from_millis(600));
        c.connect_timeout = ConfigDuration(Duration::from_millis(600));
        c.max_response_bytes = 1_000_000;
    });
    let t = Instant::now();
    let (m, _) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("timed out"), "{m}");
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}

#[tokio::test]
async fn slow_loris_headers_do_not_hang_past_the_timeout() {
    let addr = raw_server(|mut sock| async move {
        write_slowly(
            &mut sock,
            b"HTTP/1.1 200 OK\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            50,
        )
        .await;
    })
    .await;
    let env = loopback_env(addr.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", addr.port()), |c| {
        c.timeout = ConfigDuration(Duration::from_millis(600));
        c.connect_timeout = ConfigDuration(Duration::from_millis(600));
    });
    let t = Instant::now();
    let (m, _) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("timed out"), "{m}");
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}

#[tokio::test]
async fn oversized_response_bodies_are_bounded_and_ignored() {
    let big = format!(
        "{{\"id\":\"EXT-1\",\"pad\":\"{}\"}}",
        "x".repeat(4 * 1024 * 1024)
    );
    let srv = server(move |_| {
        let big = big.clone();
        async move { response(200, &[], big) }
    })
    .await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.max_response_bytes = 1024;
    });
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id, None);
    assert!(r.detail.unwrap().contains("ignored"));

    let srv = server(|_| async {
        let chunks =
            futures::stream::iter((0..10_000).map(|_| Ok::<_, std::io::Error>(vec![b'z'; 1024])));
        response(200, &[], Body::from_stream(chunks))
    })
    .await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.max_response_bytes = 4096;
    });
    let r = s.deliver(&request(finding())).await.unwrap();
    assert!(r.detail.unwrap().contains("ignored"));

    let srv = server(|_| async { response(400, &[], "e".repeat(100_000)) }).await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let m = permanent(s.deliver(&request(finding())).await);
    assert!(m.len() < 600, "{}", m.len());
}

#[tokio::test]
async fn connection_refused_is_retryable_and_hides_the_path() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let env = loopback_env(port);
    let s = sink(
        &env,
        &format!("http://127.0.0.1:{port}/hook/PATHTOKEN?k=QUERYTOKEN"),
        |_| {},
    );
    let (m, _) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("connection failed"), "{m}");
    assert!(!m.contains("PATHTOKEN") && !m.contains("QUERYTOKEN"), "{m}");
}

#[tokio::test]
async fn idempotency_headers_and_body_stable_across_attempts() {
    let srv = server(|n| async move {
        if n < 3 {
            response(503, &[], "")
        } else {
            response(200, &[], "")
        }
    })
    .await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let mut req = request(finding());
    assert!(s.deliver(&req).await.is_err());
    req.attempt = 2;
    assert!(s.deliver(&req).await.is_err());
    req.attempt = 3;
    req.now += chrono::Duration::seconds(90);
    s.deliver(&req).await.unwrap();

    let reqs = srv.requests();
    assert_eq!(reqs.len(), 3);
    for c in &reqs[1..] {
        assert_eq!(
            c.body, reqs[0].body,
            "body must be byte-identical across attempts"
        );
        assert_eq!(header(c, "webhook-id"), header(&reqs[0], "webhook-id"));
        assert_eq!(
            header(c, "idempotency-key"),
            header(&reqs[0], "idempotency-key")
        );
    }
    assert_eq!(header(&reqs[0], "sfd-attempt"), "1");
    assert_eq!(header(&reqs[2], "sfd-attempt"), "3");
    assert_eq!(
        header(&reqs[0], "webhook-signature"),
        header(&reqs[1], "webhook-signature")
    );
    assert_ne!(
        header(&reqs[0], "webhook-signature"),
        header(&reqs[2], "webhook-signature")
    );
    assert_eq!(
        header(&reqs[2], "webhook-timestamp"),
        req.now.timestamp().to_string()
    );
    signing::verify(
        &[SECRET_A.as_bytes()],
        header(&reqs[2], "webhook-id"),
        header(&reqs[2], "webhook-timestamp"),
        header(&reqs[2], "webhook-signature"),
        &reqs[2].body,
        req.now,
        DEFAULT_TOLERANCE,
    )
    .unwrap();
}

#[tokio::test]
async fn external_id_from_an_earlier_delivery_is_carried() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let mut req = request(finding());
    req.external_id = Some("EXT-42".into());
    s.deliver(&req).await.unwrap();
    assert_eq!(
        body_json(&srv.requests()[0])["data"]["external_id"],
        "EXT-42"
    );
}

#[tokio::test]
async fn the_incident_id_is_carried_when_the_finding_is_in_one() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    s.deliver(&request(finding())).await.unwrap();
    let mut req = request(finding());
    req.incident_id = Some("inc_001".into());
    s.deliver(&req).await.unwrap();
    let sent = srv.requests();
    assert!(body_json(&sent[0])["data"].get("incident_id").is_none());
    assert_eq!(body_json(&sent[1])["data"]["incident_id"], "inc_001");
}

#[tokio::test]
async fn synthetic_test_is_unmistakably_marked() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let mut req = request(finding());
    req.synthetic_test = true;
    s.deliver(&req).await.unwrap();
    let c = srv.requests().remove(0);
    assert_eq!(header(&c, "sfd-test"), "true");
    let v = body_json(&c);
    assert_eq!(v["sfdtest"], true);
    assert_eq!(v["data"]["test"], true);
    assert!(
        v["data"]["finding"]["title"]
            .as_str()
            .unwrap()
            .starts_with("[SFD TEST] ")
    );
    verify(&c, &[SECRET_A.as_bytes()]).unwrap();
}

const SENSITIVE: &str = "SENSITIVE-alice@corp.example";

fn sensitive_finding(classification: Classification) -> sfd_contracts::Finding {
    let mut f = finding();
    f.classification = classification;
    f.title = format!("Exfiltration by {SENSITIVE}");
    f.summary = format!("{SENSITIVE} uploaded 40GB");
    f.facts[0].claim = format!("{SENSITIVE} sent data");
    f.hypotheses[0].claim = format!("{SENSITIVE} is compromised");
    f.recommended_actions = vec![format!("Disable {SENSITIVE}")];
    f.entities = vec![sfd_contracts::EntityRef::new(
        sfd_contracts::EntityType::new("user").unwrap(),
        sfd_contracts::EntityId::new(SENSITIVE).unwrap(),
    )];
    f.dedupe_key = sfd_contracts::DedupeKey::new(format!("network-security:{SENSITIVE}")).unwrap();
    f
}

async fn deliver_with_policy(
    f: sfd_contracts::Finding,
    policy: RedactionPolicy,
) -> (Result<sfd_plugins::DeliveryReceipt, SinkError>, TestServer) {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.redaction = policy;
    });
    let r = s.deliver(&request(f)).await;
    (r, srv)
}

#[tokio::test]
async fn redaction_omit() {
    let policy = RedactionPolicy {
        max_classification: EffectiveClassification::Internal,
        on_exceed: RedactionAction::Omit,
    };
    let (r, srv) = deliver_with_policy(sensitive_finding(Classification::Restricted), policy).await;
    r.unwrap();
    let c = srv.requests().remove(0);
    let text = String::from_utf8(c.body.to_vec()).unwrap();
    assert!(!text.contains("SENSITIVE"), "{text}");
    let v = body_json(&c);
    let red = &v["data"]["redaction"];
    assert_eq!(red["applied"], true);
    assert_eq!(red["action"], "omit");
    assert_eq!(red["finding_classification"], "restricted");
    assert_eq!(red["max_classification"], "internal");
    assert!(red["reason"].as_str().unwrap().contains("exceeds"));
    let fields: Vec<&str> = red["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    for f in [
        "finding.title",
        "finding.summary",
        "finding.facts",
        "finding.hypotheses",
        "finding.recommended_actions",
        "finding.entities",
        "finding.dedupe_key",
    ] {
        assert!(fields.contains(&f), "{f} missing from {fields:?}");
    }
    let f = &v["data"]["finding"];
    for k in [
        "summary",
        "facts",
        "hypotheses",
        "recommended_actions",
        "entities",
        "dedupe_key",
    ] {
        assert!(f.get(k).is_none(), "{k} still present");
    }
    assert_eq!(
        f["title"],
        "security.suspected_data_exfiltration finding (details withheld by redaction)"
    );
    assert_eq!(f["finding_id"], "fnd_001");
    assert_eq!(f["severity"], "high");
    assert_eq!(f["analysis_state"], "pending");
    assert_eq!(f["evidence_refs"], serde_json::json!(["ev_001"]));
    assert_eq!(f["classification"], "restricted");
    assert_eq!(v["data"]["analysis"]["may_present_as_cleared"], false);
}

#[tokio::test]
async fn redaction_mark_keeps_shape() {
    let policy = RedactionPolicy {
        max_classification: EffectiveClassification::Confidential,
        on_exceed: RedactionAction::Mark,
    };
    let (r, srv) = deliver_with_policy(sensitive_finding(Classification::Unknown), policy).await;
    r.unwrap();
    let c = srv.requests().remove(0);
    let text = String::from_utf8(c.body.to_vec()).unwrap();
    assert!(!text.contains("SENSITIVE"), "{text}");
    let v = body_json(&c);
    let red = &v["data"]["redaction"];
    assert_eq!(red["applied"], true);
    assert_eq!(red["action"], "mark");
    assert_eq!(red["finding_classification"], "unknown");
    let marker = "[REDACTED: classification unknown exceeds confidential]";
    let f = &v["data"]["finding"];
    assert_eq!(f["title"], marker);
    assert_eq!(f["summary"], marker);
    assert_eq!(f["facts"][0]["claim"], marker);
    assert_eq!(
        f["facts"][0]["evidence_refs"],
        serde_json::json!(["ev_001"])
    );
    assert_eq!(f["hypotheses"][0]["claim"], marker);
    assert_eq!(f["hypotheses"][0]["status"], "unconfirmed");
    assert_eq!(f["recommended_actions"][0], marker);
    assert_eq!(f["entities"][0]["type"], "user");
    assert_eq!(f["entities"][0]["id"], marker);
    assert_eq!(f["dedupe_key"], marker);
    let parsed: sfd_contracts::Finding = serde_json::from_value(f.clone()).unwrap();
    assert_eq!(parsed.classification, Classification::Unknown);
}

#[tokio::test]
async fn redaction_block_is_permanent_and_sends_nothing() {
    let policy = RedactionPolicy {
        max_classification: EffectiveClassification::Internal,
        on_exceed: RedactionAction::Block,
    };
    let (r, srv) =
        deliver_with_policy(sensitive_finding(Classification::Confidential), policy).await;
    let m = permanent(r);
    assert!(m.contains("blocked"), "{m}");
    assert!(m.contains("confidential") && m.contains("internal"), "{m}");
    assert!(!m.contains("SENSITIVE"), "{m}");
    assert_eq!(srv.count(), 0);
}

#[tokio::test]
async fn within_ceiling_is_not_redacted() {
    let policy = RedactionPolicy {
        max_classification: EffectiveClassification::Confidential,
        on_exceed: RedactionAction::Block,
    };
    let (r, srv) =
        deliver_with_policy(sensitive_finding(Classification::Confidential), policy).await;
    r.unwrap();
    let v = body_json(&srv.requests()[0]);
    assert_eq!(v["data"]["redaction"]["applied"], false);
    assert!(
        v["data"]["finding"]["summary"]
            .as_str()
            .unwrap()
            .contains("SENSITIVE")
    );
}

#[tokio::test]
async fn hostile_finding_text_cannot_break_framing() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.max_field_chars = 2048;
    });
    let mut f = finding();
    let title = "<script>alert(1)</script> & \"quoted\" \u{2028}\u{2029}";
    f.title = title.into();
    f.summary = "x\r\nX-Injected: yes\r\n\r\nHTTP/1.1 200 OK\u{0}\u{1b}[31m".into();
    f.recommended_actions = vec!["A".repeat(100_000)];
    let mut req = request(f);
    req.idempotency_key = IdempotencyKey::new("key; x=1, ü\u{2028}<b>").unwrap();
    s.deliver(&req).await.unwrap();

    let c = srv.requests().remove(0);
    assert!(c.headers.get("x-injected").is_none());
    assert_eq!(
        header(&c, "idempotency-key"),
        "key%3B%20x%3D1%2C%20%C3%BC%E2%80%A8%3Cb%3E"
    );
    let text = std::str::from_utf8(&c.body).unwrap();
    for raw in [
        '<', '>', '&', '\u{2028}', '\u{2029}', '\r', '\n', '\u{0}', '\u{1b}',
    ] {
        assert!(!text.contains(raw), "raw {raw:?} in body");
    }
    let v = body_json(&c);
    assert_eq!(
        v["data"]["finding"]["title"],
        sfd_contracts::text::neutralise_inline(title).as_ref()
    );
    assert!(
        v["data"]["finding"]["summary"]
            .as_str()
            .unwrap()
            .contains("X-Injected")
    );
    let long = v["data"]["finding"]["recommended_actions"][0]
        .as_str()
        .unwrap();
    assert_eq!(long.chars().count(), 2048 + "…[truncated]".chars().count());
    assert!(long.ends_with("…[truncated]"));
    assert_eq!(
        v["data"]["truncated_fields"],
        serde_json::json!(["finding.recommended_actions[0]"])
    );
    verify(&c, &[SECRET_A.as_bytes()]).unwrap();
}

#[tokio::test]
async fn header_injection_through_ids_is_refused() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    for bad in ["evt_1\r\nX-Injected: yes", "evt 1", "", "evt_1\u{0}", "évt"] {
        let mut req = request(finding());
        req.event_id = bad.into();
        let m = permanent(s.deliver(&req).await);
        assert!(m.contains("event_id"), "{m}");
    }
    let mut req = request(finding());
    req.origin.deployment_id = "dep\r\nX-Injected: 1".into();
    permanent(s.deliver(&req).await);
    assert_eq!(srv.count(), 0);
}

#[tokio::test]
async fn oversized_payload_is_permanent() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.max_body_bytes = 8 * 1024;
    });
    let mut f = finding();
    f.recommended_actions = (0..200)
        .map(|i| format!("action {i} {}", "y".repeat(100)))
        .collect();
    let m = permanent(s.deliver(&request(f)).await);
    assert!(m.contains("max_body_bytes"), "{m}");
    assert_eq!(srv.count(), 0);
}

#[tokio::test]
async fn inconsistent_requests_are_refused() {
    let srv = ok_server_json().await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let mut req = request(finding());
    req.sink_id = sfd_contracts::SinkId::new("other").unwrap();
    assert!(permanent(s.deliver(&req).await).contains("addressed to output other"));
    let mut req = request(finding());
    req.origin.revision = 7;
    permanent(s.deliver(&req).await);
    let mut req = request(finding());
    req.tenant = sfd_contracts::TenantId::new("tenant_b").unwrap();
    permanent(s.deliver(&req).await);
    assert_eq!(srv.count(), 0);
}

#[tokio::test]
async fn concurrency_limit_reports_retry_after() {
    let srv = server(|_| async {
        tokio::time::sleep(Duration::from_millis(800)).await;
        response(200, &[], "")
    })
    .await;
    let env = loopback_env(srv.port());
    let s = std::sync::Arc::new(sink(
        &env,
        &format!("http://127.0.0.1:{}/", srv.port()),
        |c| {
            c.max_concurrency = 1;
            c.queue_timeout = Some(ConfigDuration(Duration::from_millis(100)));
        },
    ));
    let s1 = s.clone();
    let first = tokio::spawn(async move { s1.deliver(&request(finding())).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (m, retry_after) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("limit"), "{m}");
    assert!(retry_after.is_some());
    first.await.unwrap().unwrap();
}

#[tokio::test]
async fn rate_limit_reports_retry_after() {
    let srv = server(|_| async { response(200, &[], "") }).await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |c| {
        c.rate_limit = Some(sfd_connectors::limits::RateLimitConfig {
            per_minute: 1,
            burst: 1,
        });
        c.queue_timeout = Some(ConfigDuration(Duration::from_millis(50)));
    });
    s.deliver(&request(finding())).await.unwrap();
    let (_, retry_after) = retryable(s.deliver(&request(finding())).await);
    assert!(retry_after.unwrap() > Duration::from_secs(30));
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn cancellation_aborts_in_flight_delivery() {
    let srv = server(|_| async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        response(200, &[], "")
    })
    .await;
    let env = loopback_env(srv.port());
    let token = tokio_util::sync::CancellationToken::new();
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {})
        .with_cancellation(token.clone());
    let t2 = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        t2.cancel();
    });
    let t = Instant::now();
    let (m, _) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("cancelled"), "{m}");
    assert!(t.elapsed() < Duration::from_secs(1));
    let (m, _) = retryable(s.deliver(&request(finding())).await);
    assert!(m.contains("cancelled"), "{m}");
}

#[tokio::test]
async fn connects_to_the_checked_address_without_a_second_lookup() {
    let srv = server(|_| async { response(200, &[("connection", "close")], "") }).await;
    let env = loopback_env(srv.port());
    env.dns.set_sequence(
        HOST,
        vec![
            vec!["127.0.0.1".parse().unwrap()],
            vec!["169.254.169.254".parse().unwrap()],
        ],
    );
    let s = sink(&env, &format!("http://{HOST}:{}/hook", srv.port()), |_| {});
    s.deliver(&request(finding())).await.unwrap();
    assert_eq!(env.dns.lookups(HOST), 1);
    assert_eq!(srv.count(), 1);

    let m = permanent(s.deliver(&request(finding())).await);
    assert!(m.contains("169.254.169.254"), "{m}");
    assert!(m.contains("metadata"), "{m}");
    assert_eq!(env.dns.lookups(HOST), 2);
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn dns_class_change_is_denied_and_health_check_reports_it() {
    let srv = server(|_| async { response(200, &[("connection", "close")], "") }).await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://{HOST}:{}/hook", srv.port()), |_| {});
    s.check_health().await.unwrap();
    s.deliver(&request(finding())).await.unwrap();

    // Never contacted.
    env.dns.set(HOST, vec!["10.0.0.1".parse().unwrap()]);
    let m = permanent(s.deliver(&request(finding())).await);
    assert!(m.contains("private") && m.contains("loopback"), "{m}");
    assert!(matches!(
        s.check_health().await,
        Err(SinkError::Permanent(_))
    ));

    env.dns.set(HOST, vec![]);
    retryable(s.deliver(&request(finding())).await);
    assert_eq!(srv.count(), 1);
}

#[test]
fn construction_applies_the_egress_policy() {
    let env = loopback_env(9);
    let e = WebhookSink::new(config("http://localhost:9/"), env.deps.clone()).unwrap_err();
    assert_eq!(e.path(), "outputs[hook].endpoint");
    assert!(e.message.contains("no egress allow rule"), "{e}");
    let e = WebhookSink::new(config("http://127.0.0.1:10/"), env.deps.clone()).unwrap_err();
    assert!(e.message.contains("only for port(s) [9]"), "{e}");

    let internal = |plaintext| EgressRuleConfig {
        host: Some("workflows.internal".into()),
        cidr: None,
        ports: vec![],
        class: AddressClass::Private,
        allow_plaintext: plaintext,
    };
    let env2 = env_with(NetworkMode::LocalOnly, vec![internal(false)]);
    let e = WebhookSink::new(
        config("http://workflows.internal/findings"),
        env2.deps.clone(),
    )
    .unwrap_err();
    assert!(e.message.contains("allow_plaintext"), "{e}");
    assert!(WebhookSink::new(config("https://workflows.internal/findings"), env2.deps).is_ok());
    let env3 = env_with(NetworkMode::LocalOnly, vec![internal(true)]);
    let s = WebhookSink::new(config("http://workflows.internal/findings"), env3.deps).unwrap();
    let d = s.describe();
    assert_eq!(d.destination, "http://workflows.internal:80");
    assert_eq!(d.address_class, AddressClass::Private);
    assert!(!d.leaves_trust_boundary);

    let public = EgressRuleConfig {
        host: Some("hooks.example.com".into()),
        cidr: None,
        ports: vec![],
        class: AddressClass::Public,
        allow_plaintext: false,
    };
    let env4 = env_with(NetworkMode::LocalOnly, vec![public.clone()]);
    let e = WebhookSink::new(config("https://hooks.example.com/x"), env4.deps).unwrap_err();
    assert!(e.message.contains("runtime.network_mode"), "{e}");
    let env5 = env_with(NetworkMode::External, vec![public]);
    let s = WebhookSink::new(config("https://hooks.example.com/x"), env5.deps).unwrap();
    assert!(s.describe().leaves_trust_boundary);
}

#[test]
fn config_from_spec_shaped_entry() {
    let env = env_with(
        NetworkMode::LocalOnly,
        vec![EgressRuleConfig {
            host: Some("workflows.internal".into()),
            cidr: None,
            ports: vec![],
            class: AddressClass::Private,
            allow_plaintext: true,
        }],
    );
    let value = serde_json::json!({
        "id": "local-workflow",
        "type": "webhook",
        "endpoint": "http://workflows.internal/findings",
        "min_severity": "medium",
        "signing_secrets": ["secret://local-workflow-signing"],
        "timeout": "5s",
        "redaction": {"max_classification": "confidential", "on_exceed": "replace_with_marker"},
    });
    let s = WebhookSink::from_value(value, env.deps.clone()).unwrap();
    assert_eq!(s.kind(), "webhook");
    assert_eq!(s.id().as_str(), "local-workflow");
    let d = s.describe();
    assert_eq!(d.max_classification, EffectiveClassification::Confidential);
    assert_eq!(d.on_exceed, RedactionAction::Mark);
    assert!(d.signed);

    let text = serde_json::to_string(s.config()).unwrap();
    assert!(text.contains("secret://local-workflow-signing"));
    assert!(text.contains("\"timeout\":\"5s\""));

    let bad = |patch: serde_json::Value| {
        let mut v = serde_json::json!({
            "id": "hook",
            "type": "webhook",
            "endpoint": "http://workflows.internal/findings",
            "signing_secrets": ["secret://a"],
        });
        for (k, val) in patch.as_object().unwrap() {
            v[k] = val.clone();
        }
        WebhookSink::from_value(v, env.deps.clone()).unwrap_err()
    };
    assert_eq!(
        bad(serde_json::json!({"type": "slack"})).path(),
        "outputs[hook].type"
    );
    assert_eq!(
        bad(serde_json::json!({"signing_secrets": []})).path(),
        "outputs[hook].signing_secrets"
    );
    assert_eq!(
        bad(serde_json::json!({"signing_secrets": ["secret://a", "secret://b", "secret://c"]}))
            .path(),
        "outputs[hook].signing_secrets"
    );
    assert_eq!(
        bad(serde_json::json!({"timeout": "1h"})).path(),
        "outputs[hook].timeout"
    );
    assert_eq!(
        bad(serde_json::json!({"max_concurrency": 0})).path(),
        "outputs[hook].max_concurrency"
    );
    assert_eq!(
        bad(serde_json::json!({"max_field_chars": 10})).path(),
        "outputs[hook].max_field_chars"
    );
    assert_eq!(
        bad(serde_json::json!({"rate_limit": {"per_minute": 0, "burst": 1}})).path(),
        "outputs[hook].rate_limit.per_minute"
    );
    let e = bad(serde_json::json!({"endpoint": "http://user:pw@workflows.internal/"}));
    assert_eq!(e.path(), "outputs[hook].endpoint");
    assert!(!e.to_string().contains("pw@"), "{e}");
    assert_eq!(
        bad(serde_json::json!({"endpoint": "ftp://workflows.internal/"})).path(),
        "outputs[hook].endpoint"
    );
    let e = bad(serde_json::json!({"tiemout": "5s"}));
    assert!(e.to_string().contains("tiemout"), "{e}");
    let e = bad(serde_json::json!({"signing_secrets": ["plaintext-secret-value"]}));
    assert!(!e.to_string().contains("plaintext-secret-value"), "{e}");
    let e = bad(serde_json::json!({"timeout": "10 seconds"}));
    assert!(e.to_string().starts_with("outputs[hook]"), "{e}");
}

#[tokio::test]
async fn env_and_file_resolver_errors_are_value_free() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hook-key"), format!("{SECRET_A}\n")).unwrap();
    let resolver = sfd_connectors::EnvFileSecretResolver::new()
        .with_env_prefix(Some("SFD_TEST_NO_SUCH_PREFIX_".into()))
        .with_directory(dir.path());
    let v = sfd_connectors::SecretResolver::resolve(
        &resolver,
        &sfd_connectors::SecretRef::parse("secret://hook-key").unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(v.expose(), SECRET_A.as_bytes());
    let dbg = format!("{resolver:?} {v:?}");
    assert!(!dbg.contains(SECRET_A), "{dbg}");
    let e = sfd_connectors::SecretResolver::resolve(
        &resolver,
        &sfd_connectors::SecretRef::parse("secret://missing").unwrap(),
    )
    .await
    .unwrap_err();
    let msg = e.to_string();
    assert!(msg.contains("not on the environment allowlist"), "{msg}");
    assert!(!e.is_retryable());

    let srv = server(|_| async { response(200, &[], "") }).await;
    let mut env = loopback_env(srv.port());
    env.deps.secrets = std::sync::Arc::new(resolver);
    let mut cfg = config(&format!("http://127.0.0.1:{}/", srv.port()));
    cfg.signing_secrets = vec![sfd_connectors::SecretRef::parse("secret://hook-key").unwrap()];
    let s = WebhookSink::new(cfg, env.deps.clone()).unwrap();
    s.deliver(&request(finding())).await.unwrap();
    let c = srv.requests().remove(0);
    sfd_connectors::signing::verify(
        &[SECRET_A.as_bytes()],
        header(&c, "webhook-id"),
        header(&c, "webhook-timestamp"),
        header(&c, "webhook-signature"),
        &c.body,
        now(),
        sfd_connectors::signing::DEFAULT_TOLERANCE,
    )
    .unwrap();
}

#[tokio::test]
async fn exact_header_set_is_stable() {
    let srv = server(|_| async { response(200, &[], "") }).await;
    let env = loopback_env(srv.port());
    let s = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    s.deliver(&request(finding())).await.unwrap();
    let c = srv.requests().remove(0);
    let mut names: Vec<String> = c
        .headers
        .iter()
        .map(|(k, v)| match k.as_str() {
            "host" | "webhook-signature" | "content-length" => k.as_str().to_owned(),
            _ => format!("{}={}", k, v.to_str().unwrap()),
        })
        .collect();
    names.sort();
    assert_eq!(names, EXPECTED_HEADERS);
}

const EXPECTED_HEADERS: &[&str] = &[
    "accept=*/*",
    "content-length",
    "content-type=application/cloudevents+json; charset=utf-8",
    "host",
    "idempotency-key=delivery:tenant_a:fnd_001:1:hook",
    "sfd-attempt=1",
    "sfd-event-type=finding.created",
    "sfd-test=false",
    "user-agent=sfd-webhook/0.1.0",
    "webhook-id=evt_5f2c9a0d1e",
    "webhook-signature",
    "webhook-timestamp=1797056400",
];
