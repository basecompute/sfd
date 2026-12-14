//! The live stream.

mod common;

use std::time::Duration;

use common::*;
use futures::StreamExt;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sfd_state::{ChangeFeed, NewChange, Role};

#[derive(Debug, Clone)]
struct Ev {
    id: Option<String>,
    event: String,
    data: Value,
}

struct Sse {
    body: futures::stream::BoxStream<'static, reqwest::Result<bytes::Bytes>>,
    buf: String,
    pub status: StatusCode,
}

impl Sse {
    async fn open(s: &TestServer, auth: &Auth, last_id: Option<&str>, query: &str) -> Sse {
        let mut req = s.client.get(format!("{}/v1/events/stream{query}", s.base));
        match auth {
            Auth::Session(x) | Auth::SessionNoCsrf(x) => req = req.header("cookie", &x.cookie),
            Auth::Bearer(t) => req = req.header("authorization", format!("Bearer {t}")),
            Auth::None => {}
        }
        if let Some(id) = last_id {
            req = req.header("last-event-id", id);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        Sse {
            body: resp.bytes_stream().boxed(),
            buf: String::new(),
            status,
        }
    }

    async fn next(&mut self, wait: Duration) -> Option<Ev> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(pos) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..pos + 2).collect();
                let mut ev = Ev {
                    id: None,
                    event: "message".into(),
                    data: Value::Null,
                };
                let mut data = String::new();
                for line in block.lines() {
                    if let Some(v) = line.strip_prefix("id:") {
                        ev.id = Some(v.trim().to_owned());
                    } else if let Some(v) = line.strip_prefix("event:") {
                        ev.event = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        data.push_str(v.trim_start());
                    }
                }
                if data.is_empty() && ev.id.is_none() && ev.event == "message" {
                    continue;
                }
                ev.data = serde_json::from_str(&data).unwrap_or(Value::Null);
                return Some(ev);
            }
            let chunk = tokio::time::timeout_at(deadline, self.body.next())
                .await
                .ok()??
                .ok()?;
            self.buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    }

    async fn changes(&mut self, n: usize) -> Vec<Ev> {
        let mut out = Vec::new();
        while out.len() < n {
            match self.next(Duration::from_secs(5)).await {
                Some(e) if e.event == "change" => out.push(e),
                Some(_) => {}
                None => break,
            }
        }
        out
    }

    async fn until(&mut self, name: &str) -> Option<Ev> {
        loop {
            let e = self.next(Duration::from_secs(5)).await?;
            if e.event == name {
                return Some(e);
            }
        }
    }
}

fn subjects(evs: &[Ev]) -> Vec<String> {
    evs.iter()
        .map(|e| e.data["subject_id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn resume_without_gaps_or_duplicates() {
    let s = server().await;
    let admin = s.setup().await;
    let auth = Auth::Session(admin.clone());
    for i in 0..5 {
        s.seed_finding(&format!("fnd_s{i}"), &format!("k:s{i}"))
            .await;
    }
    let mut a = Sse::open(&s, &auth, None, "?cursor=start").await;
    assert_eq!(a.status, StatusCode::OK);
    let ready = a.next(Duration::from_secs(5)).await.unwrap();
    assert_eq!(ready.event, "ready");
    assert!(
        ready.data["head"].as_str().unwrap().starts_with("p1"),
        "opaque"
    );
    let first = a.changes(3).await;
    assert_eq!(subjects(&first), ["fnd_s0", "fnd_s1", "fnd_s2"]);
    for e in &first {
        let id = e.id.clone().unwrap();
        assert!(id.parse::<u64>().is_err(), "positions are opaque: {id}");
        assert_eq!(e.data["cursor"], id.as_str());
    }
    assert_eq!(first[0].data["subject_type"], "finding");
    assert!(first[0].data.get("title").is_none(), "references only");
    let third = first[2].id.clone().unwrap();
    drop(a);
    for i in 5..8 {
        s.seed_finding(&format!("fnd_s{i}"), &format!("k:s{i}"))
            .await;
    }
    let mut b = Sse::open(&s, &auth, Some(&third), "?cursor=start").await;
    let rest = b.changes(5).await;
    assert_eq!(
        subjects(&rest),
        ["fnd_s3", "fnd_s4", "fnd_s5", "fnd_s6", "fnd_s7"]
    );
    s.seed_finding("fnd_live", "k:live").await;
    let live = b.changes(1).await;
    assert_eq!(live[0].data["subject_id"], "fnd_live");
    let mut bad = Sse::open(&s, &auth, Some("not-a-cursor"), "").await;
    assert_eq!(bad.status, StatusCode::OK);
    let reset = bad.until("reset").await.unwrap();
    assert_eq!(reset.data["reason"], "cursor_invalid");
    let viewer = Auth::Session(s.user(&admin, "vic2", "viewer").await);
    let mut foreign = Sse::open(&s, &viewer, Some(&third), "").await;
    assert_eq!(
        foreign.until("reset").await.unwrap().data["reason"],
        "cursor_invalid"
    );
}

#[tokio::test]
async fn reset_when_history_was_pruned() {
    let s = server().await;
    let auth = Auth::Session(s.setup().await);
    for i in 0..6 {
        s.seed_finding(&format!("fnd_r{i}"), &format!("k:r{i}"))
            .await;
    }
    let mut a = Sse::open(&s, &auth, None, "?cursor=start").await;
    let first = a.changes(1).await[0].id.clone().unwrap();
    drop(a);
    let mut tx = s.store.begin_write().await.unwrap();
    ChangeFeed::prune_to_count(&mut tx, &tenant(), 2, 100)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut c = Sse::open(&s, &auth, Some(&first), "").await;
    let reset = c.until("reset").await.unwrap();
    assert_eq!(reset.data["reason"], "history_unavailable");
    assert!(reset.data["cursor"].as_str().unwrap().starts_with("p1"));
    assert!(reset.id.is_none());
    s.seed_finding("fnd_after", "k:after").await;
    let next = c.changes(1).await;
    assert_eq!(next[0].data["subject_id"], "fnd_after");
}

#[tokio::test]
async fn authorisation_filter_and_patch_reaches_other_clients() {
    let s = server().await;
    let admin = s.setup().await;
    let viewer = s.user(&admin, "vic", "viewer").await;
    let op = s.user(&admin, "olga", "operator").await;
    let findings_token = s.token(&admin, &["read_findings"]).await;
    s.seed_finding("fnd_a", "k:a").await;
    let mut v = Sse::open(&s, &Auth::Session(viewer), None, "").await;
    let mut ad = Sse::open(&s, &Auth::Session(admin.clone()), None, "").await;
    let mut tk = Sse::open(&s, &Auth::Bearer(findings_token), None, "").await;
    for c in [&mut v, &mut ad, &mut tk] {
        assert_eq!(c.until("ready").await.unwrap().event, "ready");
    }
    let mut tx = s.store.begin_write().await.unwrap();
    for (subject, role) in [("config", Role::Administrator), ("delivery", Role::Viewer)] {
        ChangeFeed::append_classified(
            &mut tx,
            &tenant(),
            &NewChange {
                kind: format!("{subject}.changed"),
                subject_type: subject.into(),
                subject_id: "x1".into(),
                revision: None,
                pack_id: None,
                severity: None,
                status: None,
                entities: Vec::new(),
                min_role: role,
                detail: json!({"secret": "never forwarded"}),
            },
            sfd_contracts::Classification::Internal,
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let r = s
        .patch(
            "/v1/findings/fnd_a",
            &Auth::Session(op),
            json!({"action": "acknowledge"}),
            "\"1\"",
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);

    let got_admin: Vec<String> = ad
        .changes(3)
        .await
        .iter()
        .map(|e| e.data["subject_type"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(got_admin, ["config", "delivery", "finding"]);
    let got_viewer: Vec<Ev> = v.changes(2).await;
    let kinds: Vec<_> = got_viewer
        .iter()
        .map(|e| e.data["subject_type"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(kinds, ["delivery", "finding"]);
    assert_eq!(got_viewer[1].data["status"], "acknowledged");
    let got_token: Vec<_> = tk
        .changes(1)
        .await
        .iter()
        .map(|e| e.data["subject_type"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(got_token, ["finding"]);
    assert!(!ad.buf.contains("never forwarded"));
}

#[tokio::test]
async fn heartbeat_health_and_revocation() {
    let s = server().await;
    let admin = s.setup().await;
    let session = s.login_ok(ADMIN, PASSWORD).await;
    let auth = Auth::Session(session.clone());
    let mut c = Sse::open(&s, &auth, None, "").await;
    c.until("ready").await.unwrap();
    let hb = c.until("heartbeat").await.unwrap();
    assert!(hb.data["at"].is_string());
    s.fake.push_health(sfd_api::control::HealthChange {
        at: t0(),
        status: sfd_api::control::OverallStatus::Degraded,
        problems: vec!["source zeek is failing".into()],
        problem_details: vec![sfd_api::control::HealthProblem {
            kind: "output.not_approved".into(),
            severity: sfd_api::control::ProblemSeverity::Warning,
            subject: Some("soc".into()),
            message: "the output soc is blocked by egress\u{7}".into(),
            since: None,
            detail_restricted: false,
        }],
        changed_components: vec!["source:zeek".into()],
    });
    let h = c.until("health").await.unwrap();
    assert_eq!(h.data["status"], "degraded");
    assert_eq!(h.data["problem_details"][0]["kind"], "output.not_approved");
    assert_eq!(h.data["problem_details"][0]["subject"], "soc");
    assert!(
        !h.data["problem_details"][0]["message"]
            .as_str()
            .unwrap()
            .contains('\u{7}'),
        "text is bounded"
    );
    let r = s
        .send(Method::POST, "/v1/auth/logout", &auth, None, &[])
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let mut ended = false;
    for _ in 0..20 {
        if c.next(Duration::from_secs(2)).await.is_none() {
            ended = true;
            break;
        }
    }
    assert!(ended, "the stream ends after revocation");
    let _ = admin;
}

#[tokio::test]
async fn per_identity_connection_limit() {
    let s = server().await;
    let auth = Auth::Session(s.setup().await);
    let mut open = Vec::new();
    for _ in 0..4 {
        let c = Sse::open(&s, &auth, None, "").await;
        assert_eq!(c.status, StatusCode::OK);
        open.push(c);
    }
    let fifth = Sse::open(&s, &auth, None, "").await;
    assert_eq!(fifth.status, StatusCode::TOO_MANY_REQUESTS);
    drop(open);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let again = Sse::open(&s, &auth, None, "").await;
    assert_eq!(again.status, StatusCode::OK);
}

#[tokio::test]
async fn slow_client_is_disconnected() {
    let mut b = builder();
    b.config.stream.client_buffer = 1;
    b.config.stream.slow_client_timeout = Duration::from_millis(100);
    b.config.stream.heartbeat = Duration::from_secs(60);
    let s = b.start().await;
    let auth = Auth::Session(s.setup().await);
    let mut c = Sse::open(&s, &auth, None, "").await;
    c.until("ready").await.unwrap();
    let long_id = "x".repeat(250);
    for _ in 0..40 {
        let mut tx = s.store.begin_write().await.unwrap();
        for _ in 0..250 {
            ChangeFeed::append(
                &mut tx,
                &tenant(),
                &NewChange {
                    kind: "test.flood".into(),
                    subject_type: "test".into(),
                    subject_id: long_id.clone(),
                    revision: None,
                    pack_id: None,
                    severity: None,
                    status: Some("x".repeat(60)),
                    entities: Vec::new(),
                    min_role: Role::Viewer,
                    detail: json!({}),
                },
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut n = 0;
    while let Some(e) = c.next(Duration::from_secs(3)).await {
        if e.event == "change" {
            n += 1;
        }
    }
    assert!(n < 10_000, "slow client was disconnected after {n} events");
    let mut d = Sse::open(&s, &auth, None, "?cursor=start").await;
    assert_eq!(d.changes(10).await.len(), 10);
}
