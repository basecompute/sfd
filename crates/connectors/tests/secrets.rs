//! Secrets never appear in Debug output, serialised config, errors or logs.

mod common;

use common::*;
use sfd_connectors::SecretResolver;
use sfd_plugins::{Sink, SinkError};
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

fn assert_clean(what: &str, text: &str) {
    for secret in [SECRET_A, SECRET_B, "PATHTOKEN", "QUERYTOKEN"] {
        assert!(!text.contains(secret), "{what} leaks {secret}: {text}");
    }
}

#[tokio::test]
async fn secrets_and_endpoint_tokens_never_leak() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let srv = server(|n| async move {
        if n == 1 {
            response(200, &[], "{}")
        } else {
            response(400, &[], "bad")
        }
    })
    .await;
    let env = loopback_env(srv.port());
    let endpoint = format!(
        "http://127.0.0.1:{}/hook/PATHTOKEN?k=QUERYTOKEN",
        srv.port()
    );
    let s = sink(&env, &endpoint, |c| {
        c.signing_secrets = vec![secret_a(), secret_b()];
    });

    assert_clean("sink Debug", &format!("{s:?}"));
    assert_clean("config Debug", &format!("{:?}", s.config()));
    assert_clean("deps Debug", &format!("{:?}", env.deps));
    assert_clean("resolver Debug", &format!("{:?}", env.secrets));
    assert_clean(
        "description",
        &serde_json::to_string(&s.describe()).unwrap(),
    );
    assert_clean("serialised config", &{
        let t = serde_json::to_string(s.config()).unwrap();
        t.replace(&endpoint, "")
    });
    let req = request(finding());
    assert_clean("request Debug", &format!("{req:?}"));
    let value = env.secrets.resolve(&secret_a()).await.unwrap();
    assert_eq!(format!("{value:?}"), "SecretBytes(<redacted>)");

    s.deliver(&req).await.unwrap();
    let err = s.deliver(&req).await.unwrap_err();
    assert_clean("error", &err.to_string());
    assert_clean("error Debug", &format!("{err:?}"));

    env.secrets.insert(&secret_b(), "short");
    let err = s.deliver(&req).await.unwrap_err();
    assert!(matches!(err, SinkError::Permanent(_)));
    assert!(err.to_string().contains("secret://hook-signing-b"), "{err}");
    assert!(!err.to_string().contains("short\""), "{err}");
    env.secrets.remove(&secret_b());
    let err = s.deliver(&req).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("secret://hook-signing-b is not defined"),
        "{err}"
    );
    assert_clean("missing secret error", &err.to_string());

    let prom = server(|_| async {
        response(
            401,
            &[],
            r#"{"status":"error","errorType":"unauthorized","error":"bad token"}"#,
        )
    })
    .await;
    let penv = loopback_env(prom.port());
    penv.secrets.insert(
        &sfd_connectors::SecretRef::parse("secret://prom").unwrap(),
        SECRET_A,
    );
    let provider = sfd_connectors::query::prometheus::PrometheusQueryProvider::from_value(
        serde_json::json!({
            "id": "metrics", "type": "prometheus",
            "endpoint": format!("http://127.0.0.1:{}/", prom.port()),
            "credential": {"bearer": "secret://prom"},
            "metrics": ["up"], "entity_labels": {"host": "instance"},
        }),
        sfd_connectors::query::QueryDeps {
            egress: penv.deps.egress.clone(),
            secrets: penv.deps.secrets.clone(),
            clock: Arc::new(sfd_contracts::ManualClock::new(now())),
        },
    )
    .unwrap();
    let qerr = sfd_plugins::QueryProvider::query(
        &provider,
        &sfd_plugins::QueryRequest {
            capability: sfd_contracts::CapabilityName::new("metric_latest").unwrap(),
            params: serde_json::json!({"metric": "up", "entity_type": "host", "entity_id": "h"}),
            time_range: sfd_contracts::common::TimeRange::new(now(), now()).unwrap(),
            limit: 1,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(
        header(&prom.requests()[0], "authorization"),
        format!("Bearer {SECRET_A}")
    );
    assert_clean("query error", &format!("{qerr} {qerr:?}"));
    assert_clean("provider Debug", &format!("{provider:?}"));

    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("webhook delivered"),
        "logging was not captured: {logs}"
    );
    assert!(
        logs.contains("prometheus query"),
        "query logging was not captured"
    );
    assert_clean("logs", &logs);
}
