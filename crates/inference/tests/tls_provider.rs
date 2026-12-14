//! Building and using the inference HTTP clients must not install a process-wide rustls crypto
//! provider or change how unrelated HTTP clients work.

mod common;

use common::fake::{self, Scripted, chat_text};
use common::*;
use sfd_connectors::NetworkMode;
use sfd_contracts::Classification;
use sfd_inference::gateway::CallOptions;
use sfd_inference::{GenerateRequest, Priority};

#[tokio::test]
async fn inference_clients_leave_other_clients_alone() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let f = fake::superfluid().await;
    f.push("/v1/chat/completions", Scripted::json(200, chat_text("ok")));
    let mut env = Env::new(NetworkMode::External).await;
    env.loopback_ports = vec![f.port];
    // One plain-http loopback adapter (used) and TLS adapters for a datacentre and a hosted
    // provider (built with the connectors crate's explicit ring provider; never connected).
    let yaml = format!(
        r#"providers:
  local:
    type: superfluid
    endpoint: http://127.0.0.1:{}
    trust_zone: local
    enabled: true
  datacentre:
    type: openai-compatible
    endpoint: https://dc.test/v1
    trust_zone: private-datacentre
    enabled: true
    discovery: false
    models:
      m: {{capabilities: [generation]}}
  hosted:
    type: anthropic
    endpoint: https://hosted.test
    trust_zone: external-hosted
    enabled: true
    discovery: false
    models:
      m: {{capabilities: [generation]}}
roles:
  r:
    primary: {{provider: local, model: Qwen3-4B-Q4_K_M}}
"#,
        f.port
    );
    let gw = env.gateway(&yaml, vec![]).await;
    gw.generate(
        CallOptions::new(tenant(), "r", Priority::Interactive),
        GenerateRequest::new(8).user(vec![ev_part("x", Classification::Public, 1)]),
    )
    .await
    .unwrap();
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "an inference adapter installed a process-wide crypto provider"
    );
    let resp = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{}/health", f.port))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // rustls' crate-feature provider selection (async-nats uses it) stays unambiguous.
    #[allow(deprecated)]
    let _ = rustls::ClientConfig::builder();
}
