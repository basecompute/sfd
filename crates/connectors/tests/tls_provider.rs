mod common;

use common::*;
use sfd_connectors::egress::{EgressRuleConfig, NetworkMode};
use sfd_connectors::{AddressClass, OtlpSink, OtlpSinkConfig, WebhookSink};
use sfd_contracts::SinkId;
use sfd_plugins::Sink;

#[tokio::test]
async fn connectors_leave_other_clients_alone() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());

    let srv = server(|_| async { response(200, &[], "") }).await;
    let env = env_with(
        NetworkMode::LocalOnly,
        vec![EgressRuleConfig {
            host: Some("127.0.0.1".into()),
            cidr: None,
            ports: vec![srv.port(), 443],
            class: AddressClass::Loopback,
            allow_plaintext: false,
        }],
    );
    let https = WebhookSink::new(config("https://127.0.0.1/"), env.deps.clone()).unwrap();
    let http = sink(&env, &format!("http://127.0.0.1:{}/", srv.port()), |_| {});
    let otlp = OtlpSink::new(
        OtlpSinkConfig::new(
            SinkId::new("hook").unwrap(),
            format!("http://127.0.0.1:{}/", srv.port()),
        ),
        env.deps.clone(),
    )
    .unwrap();
    http.deliver(&request(finding())).await.unwrap();
    drop((https, otlp));
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "a connector installed a process-wide crypto provider"
    );

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{}/other", srv.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // async-nats builds its TLS config with ClientConfig::builder(), which picks the provider from
    // rustls crate features and panics if they are ambiguous.
    #[allow(deprecated)]
    let _ = rustls::ClientConfig::builder();
}
