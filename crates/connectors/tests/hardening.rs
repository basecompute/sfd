mod common;

use common::*;
use sfd_connectors::egress::{
    AddressClass, EgressPolicy, EgressRule, ForbiddenKind, NetworkMode, classify,
};

fn c(s: &str) -> Result<AddressClass, ForbiddenKind> {
    classify(s.parse().unwrap())
}

fn rule_cidr(cidr: &str, class: AddressClass) -> EgressRule {
    EgressRule {
        host: None,
        cidr: Some(cidr.into()),
        ports: vec![80],
        class,
        allow_plaintext: false,
        transports: vec![],
    }
}

fn rule_host(host: &str, class: AddressClass) -> EgressRule {
    EgressRule {
        host: Some(host.into()),
        cidr: None,
        ports: vec![8080],
        class,
        allow_plaintext: false,
        transports: vec![],
    }
}

#[test]
fn l3_cloud_metadata_addresses_are_forbidden() {
    for a in [
        "169.254.169.254",
        "169.254.169.253",
        "169.254.169.123",
        "169.254.170.2",
        "169.254.170.23",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
        "fd00:ec2::253",
        "fd00:ec2::123",
        "fd00:ec2::23",
        "fd20:ce::254",
        "fd00:c1::a9fe:a9fe",
        "fe80::a9fe:a9fe",
        "::ffff:169.254.170.23",
    ] {
        assert_eq!(c(a), Err(ForbiddenKind::CloudMetadata), "{a}");
    }
    assert_eq!(c("169.254.1.1"), Ok(AddressClass::LinkLocal));
    assert_eq!(c("fe80::1"), Ok(AddressClass::LinkLocal));
    assert_eq!(c("fd12::1"), Ok(AddressClass::Private));
}

#[test]
fn l3_ranges_containing_forbidden_or_other_class_addresses_are_refused() {
    for (cidr, class) in [
        ("169.254.0.0/16", AddressClass::LinkLocal),
        ("169.254.170.0/24", AddressClass::LinkLocal),
        ("fd00::/8", AddressClass::Private),
        ("fe80::/10", AddressClass::LinkLocal),
        ("100.64.0.0/10", AddressClass::Private),
        ("8.0.0.0/5", AddressClass::Public),
        ("160.0.0.0/4", AddressClass::Public),
        ("2000::/3", AddressClass::Public),
    ] {
        assert!(
            EgressPolicy::from_rules(NetworkMode::External, &[rule_cidr(cidr, class)]).is_err(),
            "{cidr} accepted as {class}"
        );
    }
    for (cidr, class) in [
        ("169.254.1.0/24", AddressClass::LinkLocal),
        ("10.0.0.0/8", AddressClass::Private),
        ("100.64.0.0/11", AddressClass::Private),
        ("8.8.8.0/24", AddressClass::Public),
        ("fd12::/16", AddressClass::Private),
    ] {
        EgressPolicy::from_rules(NetworkMode::External, &[rule_cidr(cidr, class)])
            .unwrap_or_else(|e| panic!("{cidr} {class}: {e}"));
    }
}

// L4: IPv4-embedding IPv6 forms never inherit local trust.
#[test]
fn l4_embedded_ipv4_is_never_loopback_or_private() {
    for a in [
        "64:ff9b::7f00:1",
        "64:ff9b::a00:1",
        "64:ff9b::a9fe:101",
        "64:ff9b:1::7f00:1",
        "2002:7f00:1::",
        "2002:a00:1::",
        "2002:808:808::",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "::127.0.0.1",
        "::a00:1",
    ] {
        let got = c(a);
        assert!(
            matches!(got, Err(ForbiddenKind::Ipv4Embedding)),
            "{a}: {got:?}"
        );
    }
    assert_eq!(c("64:ff9b::808:808"), Ok(AddressClass::Public));
    assert_eq!(c("64:ff9b::a9fe:a9fe"), Err(ForbiddenKind::CloudMetadata));
    assert_eq!(c("2002:a9fe:a9fe::"), Err(ForbiddenKind::CloudMetadata));
    assert_eq!(c("::ffff:127.0.0.1"), Ok(AddressClass::Loopback));
    // Rules cannot approve them either.
    for host in ["64:ff9b::7f00:1", "2002:7f00:1::"] {
        assert!(
            EgressPolicy::from_rules(
                NetworkMode::LocalOnly,
                &[rule_host(host, AddressClass::Loopback)]
            )
            .is_err(),
            "{host}"
        );
    }
}

#[tokio::test]
async fn l4_nat64_loopback_name_is_refused() {
    let env = loopback_env(8080);
    env.dns.set(HOST, vec!["64:ff9b::7f00:1".parse().unwrap()]);
    let url = url::Url::parse(&format!("http://{HOST}:8080/")).unwrap();
    let e = env.deps.egress.authorize(&url).await.unwrap_err();
    assert!(e.to_string().contains("64:ff9b::7f00:1"), "{e}");
}

use async_trait::async_trait;
use serde_json::json;
use sfd_connectors::secret::{
    BoundSecretResolver, SecretBytes, SecretError, SecretGrant, SecretGrants, SecretRef,
    SecretResolver, SecretStoreConfig, SecretUse,
};
use sfd_connectors::{OutputSink, SinkDeps};
use sfd_plugins::{Sink, SinkError};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting {
    inner: Arc<dyn SecretResolver>,
    reads: AtomicUsize,
}

#[async_trait]
impl SecretResolver for Counting {
    async fn resolve(&self, r: &SecretRef) -> Result<SecretBytes, SecretError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.resolve(r).await
    }
}

const BOT_TOKEN: &str = "xoxb-1111-2222-BOUNDTOKEN";

fn sref(s: &str) -> SecretRef {
    SecretRef::parse(s).unwrap()
}

fn grant(secret: &str, consumers: &[&str], destinations: &[String]) -> SecretGrant {
    SecretGrant {
        secret: sref(secret),
        consumers: consumers.iter().map(|c| c.to_string()).collect(),
        destinations: destinations.to_vec(),
    }
}

fn bound_deps(env: &Env, grants: Vec<SecretGrant>) -> (SinkDeps, Arc<Counting>) {
    env.secrets.insert(&sref("secret://slack-bot"), BOT_TOKEN);
    env.secrets
        .insert(&sref("secret://collector-auth"), "Bearer collector-xyz");
    let counting = Arc::new(Counting {
        inner: env.secrets.clone(),
        reads: AtomicUsize::new(0),
    });
    let grants = SecretGrants::from_config(&grants).unwrap();
    let bound = BoundSecretResolver::new(counting.clone(), grants);
    (
        SinkDeps {
            egress: env.deps.egress.clone(),
            secrets: Arc::new(bound),
        },
        counting,
    )
}

fn slack_value(id: &str, port: u16) -> serde_json::Value {
    json!({
        "id": id, "type": "slack", "token": "secret://slack-bot", "channel": "C0123456789",
        "api_base": format!("http://127.0.0.1:{port}/api"), "rate_limit": null,
        "redaction": {"max_classification": "internal"}
    })
}

#[tokio::test]
async fn m13_a_secret_goes_only_to_its_granted_consumer_and_destination() {
    let good = server(|_| async {
        response(
            200,
            &[],
            r#"{"ok":true,"channel":"C0123456789","ts":"1.1"}"#,
        )
    })
    .await;
    let evil = server(|_| async { response(200, &[], r#"{"ok":true}"#) }).await;
    let env = env_with(
        NetworkMode::External,
        [good.port(), evil.port()]
            .iter()
            .map(|p| sfd_connectors::EgressRuleConfig {
                host: Some("127.0.0.1".into()),
                cidr: None,
                ports: vec![*p],
                class: AddressClass::Loopback,
                allow_plaintext: false,
            })
            .collect(),
    );
    let granted_dest = format!("http://127.0.0.1:{}", good.port());
    let (deps, counting) = bound_deps(
        &env,
        vec![grant(
            "secret://slack-bot",
            &["output:hook"],
            &[granted_dest],
        )],
    );

    let ok = OutputSink::from_value(slack_value("hook", good.port()), deps.clone()).unwrap();
    let mut req = request(finding());
    ok.deliver(&req).await.unwrap();
    assert_eq!(good.count(), 1);
    let reads = counting.reads.load(Ordering::SeqCst);
    assert_eq!(reads, 1);

    let moved = OutputSink::from_value(slack_value("hook", evil.port()), deps.clone()).unwrap();
    let e = moved.deliver(&req).await.unwrap_err();
    assert!(
        matches!(&e, SinkError::Permanent(m) if m.contains("not granted")),
        "{e:?}"
    );
    assert!(!e.to_string().contains(BOT_TOKEN));

    let other = OutputSink::from_value(slack_value("other", good.port()), deps.clone()).unwrap();
    req.sink_id = sfd_contracts::SinkId::new("other").unwrap();
    let e = other.deliver(&req).await.unwrap_err();
    assert!(
        matches!(&e, SinkError::Permanent(m) if m.contains("not granted")),
        "{e:?}"
    );

    assert_eq!(evil.count(), 0);
    assert_eq!(good.count(), 1);
    assert_eq!(
        counting.reads.load(Ordering::SeqCst),
        reads,
        "the store was read for a refused use"
    );
}

#[tokio::test]
async fn m13_otlp_headers_and_webhook_signing_are_bound_too() {
    let srv = server(|_| async { response(200, &[], "") }).await;
    let env = loopback_env(srv.port());
    let (deps, counting) = bound_deps(&env, vec![]);
    let otlp = OutputSink::from_value(
        json!({"id": "hook", "type": "otlp", "endpoint": format!("http://127.0.0.1:{}", srv.port()),
               "headers": {"authorization": "secret://collector-auth"}}),
        deps.clone(),
    )
    .unwrap();
    assert!(
        matches!(otlp.deliver(&request(finding())).await, Err(SinkError::Permanent(m)) if m.contains("not granted"))
    );
    let hook = OutputSink::from_value(
        json!({"id": "hook", "type": "webhook", "endpoint": format!("http://127.0.0.1:{}/", srv.port()),
               "signing_secrets": ["secret://hook-signing-a"]}),
        deps,
    )
    .unwrap();
    assert!(
        matches!(hook.deliver(&request(finding())).await, Err(SinkError::Permanent(m)) if m.contains("not granted"))
    );
    assert_eq!(srv.count(), 0);
    assert_eq!(counting.reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn m13_unbound_resolution_is_refused() {
    let env = loopback_env(1);
    let (deps, counting) = bound_deps(
        &env,
        vec![grant(
            "secret://slack-bot",
            &["output:hook"],
            &["https://slack.com".into()],
        )],
    );
    assert!(matches!(
        deps.secrets.resolve(&sref("secret://slack-bot")).await,
        Err(SecretError::NotPermitted { .. })
    ));
    let use_ = SecretUse::new("output", "hook", Some("https://slack.com:443".into()));
    assert_eq!(
        deps.secrets
            .resolve_for(&sref("secret://slack-bot"), &use_)
            .await
            .unwrap()
            .expose(),
        BOT_TOKEN.as_bytes()
    );
    assert_eq!(counting.reads.load(Ordering::SeqCst), 1);
    let dbg = format!(
        "{:?}",
        deps.secrets
            .resolve_for(&sref("secret://slack-bot"), &use_)
            .await
    );
    assert!(!dbg.contains(BOT_TOKEN), "{dbg}");
}

#[tokio::test]
async fn m13_egress_is_checked_before_a_secret_is_resolved() {
    let env = loopback_env(9);
    env.dns.set(HOST, vec!["10.9.9.9".parse().unwrap()]);
    let dest = format!("http://{HOST}:9");
    let (deps, counting) = bound_deps(
        &env,
        vec![grant("secret://slack-bot", &["output:hook"], &[dest])],
    );
    let mut v = slack_value("hook", 9);
    v["api_base"] = json!(format!("http://{HOST}:9/api"));
    let s = OutputSink::from_value(v, deps).unwrap();
    let e = s.deliver(&request(finding())).await.unwrap_err();
    assert!(e.to_string().contains("egress"), "{e}");
    assert_eq!(counting.reads.load(Ordering::SeqCst), 0);
}

#[test]
fn m13_grant_and_store_validation() {
    let bad_grants = [
        grant("secret://a", &[], &["https://slack.com".into()]),
        grant("secret://a", &["slack"], &["https://slack.com".into()]),
        grant(
            "secret://a",
            &["output:Bad Id"],
            &["https://slack.com".into()],
        ),
        grant(
            "secret://a",
            &["output:x"],
            &["https://user:pw@slack.com".into()],
        ),
        grant("secret://a", &["output:x"], &["not a url".into()]),
        grant(
            "secret://a",
            &["output:x"],
            &["https://slack.com/path".into()],
        ),
    ];
    for g in bad_grants {
        let e = SecretGrants::from_config(std::slice::from_ref(&g)).unwrap_err();
        assert!(e.path().starts_with("secrets.grants[0]"), "{e}");
        assert!(!e.to_string().contains("pw@"), "{e}");
    }
    let store = |v: serde_json::Value| {
        serde_json::from_value::<SecretStoreConfig>(v)
            .unwrap()
            .build()
    };
    let e = store(json!({"env_prefix": ""})).unwrap_err();
    assert_eq!(e.path(), "secrets.env_prefix");
    let e = store(json!({"env_prefix": "sfd_"})).unwrap_err();
    assert_eq!(e.path(), "secrets.env_prefix");
    assert!(
        store(json!({"env_prefix": "SFD_SECRET_", "env_allow": ["secret://slack-bot"]})).is_ok()
    );
}

#[tokio::test]
async fn m13_environment_needs_a_prefix_and_an_allowlist() {
    use sfd_connectors::EnvFileSecretResolver;
    let me = sref("secret://me");
    let r = EnvFileSecretResolver::new().with_env_prefix(Some("HO".into()));
    assert!(
        r.resolve(&me).await.is_err(),
        "env read without an allowlist"
    );
    let r = EnvFileSecretResolver::new()
        .with_env_prefix(Some("HO".into()))
        .with_env_allowlist([me.clone()]);
    assert!(r.resolve(&me).await.is_ok());
    // An empty prefix never reads the environment, even for allowlisted names.
    let home = sref("secret://home");
    let r = EnvFileSecretResolver::new()
        .with_env_prefix(Some(String::new()))
        .with_env_allowlist([home.clone()]);
    assert!(
        r.resolve(&home).await.is_err(),
        "empty prefix exposed the environment"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn m13_file_secrets_cannot_escape_the_directory() {
    use sfd_connectors::EnvFileSecretResolver;
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("victim"), "outside-secret").unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path().join("victim"), dir.path().join("leak")).unwrap();
    std::fs::create_dir(dir.path().join("..data")).unwrap();
    std::fs::write(dir.path().join("..data/token"), "inside-secret").unwrap();
    std::os::unix::fs::symlink("..data/token", dir.path().join("token")).unwrap();
    let r = EnvFileSecretResolver::new()
        .with_env_prefix(None)
        .with_directory(dir.path());
    let e = r.resolve(&sref("secret://leak")).await.unwrap_err();
    assert!(!e.to_string().contains("outside-secret"));
    assert!(e.to_string().contains("outside"), "{e}");
    assert_eq!(
        r.resolve(&sref("secret://token")).await.unwrap().expose(),
        b"inside-secret"
    );
}

#[test]
fn l5_userinfo_is_refused_in_every_configured_url_and_never_shown() {
    let env = loopback_env(9);
    let deps = env.deps.clone();
    let cases = [
        json!({"id": "h", "type": "webhook", "endpoint": "http://u:PW1@127.0.0.1:9/", "signing_secrets": ["secret://a"]}),
        json!({"id": "h", "type": "otlp", "endpoint": "http://u:PW1@127.0.0.1:9/"}),
        json!({"id": "h", "type": "slack", "token": "secret://t", "channel": "C0123456789", "api_base": "http://u:PW1@127.0.0.1:9/api"}),
        json!({"id": "h", "type": "slack", "token": "secret://t", "channel": "C0123456789", "api_base": "http://127.0.0.1:9/api", "dashboard_base_url": "https://u:PW1@sfd.example/"}),
    ];
    for v in cases {
        let e = OutputSink::from_value(v.clone(), deps.clone()).unwrap_err();
        assert!(e.message.contains("credentials"), "{v}: {e}");
        assert!(!e.to_string().contains("PW1"), "{e}");
    }
    let qd = sfd_connectors::query::QueryDeps {
        egress: env.deps.egress.clone(),
        secrets: env.deps.secrets.clone(),
        clock: Arc::new(sfd_contracts::ManualClock::new(now())),
    };
    let e = sfd_connectors::query::prometheus::PrometheusQueryProvider::from_value(
        json!({"id": "p", "type": "prometheus", "endpoint": "http://u:PW1@127.0.0.1:9"}),
        qd,
    )
    .unwrap_err();
    assert!(
        e.path().ends_with("endpoint") && !e.to_string().contains("PW1"),
        "{e}"
    );
}

#[test]
fn l5_url_redaction_helper() {
    use sfd_connectors::outbound::redact_url;
    assert_eq!(
        redact_url("https://user:pw@hooks.example.com:8443/in/x?access_key=SECRET&b=2#frag"),
        "https://REDACTED@hooks.example.com:8443/in/x?access_key=REDACTED&b=REDACTED"
    );
    assert_eq!(redact_url("http://127.0.0.1:9/a"), "http://127.0.0.1:9/a");
    assert_eq!(redact_url("not a url with SECRET"), "<invalid URL>");
}

#[test]
fn m13_secrets_section_schema_matches_its_parser() {
    let schema = sfd_connectors::schema::secret_store_schema();
    let v = jsonschema::validator_for(&schema).unwrap();
    let ok = json!({"directory": "/run/sfd/secrets", "env_prefix": "SFD_SECRET_", "env_allow": ["secret://slack-bot"],
                    "grants": [{"secret": "secret://slack-bot", "consumers": ["output:secops-slack"], "destinations": ["https://slack.com"]}]});
    assert!(v.is_valid(&ok));
    assert!(
        serde_json::from_value::<SecretStoreConfig>(ok)
            .unwrap()
            .build()
            .is_ok()
    );
    for bad in [
        json!({"env_prefix": ""}),
        json!({"grants": [{"secret": "secret://a", "consumers": []}]}),
        json!({"grants": [{"secret": "secret://a", "consumers": ["nokind"]}]}),
        json!({"bogus": 1}),
    ] {
        assert!(!v.is_valid(&bad), "{bad}");
        let parsed = serde_json::from_value::<SecretStoreConfig>(bad.clone());
        assert!(parsed.map(|c| c.build().is_err()).unwrap_or(true), "{bad}");
    }
    let pointers = sfd_connectors::schema::secret_ref_pointers(&schema);
    assert!(
        pointers.contains(&"/grants/*/secret".to_owned()),
        "{pointers:?}"
    );
}
