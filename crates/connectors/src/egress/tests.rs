use super::*;

fn rule(host: &str, class: AddressClass) -> EgressRuleConfig {
    EgressRuleConfig {
        host: Some(host.into()),
        cidr: None,
        ports: vec![],
        class,
        allow_plaintext: false,
    }
}

fn cidr(net: &str, class: AddressClass) -> EgressRuleConfig {
    EgressRuleConfig {
        host: None,
        cidr: Some(net.into()),
        ports: vec![],
        class,
        allow_plaintext: false,
    }
}

fn guard(
    mode: NetworkMode,
    allow: Vec<EgressRuleConfig>,
) -> (Arc<EgressGuard>, Arc<StaticResolver>) {
    let policy = EgressPolicy::from_config(&EgressPolicyConfig {
        network_mode: mode,
        allow,
    })
    .unwrap();
    let dns = Arc::new(StaticResolver::new());
    (Arc::new(EgressGuard::new(policy, dns.clone())), dns)
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn reason(r: Result<Destination, EgressDenial>) -> DenialReason {
    r.unwrap_err().reason
}

#[test]
fn deny_by_default() {
    let (g, _) = guard(NetworkMode::External, vec![]);
    for url in [
        "https://example.com/",
        "http://127.0.0.1:8080/",
        "http://localhost/",
        "https://10.0.0.1/",
    ] {
        let r = reason(g.check(url));
        assert!(
            matches!(r, DenialReason::NotAllowlisted { .. }),
            "{url}: {r:?}"
        );
    }
}

#[test]
fn non_http_schemes_refused() {
    let (g, _) = guard(
        NetworkMode::External,
        vec![rule("example.com", AddressClass::Public)],
    );
    for url in [
        "file:///etc/passwd",
        "gopher://example.com/",
        "ftp://example.com/",
        "ws://example.com/",
        "data:text/plain,hi",
        "javascript:alert(1)",
    ] {
        assert!(
            matches!(reason(g.check(url)), DenialReason::UnsupportedScheme { .. }),
            "{url}"
        );
    }
}

#[test]
fn userinfo_refused_even_for_allowed_host() {
    let (g, _) = guard(
        NetworkMode::External,
        vec![rule("example.com", AddressClass::Public)],
    );
    assert_eq!(
        reason(g.check("https://user:pw@example.com/")),
        DenialReason::CredentialsInUrl
    );
    assert_eq!(
        reason(g.check("http://example.com@169.254.169.254/")),
        DenialReason::CredentialsInUrl
    );
    let msg = g
        .check("https://user:hunter2@example.com/")
        .unwrap_err()
        .to_string();
    assert!(!msg.contains("hunter2"), "{msg}");
}

#[test]
fn numeric_ipv4_forms_are_normalised_and_classified() {
    let (g, _) = guard(
        NetworkMode::LocalOnly,
        vec![rule("127.0.0.1", AddressClass::Loopback)],
    );
    for url in [
        "http://127.0.0.1/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0x7f.0.0.1/",
        "http://0177.0.0.1/",
        "http://017700000001/",
        "http://127.1/",
        "http://127.0.0.1./",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:7f00:1]/",
    ] {
        let d = g.check(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(d.host, DestHost::Ip(ip("127.0.0.1")), "{url}");
        assert_eq!(d.class, AddressClass::Loopback);
    }
    for url in [
        "http://169.254.169.254/",
        "http://2852039166/",
        "http://0xa9fea9fe/",
        "http://0251.0376.0251.0376/",
        "http://169.254.169.254./",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:a9fe:a9fe]/",
        "http://[64:ff9b::a9fe:a9fe]/",
    ] {
        assert!(
            matches!(
                reason(g.check(url)),
                DenialReason::ForbiddenAddress {
                    kind: ForbiddenKind::CloudMetadata,
                    ..
                }
            ),
            "{url}"
        );
    }
    for url in ["http://0/", "http://0.0.0.0/", "http://[::]/"] {
        assert!(
            matches!(
                reason(g.check(url)),
                DenialReason::ForbiddenAddress {
                    kind: ForbiddenKind::Unspecified,
                    ..
                }
            ),
            "{url}"
        );
    }
}

#[test]
fn trailing_dot_and_case_match_the_rule() {
    let (g, _) = guard(
        NetworkMode::External,
        vec![rule("Hooks.Example.COM.", AddressClass::Public)],
    );
    for url in [
        "https://hooks.example.com/x",
        "https://HOOKS.example.com./x",
    ] {
        let d = g.check(url).unwrap();
        assert_eq!(d.host, DestHost::Domain("hooks.example.com".into()));
    }
    assert!(g.check("https://evil-hooks.example.com/").is_err());
    assert!(g.check("https://hooks.example.com.evil.net/").is_err());
}

#[test]
fn ports_must_be_allowed() {
    let mut r = rule("example.com", AddressClass::Public);
    let (g, _) = guard(NetworkMode::External, vec![r.clone()]);
    assert!(g.check("https://example.com/").is_ok());
    assert!(g.check("https://example.com:443/").is_ok());
    let e = reason(g.check("https://example.com:8443/"));
    assert_eq!(
        e,
        DenialReason::PortNotAllowed {
            host: "example.com".into(),
            port: 8443,
            allowed: vec![443]
        }
    );
    r.ports = vec![8443];
    let (g, _) = guard(NetworkMode::External, vec![r]);
    assert!(g.check("https://example.com:8443/").is_ok());
    assert!(g.check("https://example.com/").is_err());
}

#[test]
fn plaintext_requires_loopback_or_explicit_permission() {
    let (g, _) = guard(
        NetworkMode::LocalOnly,
        vec![
            rule("internal.test", AddressClass::Private),
            rule("localhost", AddressClass::Loopback),
        ],
    );
    assert_eq!(
        reason(g.check("http://internal.test/")),
        DenialReason::PlaintextNotPermitted
    );
    assert!(g.check("https://internal.test/").is_ok());
    assert!(g.check("http://localhost/").is_ok());
    let msg = g.check("http://internal.test/").unwrap_err().to_string();
    assert!(msg.contains("allow_plaintext"), "{msg}");

    let mut r = rule("internal.test", AddressClass::Private);
    r.allow_plaintext = true;
    let (g, _) = guard(NetworkMode::LocalOnly, vec![r]);
    assert!(g.check("http://internal.test/").is_ok());
}

#[test]
fn local_only_refuses_public_even_if_allowlisted() {
    let (g, dns) = guard(
        NetworkMode::LocalOnly,
        vec![
            rule("api.example.com", AddressClass::Public),
            rule("8.8.8.8", AddressClass::Public),
        ],
    );
    let e = g.check("https://api.example.com/").unwrap_err();
    assert_eq!(
        e.reason,
        DenialReason::LocalOnlyForbidsPublic { address: None }
    );
    let msg = e.to_string();
    assert!(msg.contains("runtime.network_mode"), "{msg}");
    assert!(msg.contains("external"), "{msg}");
    assert!(matches!(
        reason(g.check("https://8.8.8.8/")),
        DenialReason::LocalOnlyForbidsPublic { address: Some(_) }
    ));

    let (g2, dns2) = guard(
        NetworkMode::External,
        vec![rule("api.example.com", AddressClass::Public)],
    );
    dns.set("api.example.com", vec![ip("93.184.216.34")]);
    dns2.set("api.example.com", vec![ip("93.184.216.34")]);
    assert!(g2.check("https://api.example.com/").is_ok());
}

#[tokio::test]
async fn resolved_addresses_must_match_the_approved_class() {
    let (g, dns) = guard(
        NetworkMode::External,
        vec![
            rule("internal.test", AddressClass::Private),
            rule("api.example.com", AddressClass::Public),
        ],
    );
    let internal = g.check("https://internal.test/").unwrap();
    let public = g.check("https://api.example.com/").unwrap();

    dns.set("internal.test", vec![ip("10.1.2.3")]);
    assert_eq!(
        g.resolve(&internal).await.unwrap(),
        vec![SocketAddr::new(ip("10.1.2.3"), 443)]
    );
    dns.set("internal.test", vec![ip("8.8.8.8")]);
    assert!(matches!(
        g.resolve(&internal).await.unwrap_err().reason,
        DenialReason::ClassMismatch {
            actual: AddressClass::Public,
            approved: AddressClass::Private,
            ..
        }
    ));
    dns.set("internal.test", vec![ip("127.0.0.1")]);
    assert!(matches!(
        g.resolve(&internal).await.unwrap_err().reason,
        DenialReason::ClassMismatch {
            actual: AddressClass::Loopback,
            ..
        }
    ));
    dns.set("api.example.com", vec![ip("10.0.0.5")]);
    assert!(matches!(
        g.resolve(&public).await.unwrap_err().reason,
        DenialReason::ClassMismatch {
            actual: AddressClass::Private,
            approved: AddressClass::Public,
            ..
        }
    ));
    dns.set(
        "api.example.com",
        vec![ip("93.184.216.34"), ip("169.254.169.254")],
    );
    assert!(matches!(
        g.resolve(&public).await.unwrap_err().reason,
        DenialReason::ForbiddenAddress {
            kind: ForbiddenKind::CloudMetadata,
            ..
        }
    ));
    dns.set("internal.test", vec![ip("::ffff:10.9.9.9")]);
    assert_eq!(
        g.resolve(&internal).await.unwrap(),
        vec![SocketAddr::new(ip("10.9.9.9"), 443)]
    );
    dns.set("internal.test", vec![ip("::ffff:169.254.169.254")]);
    assert!(g.resolve(&internal).await.is_err());
}

#[tokio::test]
async fn resolution_failures_are_retryable_denials() {
    let (g, dns) = guard(
        NetworkMode::External,
        vec![rule("internal.test", AddressClass::Private)],
    );
    let d = g.check("https://internal.test/").unwrap();
    let e = g.resolve(&d).await.unwrap_err();
    assert!(e.reason.is_retryable(), "{e}");
    dns.set("internal.test", vec![]);
    assert_eq!(
        g.resolve(&d).await.unwrap_err().reason,
        DenialReason::NoAddresses
    );
}

#[tokio::test]
async fn local_only_checks_resolved_public_addresses() {
    // A private rule cannot become public through DNS in either mode; a public rule is refused in
    // local-only before DNS is consulted, and resolution re-checks the mode.
    let (g, dns) = guard(
        NetworkMode::LocalOnly,
        vec![rule("internal.test", AddressClass::Private)],
    );
    let d = g.check("https://internal.test/").unwrap();
    dns.set("internal.test", vec![ip("1.1.1.1")]);
    assert!(g.resolve(&d).await.is_err());
}

#[test]
fn cidr_rules_match_ip_literals_only() {
    let mut r = cidr("10.20.0.0/16", AddressClass::Private);
    r.allow_plaintext = true;
    let (g, _) = guard(NetworkMode::LocalOnly, vec![r]);
    assert!(g.check("http://10.20.3.4/").is_ok());
    assert!(g.check("http://[::ffff:10.20.3.4]/").is_ok());
    assert!(g.check("http://10.21.0.1/").is_err());
    assert!(g.check("http://internal.test/").is_err());
}

#[test]
fn policy_validation_names_the_field() {
    let check = |allow: Vec<EgressRuleConfig>| {
        EgressPolicy::from_config(&EgressPolicyConfig {
            network_mode: NetworkMode::External,
            allow,
        })
        .unwrap_err()
    };
    let e = check(vec![
        rule("ok.test", AddressClass::Public),
        rule("10.0.0.1", AddressClass::Public),
    ]);
    assert_eq!(e.path(), "egress.allow[1].class");
    let e = check(vec![cidr("0.0.0.0/0", AddressClass::Public)]);
    assert_eq!(e.path(), "egress.allow[0].cidr");
    let e = check(vec![cidr("10.0.0.0/7", AddressClass::Private)]);
    assert!(e.path().starts_with("egress.allow[0]"), "{e}");
    let e = check(vec![rule("169.254.169.254", AddressClass::LinkLocal)]);
    assert_eq!(e.path(), "egress.allow[0].host");
    let e = check(vec![rule("2130706433", AddressClass::Loopback)]);
    assert!(e.message.contains("dotted-decimal"), "{e}");
    let e = check(vec![rule("*.example.com", AddressClass::Public)]);
    assert!(e.message.contains("wildcard"), "{e}");
    let e = check(vec![
        rule("a.test", AddressClass::Private),
        rule("A.test.", AddressClass::Private),
    ]);
    assert!(e.message.contains("allow[0]"), "{e}");
    let mut both = rule("a.test", AddressClass::Private);
    both.cidr = Some("10.0.0.0/8".into());
    assert_eq!(check(vec![both]).path(), "egress.allow[0]");
}

#[test]
fn denial_messages_never_contain_paths_or_queries() {
    let (g, _) = guard(NetworkMode::External, vec![]);
    let msg = g
        .check("https://hooks.example.com/services/T0/B0/SECRETTOKEN?key=SECRETKEY")
        .unwrap_err()
        .to_string();
    assert!(!msg.contains("SECRET"), "{msg}");
    assert!(msg.contains("hooks.example.com"));
}

#[test]
fn ipv6_literal_rules() {
    let mut r = rule("::1", AddressClass::Loopback);
    r.ports = vec![9000];
    let (g, _) = guard(NetworkMode::LocalOnly, vec![r]);
    let d = g.check("http://[::1]:9000/").unwrap();
    assert_eq!(d.host, DestHost::Ip(ip("::1")));
    assert_eq!(d.origin(), "http://[::1]:9000");
    assert!(g.check("http://127.0.0.1:9000/").is_err());
}

fn trule(host: &str, class: AddressClass, ports: Vec<u16>, transports: &[&str]) -> EgressRule {
    EgressRule {
        host: Some(host.into()),
        cidr: None,
        ports,
        class,
        allow_plaintext: false,
        transports: transports.iter().map(|t| t.to_string()).collect(),
    }
}

fn guard_rules(
    mode: NetworkMode,
    allow: Vec<EgressRule>,
) -> (Arc<EgressGuard>, Arc<StaticResolver>) {
    let policy = EgressPolicy::from_rules(mode, &allow).unwrap();
    let dns = Arc::new(StaticResolver::new());
    (Arc::new(EgressGuard::new(policy, dns.clone())), dns)
}

fn hreason(r: Result<HostDestination, EgressDenial>) -> DenialReason {
    r.unwrap_err().reason
}

#[test]
fn an_http_rule_does_not_approve_other_transports() {
    let (g, _) = guard_rules(
        NetworkMode::External,
        vec![trule("broker.internal", AddressClass::Private, vec![], &[])],
    );
    assert!(g.check("https://broker.internal/").is_ok());
    let e = g
        .check_host("broker.internal", 443, &Transport::kafka(true))
        .unwrap_err();
    assert_eq!(
        e.reason,
        DenialReason::TransportNotAllowed {
            host: "broker.internal".into(),
            port: 443,
            transport: "kafka".into(),
            allowed: vec!["http".into()],
        }
    );
    let msg = e.to_string();
    assert!(
        msg.starts_with("egress to kafka://broker.internal:443 denied"),
        "{msg}"
    );
    assert!(msg.contains("transports"), "{msg}");

    let (g, _) = guard_rules(
        NetworkMode::External,
        vec![trule(
            "broker.internal",
            AddressClass::Private,
            vec![9093],
            &["kafka"],
        )],
    );
    let d = g
        .check_host("broker.internal", 9093, &Transport::kafka(true))
        .unwrap();
    assert_eq!(d.origin(), "kafka://broker.internal:9093");
    assert_eq!(d.class, AddressClass::Private);
    assert!(matches!(
        hreason(g.check_host("broker.internal", 9092, &Transport::kafka(true))),
        DenialReason::PortNotAllowed { allowed, .. } if allowed == vec![9093]
    ));
    assert!(matches!(
        reason(g.check("https://broker.internal:9093/")),
        DenialReason::TransportNotAllowed { transport, .. } if transport == "http"
    ));
    assert!(matches!(
        hreason(g.check_host("broker.internal", 9093, &Transport::nats(true))),
        DenialReason::TransportNotAllowed { .. }
    ));

    let (g, _) = guard_rules(
        NetworkMode::External,
        vec![trule(
            "hub.internal",
            AddressClass::Private,
            vec![443, 4222],
            &["http", "nats"],
        )],
    );
    assert!(g.check("https://hub.internal/").is_ok());
    assert!(
        g.check_host("hub.internal", 4222, &Transport::nats(true))
            .is_ok()
    );
    assert!(
        g.check_host("hub.internal", 443, &Transport::nats(true))
            .is_ok()
    );

    assert!(
        EgressPolicy::from_rules(
            NetworkMode::External,
            &[
                trule("db.internal", AddressClass::Private, vec![], &[]),
                trule(
                    "db.internal",
                    AddressClass::Private,
                    vec![5432],
                    &["postgres"]
                ),
            ],
        )
        .is_ok()
    );
    let e = EgressPolicy::from_rules(
        NetworkMode::External,
        &[
            trule(
                "db.internal",
                AddressClass::Private,
                vec![5432],
                &["postgres"],
            ),
            trule(
                "db.internal",
                AddressClass::Private,
                vec![5432],
                &["postgres", "nats"],
            ),
        ],
    )
    .unwrap_err();
    assert_eq!(e.path(), "egress.allow[1].host");
}

#[test]
fn transport_rule_validation() {
    let check = |r: EgressRule| EgressPolicy::from_rules(NetworkMode::External, &[r]).unwrap_err();
    let e = check(trule(
        "b.internal",
        AddressClass::Private,
        vec![],
        &["kafka"],
    ));
    assert_eq!(e.path(), "egress.allow[0].ports");
    let e = check(trule(
        "b.internal",
        AddressClass::Private,
        vec![1],
        &["https"],
    ));
    assert_eq!(e.path(), "egress.allow[0].transports");
    let e = check(trule(
        "b.internal",
        AddressClass::Private,
        vec![1],
        &["Kafka"],
    ));
    assert_eq!(e.path(), "egress.allow[0].transports");
    for bad in ["http", "https", "Kafka", "", "a b", "kafka/tls"] {
        assert!(Transport::new(bad, true).is_err(), "{bad}");
    }
    assert_eq!(Transport::new("amqp", false).unwrap().name(), "amqp");
}

#[test]
fn host_forms_are_normalised_and_classified() {
    let mut r = trule("127.0.0.1", AddressClass::Loopback, vec![4222], &["nats"]);
    r.allow_plaintext = false;
    let (g, _) = guard_rules(NetworkMode::LocalOnly, vec![r]);
    let nats = Transport::nats(false);
    for host in [
        "127.0.0.1",
        "2130706433",
        "0x7f000001",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "127.1",
        "127.0.0.1.",
        "::ffff:127.0.0.1",
        "[::ffff:7f00:1]",
    ] {
        let d = g
            .check_host(host, 4222, &nats)
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        assert_eq!(d.host, DestHost::Ip(ip("127.0.0.1")), "{host}");
    }
    for host in [
        "169.254.169.254",
        "2852039166",
        "0xa9fea9fe",
        "169.254.169.254.",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "fd00:ec2::254",
    ] {
        assert!(
            matches!(
                hreason(g.check_host(host, 4222, &nats)),
                DenialReason::ForbiddenAddress {
                    kind: ForbiddenKind::CloudMetadata,
                    ..
                }
            ),
            "{host}"
        );
    }
    for host in ["0", "0.0.0.0", "::"] {
        assert!(matches!(
            hreason(g.check_host(host, 4222, &nats)),
            DenialReason::ForbiddenAddress {
                kind: ForbiddenKind::Unspecified,
                ..
            }
        ));
    }
    for host in [
        "",
        "user@127.0.0.1",
        "127.0.0.1:4222",
        "broker/x",
        " 127.0.0.1",
        "a b",
        "broker?x",
        "broker#x",
        "a..b",
        "line\nbreak",
    ] {
        assert_eq!(
            hreason(g.check_host(host, 4222, &nats)),
            DenialReason::InvalidHost,
            "{host:?}"
        );
    }
    assert_eq!(
        hreason(g.check_host("127.0.0.1", 0, &nats)),
        DenialReason::InvalidPort
    );

    let (g, _) = guard_rules(
        NetworkMode::External,
        vec![trule(
            "Broker.Internal.",
            AddressClass::Private,
            vec![9093],
            &["kafka"],
        )],
    );
    for host in ["broker.internal", "BROKER.internal."] {
        let d = g.check_host(host, 9093, &Transport::kafka(true)).unwrap();
        assert_eq!(d.host, DestHost::Domain("broker.internal".into()));
    }
    assert!(
        g.check_host("evil-broker.internal", 9093, &Transport::kafka(true))
            .is_err()
    );
}

#[test]
fn cidr_rules_cover_ip_literal_connections() {
    let mut r = EgressRule {
        host: None,
        cidr: Some("10.20.0.0/16".into()),
        ports: vec![9093],
        class: AddressClass::Private,
        allow_plaintext: false,
        transports: vec!["kafka".into()],
    };
    r.allow_plaintext = false;
    let (g, _) = guard_rules(NetworkMode::LocalOnly, vec![r]);
    assert!(
        g.check_host("10.20.3.4", 9093, &Transport::kafka(true))
            .is_ok()
    );
    assert!(
        g.check_host("::ffff:10.20.3.4", 9093, &Transport::kafka(true))
            .is_ok()
    );
    assert!(
        g.check_host("10.21.0.1", 9093, &Transport::kafka(true))
            .is_err()
    );
    assert!(
        g.check_host("broker.internal", 9093, &Transport::kafka(true))
            .is_err()
    );
}

#[test]
fn local_only_and_plaintext() {
    let (g, _) = guard_rules(
        NetworkMode::LocalOnly,
        vec![trule(
            "broker.example.com",
            AddressClass::Public,
            vec![9093],
            &["kafka"],
        )],
    );
    let e = g
        .check_host("broker.example.com", 9093, &Transport::kafka(true))
        .unwrap_err();
    assert_eq!(
        e.reason,
        DenialReason::LocalOnlyForbidsPublic { address: None }
    );
    assert!(e.to_string().contains("runtime.network_mode"), "{e}");
    let (g, _) = guard_rules(
        NetworkMode::External,
        vec![trule(
            "broker.example.com",
            AddressClass::Public,
            vec![9093],
            &["kafka"],
        )],
    );
    assert!(
        g.check_host("broker.example.com", 9093, &Transport::kafka(true))
            .unwrap()
            .leaves_trust_boundary()
    );

    let (g, _) = guard_rules(
        NetworkMode::LocalOnly,
        vec![
            trule(
                "nats.internal",
                AddressClass::Private,
                vec![4222],
                &["nats"],
            ),
            trule("localhost", AddressClass::Loopback, vec![4222], &["nats"]),
        ],
    );
    let e = g
        .check_host("nats.internal", 4222, &Transport::nats(false))
        .unwrap_err();
    assert_eq!(
        e.reason,
        DenialReason::UnencryptedNotPermitted {
            transport: "nats".into()
        }
    );
    let msg = e.to_string();
    assert!(
        msg.contains("unencrypted nats") && msg.contains("allow_plaintext"),
        "{msg}"
    );
    assert!(
        g.check_host("nats.internal", 4222, &Transport::nats(true))
            .is_ok()
    );
    assert!(
        g.check_host("localhost", 4222, &Transport::nats(false))
            .is_ok()
    );
    let mut r = trule(
        "nats.internal",
        AddressClass::Private,
        vec![4222],
        &["nats"],
    );
    r.allow_plaintext = true;
    let (g, _) = guard_rules(NetworkMode::LocalOnly, vec![r]);
    assert!(
        g.check_host("nats.internal", 4222, &Transport::nats(false))
            .is_ok()
    );
}

#[tokio::test]
async fn resolved_addresses_are_checked_and_pinned() {
    let (g, dns) = guard_rules(
        NetworkMode::External,
        vec![trule(
            "broker.internal",
            AddressClass::Private,
            vec![9093],
            &["kafka"],
        )],
    );
    let kafka = Transport::kafka(true);
    dns.set(
        "broker.internal",
        vec![ip("10.1.2.3"), ip("::ffff:10.1.2.4")],
    );
    let a = g
        .authorize_host("broker.internal", 9093, &kafka)
        .await
        .unwrap();
    assert_eq!(
        a.addrs,
        vec![
            SocketAddr::new(ip("10.1.2.3"), 9093),
            SocketAddr::new(ip("10.1.2.4"), 9093)
        ]
    );
    let d = a.destination;
    for (answer, expect) in [
        (vec![ip("8.8.8.8")], "public"),
        (vec![ip("127.0.0.1")], "loopback"),
        (vec![ip("10.1.2.3"), ip("169.254.169.254")], "metadata"),
    ] {
        dns.set("broker.internal", answer);
        let e = g.resolve_host(&d).await.unwrap_err();
        assert!(e.to_string().contains(expect), "{e}");
        assert!(
            e.to_string()
                .starts_with("egress to kafka://broker.internal:9093 denied"),
            "{e}"
        );
        assert!(!e.reason.is_retryable());
    }
    dns.set("broker.internal", vec![]);
    assert!(g.resolve_host(&d).await.unwrap_err().reason.is_retryable());
    let before = dns.lookups("broker.internal");
    let _ = g.resolve_host(&d).await;
    assert_eq!(dns.lookups("broker.internal"), before + 1);
}

#[test]
fn rule_without_transports_serialises_like_the_old_type() {
    let docs = [
        serde_json::json!({"host": "workflows.internal", "class": "private", "allow_plaintext": true}),
        serde_json::json!({"cidr": "10.20.0.0/16", "ports": [443, 8443], "class": "private"}),
        serde_json::json!({"host": "hooks.example.com", "class": "public"}),
    ];
    for doc in docs {
        let old: EgressRuleConfig = serde_json::from_value(doc.clone()).unwrap();
        let new: EgressRule = serde_json::from_value(doc.clone()).unwrap();
        assert_eq!(new, EgressRule::from(old.clone()));
        assert_eq!(
            serde_json::to_string(&new).unwrap(),
            serde_json::to_string(&old).unwrap()
        );
    }
    let with = serde_json::json!({"host": "b.internal", "class": "private", "ports": [9093], "transports": ["kafka"]});
    assert!(serde_json::from_value::<EgressRuleConfig>(with.clone()).is_err());
    let new: EgressRule = serde_json::from_value(with.clone()).unwrap();
    let mut expected = with;
    expected["allow_plaintext"] = serde_json::json!(false);
    assert_eq!(serde_json::to_value(&new).unwrap(), expected);
}
