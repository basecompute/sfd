mod common;

use std::sync::Arc;
use std::time::Duration;

use common::api::{Api, Auth};
use common::receiver::Receiver;
use common::{TENANT, append, jsonl_source, records, wait_for, write_file};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sfd_daemon::{Daemon, DaemonOptions};

const SECRET: &[u8] = b"egress-api-test-signing-secret-0123456789";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn egress_rule_added_then_removed_through_the_api() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let receiver = Receiver::start(SECRET).await;
    let input = dir.path().join("events.jsonl");
    write_file(&input, "");
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:hook], destinations: [http://127.0.0.1:{rport}]}}]}}
delivery: {{idle_poll: 50ms, base_backoff: 500ms, max_backoff: 1s, call_timeout: 120s}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            rport = receiver.addr.port(),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let daemon = Daemon::start(&loaded, DaemonOptions::new(common::clock()))
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    append(&input, &records("real", 0..20));
    wait_for(Duration::from_secs(30), "the records processed", || async {
        (daemon.health().pipeline.metrics.events_processed >= 20).then_some(())
    })
    .await;

    let policy = api.get("/v1/egress", &admin).await;
    assert_eq!(policy.status, StatusCode::OK, "{}", policy.text);
    let policy = policy.json();
    common::loud(&format!("GET /v1/egress: {policy}"));
    let rev = policy["revision"].as_u64().unwrap();
    assert_eq!(policy["allow"], json!([]));

    let rule = json!({"host": "127.0.0.1", "ports": [receiver.addr.port()], "class": "loopback"});
    let body = |base: u64, allow: Value, dry: bool, confirm: bool| {
        json!({"base_revision": base, "network_mode": "local-only", "allow": allow,
               "dry_run": dry, "confirm_egress_widening": confirm, "comment": "test"})
    };
    let dry = api
        .put("/v1/egress", &admin, body(rev, json!([rule]), true, false))
        .await;
    assert_eq!(dry.status, StatusCode::OK, "{}", dry.text);
    let dry = dry.json();
    assert!(
        !dry["egress_widening"].as_array().unwrap().is_empty(),
        "{dry}"
    );
    assert_eq!(dry["report"]["valid"], true, "{dry}");
    let r = api
        .put("/v1/egress", &admin, body(rev, json!([rule]), false, false))
        .await;
    assert_eq!(
        r.status,
        StatusCode::CONFLICT,
        "unconfirmed widening: {}",
        r.text
    );
    let r = api
        .put(
            "/v1/egress",
            &admin,
            body(rev + 7, json!([rule]), true, true),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "stale base: {}", r.text);
    let public = json!({"host": "hooks.example.com", "ports": [443], "class": "public"});
    let r = api
        .put("/v1/egress", &admin, body(rev, json!([public]), true, true))
        .await;
    common::loud(&format!(
        "public rule under local-only: {} {}",
        r.status, r.text
    ));
    assert!(
        r.status == StatusCode::UNPROCESSABLE_ENTITY || r.json()["report"]["valid"] == false,
        "{}",
        r.text
    );
    let r = api
        .put("/v1/egress", &admin, body(rev, json!([rule]), false, true))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let rev = r.json()["applied"]["revision"].as_u64().unwrap();
    assert_eq!(r.json()["applied"]["activation"], "live", "{}", r.text);

    let r = api
        .post(
            "/v1/outputs",
            &admin,
            json!({"base_revision": rev, "definition": {
                "id": "hook", "type": "webhook", "endpoint": receiver.url(),
                "signing_secrets": ["secret://webhook-signing"], "min_severity": "high"},
                "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let rev = r.json()["applied"]["revision"].as_u64().unwrap();
    let synthetic = || async {
        let r = api
            .post("/v1/diagnostics/synthetic-finding", &admin, json!({}))
            .await;
        assert!(r.status.is_success(), "{} {}", r.status, r.text);
        r.json()["finding_id"].as_str().unwrap().to_owned()
    };
    let fid1 = synthetic().await;
    wait_for(Duration::from_secs(30), "the first delivery", || async {
        receiver
            .received()
            .into_iter()
            .find(|d| d.finding_id() == fid1)
    })
    .await;

    receiver.delay(Duration::from_secs(100));
    let before = receiver.requests();
    let fid2 = synthetic().await;
    wait_for(
        Duration::from_secs(30),
        "the second delivery in flight",
        || async { (receiver.requests() > before).then_some(()) },
    )
    .await;

    let dry = api
        .put("/v1/egress", &admin, body(rev, json!([]), true, false))
        .await;
    assert_eq!(dry.status, StatusCode::OK, "{}", dry.text);
    let dry = dry.json();
    common::loud(&format!("no_longer_allowed: {}", dry["no_longer_allowed"]));
    let blocked = dry["no_longer_allowed"].as_array().unwrap();
    let hook = blocked
        .iter()
        .find(|b| b["component"] == "output" && b["id"] == "hook")
        .unwrap_or_else(|| panic!("the output is listed: {dry}"));
    assert_eq!(hook["transport"], "http");
    assert!(
        hook["destination"]
            .as_str()
            .unwrap()
            .contains(&receiver.addr.port().to_string()),
        "{hook}"
    );
    assert!(!hook["reason"].as_str().unwrap().is_empty());
    assert!(dry["egress_widening"].as_array().unwrap().is_empty());
    let applied_at = std::time::Instant::now();
    let r = api
        .put("/v1/egress", &admin, body(rev, json!([]), false, false))
        .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "narrowing needs no confirmation: {}",
        r.text
    );
    assert_eq!(r.json()["applied"]["activation"], "live", "{}", r.text);

    // The in-flight delivery failed closed: never recorded, and with every later attempt it is
    // refused by egress (dead-lettered: a permanent denial).
    let path = format!("/v1/findings/{fid2}/deliveries");
    let d = wait_for(
        Duration::from_secs(60),
        "the delivery to fail closed",
        || async {
            let items = api.get(&path, &admin).await.json()["items"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            items.into_iter().find(|d| {
                d["output_id"] == "hook"
                    && d["state"] == "dead"
                    && d.to_string().contains("egress denied")
            })
        },
    )
    .await;
    common::loud(&format!(
        "in-flight delivery after the egress change ({:?} later): {d}",
        applied_at.elapsed()
    ));
    assert!(
        applied_at.elapsed() < Duration::from_secs(60),
        "cancelled, not left to finish on the old policy"
    );
    assert!(
        !receiver.received().iter().any(|x| x.finding_id() == fid2),
        "the receiver never accepted it"
    );
    receiver.delay(Duration::ZERO);

    let fid3 = synthetic().await;
    let path = format!("/v1/findings/{fid3}/deliveries");
    wait_for(
        Duration::from_secs(30),
        "the new delivery denied",
        || async {
            let items = api.get(&path, &admin).await.json()["items"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            items
                .into_iter()
                .find(|d| d["state"] == "dead" && d.to_string().contains("egress denied"))
        },
    )
    .await;
    assert!(!receiver.received().iter().any(|x| x.finding_id() == fid3));
    let health = api.get("/v1/health", &admin).await.json();
    let details = health["report"]["problem_details"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    common::loud(&format!("health problem_details: {}", json!(details)));
    let p = details
        .iter()
        .find(|p| p["kind"] == "output.not_approved")
        .unwrap_or_else(|| panic!("health reports the blocked output: {health}"));
    assert_eq!(p["subject"], "hook");
    assert_eq!(p["severity"], "critical");
    assert!(p["since"].is_string(), "{p}");
    let strings: Vec<&str> = health["report"]["problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let typed: Vec<&str> = details
        .iter()
        .map(|p| p["message"].as_str().unwrap())
        .collect();
    assert_eq!(strings, typed);

    let policy = api.get("/v1/egress", &admin).await.json();
    assert_eq!(policy["allow"], json!([]));
    daemon.stop().await.expect("clean stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_and_runtime_agree_for_every_kind_of_narrowing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
    std::fs::write(dir.path().join("secrets/webhook-signing"), SECRET).unwrap();
    let (ra, rb, rc) = (
        Receiver::start(SECRET).await,
        Receiver::start(SECRET).await,
        Receiver::start(SECRET).await,
    );
    let (pa, pb, pc) = (ra.addr.port(), rb.addr.port(), rc.addr.port());
    let input = dir.path().join("events.jsonl");
    write_file(&input, "");
    let output = |id: &str, url: String| {
        format!(
            "\n  - id: {id}\n    type: webhook\n    endpoint: {url}\n    signing_secrets: [secret://webhook-signing]\n    min_severity: high"
        )
    };
    let (zport, pport) = (18443u16, 18080u16);
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{source}
outputs:{a}{b}{c}
inference:
  providers:
    pz: {{type: superfluid, endpoint: "https://model-z.internal:{zport}/v1", trust_zone: local, enabled: true}}
    pp: {{type: superfluid, endpoint: "http://model-p.internal:{pport}/v1", trust_zone: private-datacentre, enabled: true}}
  roles:
    investigator: {{primary: {{provider: pz, model: small}}, requires: [generation, structured-output]}}
    deep: {{primary: {{provider: pp, model: small}}, requires: [generation, structured-output]}}
  policies: {{default: {{allowed_providers: [pz, pp], allow_external: false}}}}
investigations: {{enabled: false}}
egress:
  allow:
    - {{cidr: 127.0.0.0/8, ports: [{pa}, {pc}], class: loopback}}
    - {{host: hook-b.internal, ports: [{pb}], class: loopback}}
    - {{host: model-z.internal, ports: [{zport}], class: loopback}}
    - {{host: model-p.internal, ports: [{pport}], class: loopback}}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{{secret: secret://webhook-signing, consumers: [output:a, output:b, output:c], destinations: [http://127.0.0.1:{pa}, http://hook-b.internal:{pb}, http://127.0.0.1:{pc}]}}]}}
delivery: {{idle_poll: 50ms, base_backoff: 500ms, max_backoff: 1s}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            source = jsonl_source("events", &input),
            a = output("a", ra.url()),
            b = output("b", rb.url().replace("127.0.0.1", "hook-b.internal")),
            c = output("c", rc.url()),
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let mut options = DaemonOptions::new(common::clock());
    let resolver = Arc::new(sfd_connectors::egress::StaticResolver::new());
    resolver.set("hook-b.internal", vec!["127.0.0.1".parse().unwrap()]);
    resolver.set("model-z.internal", vec!["127.0.0.1".parse().unwrap()]);
    resolver.set("model-p.internal", vec!["127.0.0.1".parse().unwrap()]);
    options.egress_resolver = Some(resolver);
    for id in ["pz", "pp"] {
        let m = sfd_inference::mock::MockProvider::new(sfd_contracts::ProviderId::new(id).unwrap())
            .with_model(
                "small",
                [
                    sfd_inference::Capability::Generation,
                    sfd_inference::Capability::StructuredOutput,
                ],
                Some(32_000),
            );
        options.provider_overrides.push((
            id.to_owned(),
            Arc::new(m) as Arc<dyn sfd_inference::InferenceProvider>,
        ));
    }
    let daemon = Daemon::start(&loaded, options)
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    assert!(
        !daemon
            .health()
            .problem_details
            .iter()
            .any(|p| p.kind == "inference.provider"),
        "both providers are allowed at start: {:?}",
        daemon.health().problems
    );
    append(&input, &records("real", 0..20));
    wait_for(Duration::from_secs(30), "the records processed", || async {
        (daemon.health().pipeline.metrics.events_processed >= 20).then_some(())
    })
    .await;
    let receivers = [("a", &ra), ("b", &rb), ("c", &rc)];

    // (`allow_plaintext` so that it is the resolved address's class that decides.)
    let b_rule = |class: &str| {
        json!({"host": "hook-b.internal", "ports": [pb], "class": class,
               "allow_plaintext": class != "loopback"})
    };
    let z_rule = |class: &str| {
        json!({"host": "model-z.internal", "ports": [zport], "class": class,
               "allow_plaintext": class != "loopback"})
    };
    let p_rule = |class: &str| {
        json!({"host": "model-p.internal", "ports": [pport], "class": class,
               "allow_plaintext": class != "loopback"})
    };
    let with_models = |mut rules: Value, z: &str, p: &str| {
        let a = rules.as_array_mut().unwrap();
        a.push(z_rule(z));
        a.push(p_rule(p));
        rules
    };
    // (name, allow, outputs listed, providers listed with a word of their reason)
    #[allow(clippy::type_complexity)]
    let scenarios: Vec<(&str, Value, Vec<&str>, Vec<(&str, &str)>)> = vec![
        (
            "by port",
            with_models(
                json!([{"host": "127.0.0.1", "ports": [pa], "class": "loopback"}, b_rule("loopback")]),
                "loopback",
                "loopback",
            ),
            vec!["c"],
            vec![],
        ),
        (
            "by transport",
            with_models(
                json!([
                    {"host": "127.0.0.1", "ports": [pa], "class": "loopback"},
                    {"host": "127.0.0.1", "ports": [pc], "class": "loopback", "transports": ["kafka"]},
                    b_rule("loopback")
                ]),
                "loopback",
                "loopback",
            ),
            vec!["c"],
            vec![],
        ),
        (
            "by address class",
            with_models(
                json!([
                    {"cidr": "127.0.0.0/8", "ports": [pa, pc], "class": "loopback"},
                    b_rule("private")
                ]),
                "loopback",
                "loopback",
            ),
            vec!["b"],
            vec![],
        ),
        (
            "by CIDR",
            with_models(
                json!([
                    {"cidr": "127.0.0.2/31", "ports": [pa, pc], "class": "loopback"},
                    {"host": "127.0.0.1", "ports": [pa], "class": "loopback"},
                    b_rule("loopback")
                ]),
                "loopback",
                "loopback",
            ),
            vec!["c"],
            vec![],
        ),
        (
            "provider trust-zone mismatch",
            with_models(
                json!([
                    {"cidr": "127.0.0.0/8", "ports": [pa, pc], "class": "loopback"},
                    b_rule("loopback")
                ]),
                "private",
                "loopback",
            ),
            vec![],
            vec![("pz", "trust_zone")],
        ),
        (
            "provider plaintext",
            with_models(
                json!([
                    {"cidr": "127.0.0.0/8", "ports": [pa, pc], "class": "loopback"},
                    b_rule("loopback")
                ]),
                "loopback",
                "private",
            ),
            vec![],
            vec![("pp", "https")],
        ),
        (
            "restored",
            with_models(
                json!([
                    {"cidr": "127.0.0.0/8", "ports": [pa, pc], "class": "loopback"},
                    b_rule("loopback")
                ]),
                "loopback",
                "loopback",
            ),
            vec![],
            vec![],
        ),
    ];
    for (name, allow, expected, providers) in scenarios {
        let rev = api.get("/v1/egress", &admin).await.json()["revision"]
            .as_u64()
            .unwrap();
        let body = |dry: bool| {
            json!({"base_revision": rev, "network_mode": "local-only", "allow": allow,
                   "dry_run": dry, "confirm_egress_widening": true})
        };
        let dry = api.put("/v1/egress", &admin, body(true)).await;
        assert_eq!(dry.status, StatusCode::OK, "{name}: {}", dry.text);
        let dry = dry.json();
        assert_eq!(dry["report"]["valid"], true, "{name}: {dry}");
        let mut listed: Vec<String> = dry["no_longer_allowed"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["component"] == "output")
            .map(|b| b["id"].as_str().unwrap().to_owned())
            .collect();
        listed.sort();
        common::loud(&format!(
            "{name}: no_longer_allowed outputs {listed:?} ({})",
            dry["no_longer_allowed"]
        ));
        assert_eq!(listed, expected, "{name}: the dry run");
        let listed_providers: Vec<(String, String)> = dry["no_longer_allowed"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["component"] == "inference_provider")
            .map(|b| {
                (
                    b["id"].as_str().unwrap().to_owned(),
                    b["reason"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect();
        assert_eq!(
            listed_providers.len(),
            providers.len(),
            "{name}: providers in the dry run: {listed_providers:?}"
        );
        for ((id, reason), (want_id, word)) in listed_providers.iter().zip(&providers) {
            assert_eq!(id, want_id, "{name}");
            assert!(reason.contains(word), "{name}: {id}: {reason}");
        }
        let r = api.put("/v1/egress", &admin, body(false)).await;
        assert_eq!(r.status, StatusCode::OK, "{name}: {}", r.text);
        let want: Vec<String> = providers.iter().map(|(p, _)| (*p).to_owned()).collect();
        wait_for(
            Duration::from_secs(30),
            "health to report the refused providers",
            || async {
                let mut refused: Vec<String> = daemon
                    .health()
                    .problem_details
                    .iter()
                    .filter(|p| {
                        p.kind == "inference.provider"
                            && p.severity == sfd_daemon::health::ProblemSeverity::Critical
                    })
                    .filter_map(|p| p.subject.clone())
                    .collect();
                refused.sort();
                (refused == want).then_some(())
            },
        )
        .await;

        wait_for(
            Duration::from_secs(30),
            "health to report the blocked outputs",
            || async {
                let mut blocked: Vec<String> = daemon
                    .health()
                    .problem_details
                    .iter()
                    .filter(|p| p.kind == "output.not_approved")
                    .filter_map(|p| p.subject.clone())
                    .collect();
                blocked.sort();
                (blocked == listed).then_some(())
            },
        )
        .await;

        let r = loop {
            let r = api
                .post("/v1/diagnostics/synthetic-finding", &admin, json!({}))
                .await;
            if r.status != StatusCode::TOO_MANY_REQUESTS {
                break r;
            }
            let wait = r.json()["retry_after_seconds"].as_u64().unwrap_or(5);
            tokio::time::sleep(Duration::from_secs(wait)).await;
        };
        assert!(r.status.is_success(), "{name}: {}", r.text);
        let fid = r.json()["finding_id"].as_str().unwrap().to_owned();
        for (id, rx) in receivers {
            if listed.iter().any(|l| l == id) {
                let path = format!("/v1/findings/{fid}/deliveries");
                wait_for(Duration::from_secs(30), "the delivery denied", || async {
                    let items = api.get(&path, &admin).await.json()["items"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    items.into_iter().find(|d| {
                        d["output_id"] == id
                            && d["state"] == "dead"
                            && d.to_string().contains("egress denied")
                    })
                })
                .await;
                assert!(
                    !rx.received().iter().any(|d| d.finding_id() == fid),
                    "{name}: {id} must not receive"
                );
            } else {
                wait_for(Duration::from_secs(30), "the delivery received", || async {
                    rx.received().into_iter().find(|d| d.finding_id() == fid)
                })
                .await;
            }
        }
        common::loud(&format!("{name}: runtime agrees with the dry run"));
    }
    daemon.stop().await.expect("clean stop");
}

#[test]
fn a_file_with_a_refused_provider_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("sfd.yaml");
    write_file(
        &p,
        &format!(
            r#"
runtime: {{tenant: {TENANT}}}
state: {{provider: sqlite, path: ./data/state.db}}
stream: {{provider: in-process}}
egress: {{allow: [{{host: 127.0.0.1, ports: [9], class: loopback}}]}}
inference:
  providers:
    local: {{type: superfluid, endpoint: "http://127.0.0.1:8453", trust_zone: local, enabled: true}}
  roles:
    investigator: {{primary: {{provider: local, model: small}}, requires: [generation, structured-output]}}
"#
        ),
    );
    let e = match sfd_daemon::config::load(&p) {
        Ok(_) => panic!("a refused provider in the file must be an error"),
        Err(e) => e.to_string(),
    };
    assert!(
        e.contains("inference.providers.local.endpoint")
            && e.contains("refused by the egress policy"),
        "{e}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollback_that_rewidens_needs_confirmation_and_is_audited() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("sfd.yaml");
    write_file(
        &cfg_path,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 5s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
web:
  enabled: true
  listen: "127.0.0.1:0"
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg_path).unwrap();
    let mut options = DaemonOptions::new(common::clock());
    let resolver = Arc::new(sfd_connectors::egress::StaticResolver::new());
    resolver.set("hooks.example.com", vec!["1.2.3.4".parse().unwrap()]);
    options.egress_resolver = Some(resolver);
    let daemon = Daemon::start(&loaded, options)
        .await
        .expect("daemon starts");
    let api = Api::for_daemon(&daemon);
    let (_, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.expect("setup"));
    let rev = |api: Api, admin: Auth| async move {
        api.get("/v1/egress", &admin).await.json()["revision"]
            .as_u64()
            .unwrap()
    };
    let put = |base: u64, mode: &str, allow: Value| {
        json!({"base_revision": base, "network_mode": mode, "allow": allow,
               "dry_run": false, "confirm_egress_widening": true})
    };
    let wide = json!([{"host": "hooks.example.com", "ports": [443], "class": "public"}]);
    let r1 = rev(api.clone(), admin.clone()).await;
    let r = api
        .put("/v1/egress", &admin, put(r1, "external", wide))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let wide_rev = r.json()["applied"]["revision"].as_u64().unwrap();
    let r = api
        .put("/v1/egress", &admin, put(wide_rev, "local-only", json!([])))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let narrow_rev = r.json()["applied"]["revision"].as_u64().unwrap();
    let path = format!("/v1/config/revisions/{wide_rev}/rollback");
    let r = api
        .post(&path, &admin, json!({"base_revision": narrow_rev}))
        .await;
    common::loud(&format!(
        "rollback without confirmation: {} {}",
        r.status, r.text
    ));
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(
        api.get("/v1/egress", &admin).await.json()["network_mode"],
        "local-only"
    );
    let r = api
        .post(
            &path,
            &admin,
            json!({"base_revision": narrow_rev, "confirm_egress_widening": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        api.get("/v1/egress", &admin).await.json()["network_mode"],
        "external"
    );
    let audit = api.get("/v1/audit?limit=200", &admin).await.json();
    let widened: Vec<&Value> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["action"] == "config.egress_widened")
        .collect();
    common::loud(&format!("egress_widened audit records: {}", widened.len()));
    assert!(
        widened.len() >= 2,
        "the PUT and the rollback are both audited: {audit}"
    );
    daemon.stop().await.expect("clean stop");
}
