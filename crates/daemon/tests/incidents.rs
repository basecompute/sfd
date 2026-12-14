//! The `incidents` and `investigations.swarm` settings in the daemon, and `sfd incidents`.

mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::*;

fn sfd(args: &[&str], config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sfd"))
        .args(args)
        .arg("--config")
        .arg(config)
        .env("SFD_LOG", "error")
        .env("USER", "tester")
        .output()
        .expect("run sfd")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn base(extra: &str) -> String {
    format!(
        "runtime: {{tenant: {TENANT}}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream: {{provider: in-process}}\n{extra}"
    )
}

const INFERENCE: &str = r#"
inference:
  providers:
    local: {type: superfluid, endpoint: "http://127.0.0.1:8453", trust_zone: local, enabled: true}
  roles:
    classifier: {primary: {provider: local, model: small}, requires: [generation, structured-output]}
  policies:
    default: {allowed_providers: [local], allow_external: false}
  escalation:
    enabled: true
    initial_role: classifier
    stages: [{id: deep-local, routes: [{provider: local, model: reasoning}]}]
egress:
  allow: [{host: 127.0.0.1, ports: [8453], class: loopback}]
"#;

#[test]
fn settings_are_validated_and_described() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    let table: Vec<(String, Option<&str>)> = vec![
        ("incidents: {window: 12h, max_members: 16}\n".into(), None),
        (
            "incidents: {window: 10s}\n".into(),
            Some("incidents.window"),
        ),
        (
            "incidents: {max_members: 1}\n".into(),
            Some("incidents.max_members"),
        ),
        (
            "incidents: {max_members: 500}\n".into(),
            Some("incidents.max_members"),
        ),
        ("incidents: {merge: true}\n".into(), Some("merge")),
        (
            format!("{INFERENCE}investigations: {{swarm: {{max_specialists: 9}}}}\n"),
            Some("swarm.max_specialists"),
        ),
        (
            format!("{INFERENCE}investigations: {{swarm: {{lead_reserve_percent: 90}}}}\n"),
            Some("swarm.lead_reserve_percent"),
        ),
        (
            format!("{INFERENCE}investigations: {{swarm: {{roles: [network, wizard]}}}}\n"),
            Some("swarm.roles"),
        ),
        (
            format!("{INFERENCE}investigations: {{swarm: {{specialist_rounds: 3}}}}\n"),
            Some("swarm.specialist_rounds"),
        ),
    ];
    for (extra, want) in table {
        write_file(&cfg, &base(&extra));
        let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
        match want {
            Some(w) => {
                assert_eq!(out.status.code(), Some(3), "{extra}: {}", text(&out.stdout));
                assert!(
                    text(&out.stderr).contains(w),
                    "{extra}: {}",
                    text(&out.stderr)
                );
            }
            None => assert_eq!(out.status.code(), Some(0), "{extra}: {}", text(&out.stderr)),
        }
    }
    write_file(&cfg, &base(INFERENCE));
    let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    for want in [
        "swarm investigations: on for escalated stages (the host picks up to 4 specialists from network, identity_endpoint, cloud, ai_operations, threat_intel, historian",
        "a lead decides from at least 2 valid reports",
        "25% set aside for the lead",
        "incidents: open findings that share an entity or an indicator within 24h are linked (at most 32 per incident)",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in:\n{stdout}");
    }
    write_file(
        &cfg,
        &base(&format!(
            "{INFERENCE}investigations: {{swarm: {{enabled: false}}}}\nincidents: {{enabled: false}}\n"
        )),
    );
    let stdout = text(&sfd(&["config", "check", "--file", "--offline"], &cfg).stdout);
    assert!(stdout.contains("swarm investigations: off"), "{stdout}");
    assert!(stdout.contains("incidents: linking off"), "{stdout}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_applies_the_settings_and_the_cli_lists_incidents() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(&cfg, &base("incidents: {window: 2h, max_members: 3}\n"));
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = sfd_daemon::Daemon::start(&loaded, sfd_daemon::DaemonOptions::new(clock()))
        .await
        .unwrap();
    d.stop().await.unwrap();

    let store = sfd_state::Store::open(dir.path().join("data/state.db"), clock())
        .await
        .unwrap();
    let t = tenant();
    {
        let mut conn = store.read().await.unwrap();
        assert_eq!(
            sfd_state::Incidents::settings(&mut conn, &t).await.unwrap(),
            sfd_state::IncidentSettings {
                enabled: true,
                window_seconds: 7200,
                max_members: 3,
            }
        );
    }
    let mut tx = store.begin_write().await.unwrap();
    for (id, pack, minute) in [
        ("fnd_cli_a", "network-security", 0),
        ("fnd_cli_b", "identity", 30),
    ] {
        let f: sfd_contracts::Finding = serde_json::from_value(serde_json::json!({
            "schema_version": "1.0", "finding_id": id, "revision": 1, "tenant_id": TENANT,
            "pack_id": pack, "type": "security.suspected_data_exfiltration",
            "title": "t", "summary": "s", "severity": "high",
            "confidence": {"level": "medium", "calibrated": false}, "status": "open",
            "entities": [{"type": "host", "id": "db-01"}],
            "first_observed_at": format!("2026-12-01T00:{minute:02}:00Z"),
            "last_observed_at": format!("2026-12-01T00:{:02}:00Z", minute + 5),
            "evidence_refs": [], "analysis_state": "not_requested",
            "dedupe_key": format!("cli|{id}"), "classification": "internal",
            "created_at": "2026-12-01T00:40:00Z"
        }))
        .unwrap();
        sfd_state::Findings::create(&mut tx, &t, &f).await.unwrap();
        sfd_state::Incidents::on_finding_write(&mut tx, &t, &f)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    store.close().await;

    let ok = |args: &[&str]| -> String {
        let out = sfd(args, &cfg);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            text(&out.stderr)
        );
        text(&out.stdout)
    };
    let listed = ok(&["incidents", "list"]);
    assert!(
        listed.contains("inc_cli_a\thigh\t2\tidentity,network-security\tinternal"),
        "{listed}"
    );
    for id in ["inc_cli_a", "fnd_cli_b"] {
        let shown = ok(&["incidents", "show", id]);
        assert!(
            shown.contains("incident inc_cli_a: severity high classification internal members 2"),
            "{shown}"
        );
        assert!(shown.contains("fnd_cli_a\tnetwork-security"), "{shown}");
        assert!(
            shown.contains("shared_entity\thost:db-01\tfnd_cli_a"),
            "{shown}"
        );
    }
    assert_eq!(
        sfd(&["incidents", "show", "inc_nope"], &cfg).status.code(),
        Some(5)
    );
}
