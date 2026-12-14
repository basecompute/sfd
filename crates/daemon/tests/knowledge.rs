//! The `knowledge` section in the daemon: validation, `config check`, and the `sfd knowledge`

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

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../knowledge/tests/fixtures")
        .join(name)
        .display()
        .to_string()
}

fn base(extra: &str) -> String {
    format!(
        "runtime: {{tenant: {TENANT}}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream: {{provider: in-process}}\n{extra}"
    )
}

const LOCAL: &str = r#"
knowledge:
  sources:
    - {id: kev, kind: cisa_kev}
    - {id: attack, kind: mitre_attack}
    - {id: assets, kind: asset_inventory}
    - {id: facts, kind: environment_facts}
    - {id: runbooks, kind: runbooks}
"#;

#[test]
fn validation_confines_paths_and_applies_the_egress_policy() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    // Table: knowledge section, egress section -> the error config check must name.
    let live = r#"
knowledge:
  sources:
    - id: rep
      kind: http_lookup
      enabled: true
      mode: live
      lookup: {url_template: "https://rep.example.org/v1/{kind}/{indicator}"}
"#;
    for (name, knowledge, rest, want) in [
        (
            "live host not allowlisted",
            live,
            "",
            Some("knowledge.sources[rep] (live_lookup): refused by the egress policy"),
        ),
        (
            "download not allowlisted",
            "knowledge:\n  sources:\n    - {id: kev, kind: cisa_kev, url: \"https://feeds.example.org/kev.json\"}\n",
            "",
            Some("knowledge.sources[kev] (download): refused by the egress policy"),
        ),
        (
            "path outside the deployment",
            "knowledge:\n  sources:\n    - {id: kev, kind: cisa_kev, path: /etc/passwd}\n",
            "",
            Some("outside the deployment directory"),
        ),
        (
            "static error",
            "knowledge:\n  sources:\n    - {id: kev, kind: cisa_kev, mode: live}\n",
            "",
            Some("needs a lookup section"),
        ),
        (
            "unknown key",
            "knowledge:\n  sources:\n    - {id: kev, kind: cisa_kev, modee: live}\n",
            "",
            Some("modee"),
        ),
        ("live host allowlisted", live, "runtime_placeholder", None),
        ("local only", LOCAL, "", None),
    ] {
        let doc = if rest == "runtime_placeholder" {
            format!(
                "runtime: {{tenant: {TENANT}, network_mode: external}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream: {{provider: in-process}}\negress:\n  allow:\n    - {{host: rep.example.org, ports: [443], class: public}}\n{knowledge}"
            )
        } else {
            base(knowledge)
        };
        write_file(&cfg, &doc);
        let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
        match want {
            Some(w) => {
                assert_eq!(out.status.code(), Some(3), "{name}: {}", text(&out.stdout));
                assert!(
                    text(&out.stderr).contains(w),
                    "{name}: {}",
                    text(&out.stderr)
                );
            }
            None => assert_eq!(out.status.code(), Some(0), "{name}: {}", text(&out.stderr)),
        }
    }
    let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
    let _ = out;
    write_file(
        &cfg,
        &format!(
            "runtime: {{tenant: {TENANT}, network_mode: external}}\nstate: {{provider: sqlite, path: ./data/state.db}}\nstream: {{provider: in-process}}\negress:\n  allow:\n    - {{host: rep.example.org, ports: [443], class: public}}\n{live}    - {{id: kev, kind: cisa_kev}}\n"
        ),
    );
    let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    for want in [
        "knowledge: 2 source(s); case memory on",
        "- rep (http_lookup): enabled, mode live",
        "leaves the machine (live_lookup): to https://rep.example.org:443",
        "the indicator being looked up (sha256, sha1, md5, ip, domain, url) and its kind",
        "never finding text, other entities, the investigation or the tenant",
        "ceiling: indicators from data above `public` are withheld",
        "- kev (cisa_kev): enabled, mode local",
        "leaves the machine: nothing",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in:\n{stdout}");
    }
    write_file(&cfg, &base(""));
    let out = sfd(&["config", "check", "--file", "--offline"], &cfg);
    assert!(
        text(&out.stdout).contains("knowledge: not configured"),
        "{}",
        text(&out.stdout)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn knowledge_and_cases_commands_work_on_the_state_database() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("sfd.yaml");
    write_file(&cfg, &base(LOCAL));
    let loaded = sfd_daemon::config::load(&cfg).unwrap();
    let d = sfd_daemon::Daemon::start(&loaded, sfd_daemon::DaemonOptions::new(clock()))
        .await
        .unwrap();
    d.stop().await.unwrap();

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
    let kev = fixture("known_exploited_vulnerabilities-excerpt.json");
    assert!(ok(&["knowledge", "import", "kev", &kev]).contains("kev: loaded (3 record(s)"));
    assert!(ok(&["knowledge", "import", "kev", &kev]).contains("kev: unchanged"));
    ok(&[
        "knowledge",
        "import",
        "attack",
        &fixture("enterprise-attack-excerpt.json"),
    ]);
    ok(&["knowledge", "import", "assets", &fixture("assets.csv")]);
    assert!(ok(&["knowledge", "import", "runbooks", &fixture("runbooks")]).contains("2 record(s)"));
    assert!(
        ok(&["knowledge", "import", "facts", &fixture("facts.yaml")]).contains("facts_imported")
    );
    let out = sfd(
        &["knowledge", "import", "kev", &fixture("assets.csv")],
        &cfg,
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("source kev"),
        "{}",
        text(&out.stderr)
    );
    let out = sfd(&["knowledge", "import", "nope", &kev], &cfg);
    assert_eq!(out.status.code(), Some(1));

    let status = ok(&["knowledge", "status"]);
    let kev_line = status.lines().find(|l| l.starts_with("kev\t")).unwrap();
    assert!(
        kev_line.contains("cisa_kev\ttrue\tlocal\tpublic\t3\t"),
        "{kev_line}"
    );
    let list = ok(&["knowledge", "list"]);
    assert!(
        list.contains("- kev (cisa_kev): enabled, mode local; 3 record(s) loaded"),
        "{list}"
    );
    assert!(list.contains("leaves the machine: nothing"));

    let hit = ok(&["knowledge", "lookup", "cve-2024-3400"]);
    assert!(hit.contains("indicator: CVE-2024-3400 (cve)"), "{hit}");
    assert!(
        hit.contains("kev (cisa_kev): hit; answered from local; trust external_dataset"),
        "{hit}"
    );
    assert!(hit.contains("Palo Alto Networks"));
    assert!(ok(&["knowledge", "lookup", "CVE-1999-0001"]).contains("kev (cisa_kev): miss"));
    assert!(
        ok(&["knowledge", "lookup", "T1048"]).contains("Exfiltration Over Alternative Protocol")
    );
    assert!(
        ok(&["knowledge", "refresh"]).is_empty(),
        "no path or url configured: nothing to refresh"
    );

    let added = ok(&[
        "knowledge",
        "facts",
        "add",
        "host:db-01",
        "Primary billing database.",
        "--expires-in",
        "30d",
    ]);
    let id = added.split_whitespace().next().unwrap().to_owned();
    assert!(id.starts_with("fct_"));
    ok(&[
        "knowledge",
        "facts",
        "add",
        "host:web-",
        "Web tier.",
        "--prefix",
        "--classification",
        "confidential",
    ]);
    let listed = ok(&["knowledge", "facts", "list"]);
    assert!(
        listed.contains("host:db-01\tinternal\tcli:tester"),
        "{listed}"
    );
    assert!(listed.contains("host:web-*\tconfidential"), "{listed}");
    assert!(
        listed.contains("Nightly backup server"),
        "the imported facts: {listed}"
    );
    let out = sfd(&["knowledge", "facts", "add", "nocolon", "x"], &cfg);
    assert_eq!(out.status.code(), Some(3));
    let out = sfd(
        &["knowledge", "facts", "add", "host:w-", "x", "--prefix"],
        &cfg,
    );
    assert_eq!(out.status.code(), Some(3), "a 2-character prefix");
    assert!(String::from_utf8_lossy(&out.stderr).contains("at least 3 characters"));
    let store = sfd_daemon::state_care::open_store(&loaded.config, clock())
        .await
        .unwrap();
    let t = loaded.config.tenant().unwrap();
    let mut proposals = Vec::new();
    {
        let mut tx = store.begin_write().await.unwrap();
        for text in ["Looks like a backup host.", "Probably a test box."] {
            let f = sfd_state::EnvironmentFacts::insert(
                &mut tx,
                &t,
                &sfd_state::NewEnvironmentFact {
                    status: sfd_state::FactStatus::Proposed,
                    scope: sfd_state::FactScope::prefix("host", "bk-"),
                    statement: text.into(),
                    author: "model-stage".into(),
                    classification: sfd_contracts::Classification::Internal,
                    expires_at: None,
                    provenance: Some(sfd_state::FactProvenance {
                        investigation_id: "inv_1".into(),
                        stage: "triage".into(),
                        model: Some("local/small".into()),
                        finding_id: None,
                    }),
                },
                100,
            )
            .await
            .unwrap();
            proposals.push(f.fact_id);
        }
        let f: sfd_contracts::Finding = serde_json::from_value(serde_json::json!({
            "schema_version": "1.0", "finding_id": "fnd_cli_case", "revision": 1, "tenant_id": TENANT,
            "pack_id": "network-security", "type": "security.suspected_data_exfiltration",
            "title": "t", "summary": "s", "severity": "high",
            "confidence": {"level": "medium", "calibrated": false}, "status": "open",
            "entities": [{"type": "host", "id": "backup-01"}],
            "first_observed_at": "2026-12-01T00:00:00Z", "last_observed_at": "2026-12-01T00:10:00Z",
            "evidence_refs": [], "analysis_state": "not_requested", "dedupe_key": "cli|case",
            "classification": "internal", "created_at": "2026-12-01T00:10:00Z"
        }))
        .unwrap();
        sfd_state::Findings::create(&mut tx, &t, &f).await.unwrap();
        sfd_state::FindingFeedback::record(
            &mut tx,
            &t,
            &sfd_state::NewFeedback {
                finding_id: f.finding_id.clone(),
                revision: 1,
                verdict: sfd_state::Verdict::TruePositive,
                note: None,
                actor: "user:usr_1".into(),
                detector_ids: vec![],
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    store.close().await;
    let proposed = ok(&["knowledge", "facts", "list", "--status", "proposed"]);
    assert!(proposed.contains("inv_1 triage local/small"), "{proposed}");
    assert!(ok(&["knowledge", "facts", "confirm", &proposals[0]]).contains("confirmed"));
    assert!(ok(&["knowledge", "facts", "reject", &proposals[1]]).contains("rejected"));
    let out = sfd(&["knowledge", "facts", "confirm", &proposals[1]], &cfg);
    assert_eq!(out.status.code(), Some(5));
    assert!(text(&out.stderr).contains("already rejected"));
    assert_eq!(
        sfd(&["knowledge", "facts", "reject", "fct_missing"], &cfg)
            .status
            .code(),
        Some(5)
    );
    assert!(ok(&["knowledge", "facts", "remove", &id]).contains("removed"));
    assert_eq!(
        sfd(&["knowledge", "facts", "remove", &id], &cfg)
            .status
            .code(),
        Some(5)
    );
    assert!(
        ok(&["knowledge", "facts", "list", "--status", "proposed"])
            .lines()
            .count()
            == 1
    );

    let cases = ok(&["cases", "list"]);
    assert!(cases.contains("case_cli_case\tfnd_cli_case"), "{cases}");
    assert!(cases.contains("operator_verdict\ttrue_positive"), "{cases}");
    let shown = ok(&["cases", "show", "fnd_cli_case"]);
    assert!(
        shown.contains("operator verdict: true_positive by user:usr_1"),
        "{shown}"
    );
    assert!(shown.contains("entities: host:backup-01"));
    assert_eq!(
        sfd(&["cases", "show", "case_nope"], &cfg).status.code(),
        Some(5)
    );
}
