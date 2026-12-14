mod support;

use std::collections::BTreeSet;
use std::path::Path;

use sfd_packs::{
    CrossPackGrants, DeploymentPolicy, EvalOptions, LoadedPack, PackSet, run_fixture,
    run_fixtures_in,
};

fn volume_echo_reader() -> tempfile::TempDir {
    renamed_copy("compute-infrastructure", "compute-reader", |root| {
        std::fs::write(
            root.join("correlations/volume-echo.yaml"),
            "id: volume-echo\nversion: \"1\"\ndescription: Echo of the network pack's volume anomalies (cross-pack read).\noutput_signal: compute-reader.volume-echo\nsubject:\n  entity_type: host\npattern:\n  type: co_occurrence\n  within: 1h\n  min_matches: 1\n  slots:\n    - name: volume\n      signals: [network-security.outbound-volume]\nscore:\n  base: 0.5\nseverity:\n  base: low\n",
        )
        .unwrap();
        let m = root.join("manifest.yaml");
        let t = std::fs::read_to_string(&m).unwrap();
        let t = t
            .replace(
                "correlations: [host-degradation]",
                "correlations: [host-degradation, volume-echo]",
            )
            .replacen(
                "capabilities:",
                "external_signals: [network-security.outbound-volume]\ncapabilities:",
                1,
            )
            .replacen(
                "entities:\n",
                "entities:\n  - type: host\n    description: A host (the network pack's).\n",
                1,
            );
        std::fs::write(&m, t).unwrap();
        let p = root.join("policies/compute-findings.yaml");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(
            &p,
            t.trim_end().to_string()
                + "\n  - id: volume-echo\n    match:\n      signal_types: [compute-reader.volume-echo]\n    record_only: true\n",
        )
        .unwrap();
    })
}

#[tokio::test]
async fn a_granted_cross_pack_read_works_through_the_stage_and_an_ungranted_one_yields_nothing() {
    let dir = volume_echo_reader();
    let reader = LoadedPack::load(dir.path().join("compute-reader")).unwrap();
    let mut set = PackSet::new();
    set.insert(must_load("network-security")).unwrap();
    set.insert(reader).unwrap();
    let enabled: BTreeSet<_> = set.ids().into_iter().collect();
    let mut grants = CrossPackGrants::default();
    grants.reads.insert(
        "compute-reader".parse().unwrap(),
        ["network-security.outbound-volume".parse().unwrap()]
            .into_iter()
            .collect(),
    );
    let deployment = DeploymentPolicy::permissive(["webhook".parse().unwrap()]);
    let run = |withhold: bool| {
        let opts = EvalOptions {
            cross_pack_grants: grants.clone(),
            withhold_grants_from_stage: withhold,
            ..EvalOptions::default()
        };
        let (set, enabled, deployment) = (&set, &enabled, &deployment);
        async move {
            run_fixtures_in(
                set,
                enabled,
                deployment,
                &[("network-security", "exfil-burst")],
                &opts,
            )
            .await
            .unwrap()
        }
    };
    let granted = run(false).await;
    let echoes = granted
        .observations_by_signal
        .get("compute-reader.volume-echo")
        .copied()
        .unwrap_or(0);
    assert!(echoes > 0, "{:?}", granted.observations_by_signal);
    assert_eq!(granted.foreign_observations_dropped, 0);
    let withheld = run(true).await;
    assert_eq!(
        withheld
            .observations_by_signal
            .get("compute-reader.volume-echo")
            .copied()
            .unwrap_or(0),
        0
    );
    assert!(withheld.foreign_observations_dropped > 0);
    let net = |r: &sfd_packs::FixtureRun| {
        r.findings
            .iter()
            .filter(|f| f.pack_id == "network-security")
            .map(|f| (f.finding_id.clone(), f.revision))
            .collect::<Vec<_>>()
    };
    assert_eq!(net(&granted), net(&withheld));
    println!(
        "[cross-pack] granted: {echoes} composite(s), 0 dropped; withheld: 0 composites, {} foreign observation(s) dropped",
        withheld.foreign_observations_dropped
    );
}
use support::*;

fn renamed_copy(from: &str, to: &str, edit: impl FnOnce(&Path)) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(to);
    copy_tree(&pack_dir(from), &root);
    fn walk(p: &Path, from: &str, to: &str) {
        for e in std::fs::read_dir(p).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                walk(&path, from, to);
            } else if let Ok(t) = std::fs::read_to_string(&path) {
                std::fs::write(&path, t.replace(from, to)).unwrap();
            }
        }
    }
    walk(&root, from, to);
    edit(&root);
    dir
}

fn prepend_rule(root: &Path, policy: &str, rule: &str) {
    let p = root.join("policies").join(policy);
    let t = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, t.replacen("rules:\n", &format!("rules:\n{rule}"), 1)).unwrap();
}

async fn network_findings(other: Option<&LoadedPack>, fixture: &str) -> Vec<serde_json::Value> {
    let net = must_load("network-security");
    let run = match other {
        None => run_fixture(&net, fixture, &EvalOptions::default())
            .await
            .unwrap(),
        Some(o) => {
            let mut set = PackSet::new();
            set.insert(net.clone()).unwrap();
            set.insert(o.clone()).unwrap();
            let enabled: BTreeSet<_> = set.ids().into_iter().collect();
            run_fixtures_in(
                &set,
                &enabled,
                &DeploymentPolicy::permissive(["webhook".parse().unwrap()]),
                &[("network-security", fixture)],
                &EvalOptions::default(),
            )
            .await
            .unwrap()
        }
    };
    let mut out: Vec<serde_json::Value> = run
        .finding_documents
        .iter()
        .filter(|f| f.pack_id.as_str() == "network-security")
        .map(|f| {
            let mut v = serde_json::to_value(f).unwrap();
            let m = v.as_object_mut().unwrap();
            for k in ["created_at", "updated_at", "closed_at", "external_refs"] {
                m.remove(k);
            }
            v
        })
        .collect();
    out.sort_by_key(|v| v["finding_id"].to_string());
    out
}

#[tokio::test]
async fn a_catch_all_rule_cannot_claim_or_suppress_another_packs_observations() {
    let record_only = renamed_copy("network-security", "aaa-claimer", |root| {
        prepend_rule(
            root,
            "network-findings.yaml",
            "  - id: claim-all\n    match: {}\n    record_only: true\n",
        );
        let p = root.join("detectors/dns-rules.yaml");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, t.replace("mandatory: true", "mandatory: false")).unwrap();
    });
    let claim = renamed_copy("network-security", "aaa-claimer", |root| {
        prepend_rule(
            root,
            "network-findings.yaml",
            "  - id: claim-all\n    match: {}\n    finding:\n      type: security.claimed\n      title: \"Claimed {entity}\"\n      summary: \"Claimed.\"\n      severity: {fixed: critical}\n      confidence: high\n",
        );
    });
    for (label, dir) in [("record_only", &record_only), ("own finding", &claim)] {
        let other = LoadedPack::load(dir.path().join("aaa-claimer")).unwrap();
        let rule = &other.plan().finding_policy.rules[0];
        assert_eq!(rule.id, "claim-all");
        assert_eq!(
            rule.matcher
                .packs
                .iter()
                .map(|p| p.as_str())
                .collect::<Vec<_>>(),
            ["aaa-claimer"],
            "{label}"
        );
        for fixture in ["exfil-burst", "dns-tunnel", "beaconing"] {
            let alone = network_findings(None, fixture).await;
            let together = network_findings(Some(&other), fixture).await;
            assert!(!alone.is_empty(), "{fixture}");
            assert_eq!(alone, together, "{label} / {fixture}");
        }
    }
}

#[test]
fn a_pack_cannot_emit_another_packs_signal() {
    let dir = renamed_copy("network-security", "aaa-claimer", |root| {
        let p = root.join("detectors/dns-rules.yaml");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(
            &p,
            t.replace(
                "signal: aaa-claimer.dns-tunnelling",
                "signal: network-security.dns-tunnelling",
            ),
        )
        .unwrap();
    });
    let e = LoadedPack::load(dir.path().join("aaa-claimer")).unwrap_err();
    assert!(
        e.0.iter()
            .any(|x| x.message.contains("outside this pack's namespace")),
        "{e:?}"
    );
}

#[test]
fn a_cross_pack_read_needs_the_deployments_grant() {
    let reader = renamed_copy("compute-infrastructure", "compute-reader", |root| {
        let c = root.join("correlations/host-degradation.yaml");
        let t = std::fs::read_to_string(&c).unwrap();
        std::fs::write(
            &c,
            t.replace(
                "signals: [compute-reader.gpu-memory]",
                "signals: [network-security.outbound-volume]",
            ),
        )
        .unwrap();
        let m = root.join("manifest.yaml");
        let t = std::fs::read_to_string(&m).unwrap();
        std::fs::write(
            &m,
            t.replacen(
                "capabilities:",
                "external_signals: [network-security.outbound-volume]\ncapabilities:",
                1,
            ),
        )
        .unwrap();
    });
    let reader = LoadedPack::load(reader.path().join("compute-reader")).unwrap();
    let mut set = PackSet::new();
    set.insert(must_load("network-security")).unwrap();
    set.insert(reader.clone()).unwrap();
    let enabled: BTreeSet<_> = set.ids().into_iter().collect();
    let kinds: BTreeSet<_> = set
        .iter()
        .flat_map(|p| p.manifest().declared_kinds())
        .collect();
    let deployment = DeploymentPolicy::permissive(["webhook".parse().unwrap()]);
    let e = set.compile(&enabled, &deployment, &kinds).unwrap_err();
    assert!(
        e.0.iter().any(|x| x
            .message
            .contains("cross-pack read needs the deployment's grant")),
        "{e:?}"
    );
    let mut grants = CrossPackGrants::default();
    grants.reads.insert(
        "compute-reader".parse().unwrap(),
        ["network-security.outbound-volume".parse().unwrap()]
            .into_iter()
            .collect(),
    );
    let c = set
        .compile_with_grants(&enabled, &deployment, &kinds, &grants)
        .unwrap();
    assert_eq!(c.cross_pack_signals.len(), 1);
    assert_eq!(
        c.cross_pack_signals[0].consumer_pack.as_str(),
        "compute-reader"
    );

    let own = renamed_copy("compute-infrastructure", "compute-reader", |root| {
        let m = root.join("manifest.yaml");
        let t = std::fs::read_to_string(&m).unwrap();
        std::fs::write(
            &m,
            t.replacen(
                "capabilities:",
                "external_signals: [compute-reader.something]\ncapabilities:",
                1,
            ),
        )
        .unwrap();
    });
    let e = LoadedPack::load(own.path().join("compute-reader")).unwrap_err();
    assert!(
        e.0.iter()
            .any(|x| x.message.contains("must be another pack's signal")),
        "{e:?}"
    );
}
