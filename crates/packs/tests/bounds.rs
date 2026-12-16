mod support;

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use sfd_contracts::PackId;
use sfd_packs::{CompileOptions, DeploymentPolicy, ErrorKind, LoadLimits, LoadedPack, PackSet};
use support::*;

fn alias_bomb() -> String {
    let items = vec!["0"; 3000].join(", ");
    let refs = vec!["*a"; 3000].join(", ");
    format!("a: &a [{items}]\nb: [{refs}]\n")
}

fn network_copy(edit: impl FnOnce(&Path)) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("network-security");
    copy_tree(&pack_dir("network-security"), &root);
    edit(&root);
    (dir, root)
}

#[test]
fn an_alias_bomb_in_any_pack_document_is_refused_quickly() {
    let limits = LoadLimits::default();
    for (file, scope_note) in [
        ("detectors/bomb.yaml", "detector"),
        ("manifest.yaml", "manifest"),
        ("detectors/sigma/bomb.yml", "sigma source"),
    ] {
        let (_d, root) = network_copy(|root| {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), alias_bomb()).unwrap();
        });
        let started = Instant::now();
        let e = LoadedPack::load(&root).unwrap_err();
        let took = started.elapsed();
        let hit = e
            .iter()
            .find(|x| x.file.as_deref() == Some(file))
            .unwrap_or_else(|| panic!("{scope_note}: {e}"));
        assert_eq!(hit.kind, ErrorKind::Limit, "{scope_note}: {hit:?}");
        assert!(
            hit.message
                .contains(&format!("more than {} YAML nodes", limits.max_yaml_nodes)),
            "{hit:?}"
        );
        assert!(took < Duration::from_secs(30), "{scope_note}: {took:?}");
        println!(
            "[bounds] alias bomb in {file}: refused in {took:?}: {}",
            hit.message
        );
    }
}

#[test]
fn an_oversized_document_and_an_oversized_pack_are_refused() {
    let (_d, root) = network_copy(|root| {
        let big = format!("kind: x\nnote: \"{}\"\n", "a".repeat(2 * 1024 * 1024));
        std::fs::write(root.join("detectors/huge.yaml"), big).unwrap();
    });
    let e = LoadedPack::load(&root).unwrap_err();
    assert!(
        e.iter().any(|x| x.kind == ErrorKind::Limit
            && x.file.as_deref() == Some("detectors/huge.yaml")
            && x.message.contains("more than the limit of 1048576")),
        "{e}"
    );
    let (_d2, root2) = network_copy(|_| {});
    let small = LoadLimits {
        max_total_bytes: 4 * 1024 * 1024,
        ..LoadLimits::default()
    };
    let e = LoadedPack::load_with(&root2, &small).unwrap_err();
    assert!(
        e.iter()
            .any(|x| x.kind == ErrorKind::Limit && x.message.contains("bytes in total")),
        "{e}"
    );
}

#[test]
fn a_disabled_hostile_pack_does_not_affect_startup() {
    let dir = tempfile::tempdir().unwrap();
    copy_tree(
        &pack_dir("network-security"),
        &dir.path().join("network-security"),
    );
    let evil = dir.path().join("evil");
    std::fs::create_dir_all(evil.join("detectors")).unwrap();
    std::fs::write(
        evil.join("manifest.yaml"),
        format!("id: network-security\n{}", alias_bomb()),
    )
    .unwrap();
    std::fs::write(
        evil.join("detectors/huge.yaml"),
        "a".repeat(20 * 1024 * 1024),
    )
    .unwrap();
    let enabled: BTreeSet<PackId> = ["network-security".parse().unwrap()].into_iter().collect();
    let started = Instant::now();
    let run = PackSet::load_enabled_runtime(dir.path(), &enabled).unwrap();
    let took = started.elapsed();
    assert!(run.failures.is_empty(), "{:?}", run.failures);
    assert_eq!(
        run.set.ids(),
        ["network-security".parse::<PackId>().unwrap()]
    );
    let k = run
        .set
        .iter()
        .flat_map(|p| p.manifest().declared_kinds())
        .collect();
    run.set
        .compile(&enabled, &DeploymentPolicy::permissive([]), &k)
        .unwrap();
    println!("[bounds] runtime load with a hostile disabled pack present: {took:?}");
    let started = Instant::now();
    let check = PackSet::load_dir(dir.path()).unwrap();
    let took = started.elapsed();
    assert!(check.set.get("network-security").is_some());
    let (name, errs) = check
        .failures
        .iter()
        .find(|(n, _)| n == "evil")
        .expect("evil reported");
    assert_eq!(name, "evil");
    assert!(errs.iter().all(|x| x.kind == ErrorKind::Limit), "{errs}");
    assert!(took < Duration::from_secs(60), "{took:?}");
    println!("[bounds] full directory check with the hostile pack: {took:?}: {errs}");
    let other: BTreeSet<PackId> = ["compute-infrastructure".parse().unwrap()]
        .into_iter()
        .collect();
    let r = PackSet::load_enabled_runtime(dir.path(), &other).unwrap();
    assert!(
        r.failures[0].1.to_string().contains("is not installed"),
        "{:?}",
        r.failures
    );
}

fn with_dns_limits(limits: &str, extra_rule: Option<&str>) -> (tempfile::TempDir, LoadedPack) {
    let (d, root) = network_copy(|root| {
        let p = root.join("detectors/dns-rules.yaml");
        let mut t = std::fs::read_to_string(&p).unwrap();
        t = t.replacen("rules:\n", &format!("limits: {limits}\nrules:\n"), 1);
        if let Some(r) = extra_rule {
            t.push_str(r);
        }
        std::fs::write(&p, t).unwrap();
    });
    let p = LoadedPack::load(&root).unwrap();
    (d, p)
}

fn compile_dns_config(
    pack: &LoadedPack,
    opts: &CompileOptions,
) -> Result<serde_json::Value, String> {
    let mut set = PackSet::new();
    set.insert(pack.clone()).unwrap();
    let k = set
        .iter()
        .flat_map(|p| p.manifest().declared_kinds())
        .collect();
    let enabled: BTreeSet<PackId> = set.ids().into_iter().collect();
    let c = set
        .compile_with(&enabled, &DeploymentPolicy::permissive([]), &k, opts)
        .map_err(|e| e.to_string())?;
    Ok(c.plugins
        .iter()
        .find(|p| p.id.as_str() == "network-security--dns-rules")
        .unwrap()
        .effective_config
        .clone())
}

fn compile_dns(pack: &LoadedPack, opts: &CompileOptions) -> Result<serde_json::Value, String> {
    let cfg = compile_dns_config(pack, opts)?;
    let Some(ceiling) = cfg.get("deployment_limits") else {
        return Ok(cfg.get("limits").cloned().unwrap_or_default());
    };
    let ceiling: sfd_rules::Limits = serde_json::from_value(ceiling.clone()).unwrap();
    let mine: sfd_rules::Limits = cfg
        .get("limits")
        .map(|l| serde_json::from_value(l.clone()).unwrap())
        .unwrap_or_default();
    Ok(serde_json::to_value(mine.clamp_to(&ceiling)).unwrap())
}

#[test]
fn a_pack_cannot_raise_its_rule_limits_above_the_deployments() {
    let defaults = sfd_rules::Limits::default();
    let (_d1, greedy) = with_dns_limits("{max_cost: 1073741824, max_iterations: 100000}", None);
    let cfg = compile_dns_config(&greedy, &CompileOptions::default()).unwrap();
    assert_eq!(cfg["limits"]["max_cost"], 1073741824);
    assert_eq!(
        cfg["deployment_limits"],
        serde_json::to_value(&defaults).unwrap()
    );
    let l = compile_dns(&greedy, &CompileOptions::default()).unwrap();
    assert_eq!(l["max_cost"], defaults.max_cost);
    assert_eq!(l["max_iterations"], defaults.max_iterations);
    let raised = CompileOptions {
        rule_limits: sfd_rules::Limits {
            max_cost: 64 * 1024 * 1024,
            ..sfd_rules::Limits::default()
        },
        ..CompileOptions::default()
    };
    assert_eq!(
        compile_dns(&greedy, &raised).unwrap()["max_cost"],
        64 * 1024 * 1024
    );
    let (_d2, frugal) = with_dns_limits("{max_cost: 1000}", None);
    assert_eq!(
        compile_dns(&frugal, &CompileOptions::default()).unwrap()["max_cost"],
        1000
    );
    let plain = must_load("network-security");
    assert!(
        compile_dns(&plain, &CompileOptions::default())
            .unwrap()
            .is_null()
    );
    fn balanced(n: usize) -> String {
        if n == 1 {
            "attributes.query".into()
        } else {
            format!("({} + {})", balanced(n / 2), balanced(n / 2))
        }
    }
    let sum = balanced(32);
    let rule = format!(
        "  - id: amplified\n    version: 1\n    description: Amplification test.\n    kinds: [dns.query]\n    condition: size({sum}) > 0\n    severity: low\n    signal: network-security.amplified\n    evidence:\n      entities: [host]\n"
    );
    let (_d3, amplified) = with_dns_limits("{max_amplification: 64}", Some(&rule));
    let e = compile_dns(&amplified, &CompileOptions::default()).unwrap_err();
    assert!(
        e.contains("network-security--dns-rules") && e.contains("deployment's rule limits"),
        "{e}"
    );
}

#[test]
fn a_pack_cannot_write_the_deployments_rule_limits() {
    let (_d, root) = network_copy(|root| {
        let p = root.join("detectors/dns-rules.yaml");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(
            &p,
            t.replacen(
                "rules:\n",
                "deployment_limits: {max_cost: 1073741824}\nrules:\n",
                1,
            ),
        )
        .unwrap();
    });
    let e = LoadedPack::load(&root).unwrap_err().to_string();
    assert!(
        e.contains("detectors/dns-rules.yaml") && e.contains("deployment_limits"),
        "{e}"
    );
}

fn with_dns_skew(skew: Option<&str>) -> (tempfile::TempDir, LoadedPack) {
    let (d, root) = network_copy(|root| {
        if let Some(s) = skew {
            let p = root.join("detectors/dns-rules.yaml");
            let t = std::fs::read_to_string(&p).unwrap();
            std::fs::write(
                &p,
                t.replacen("rules:\n", &format!("max_future_skew: {s}\nrules:\n"), 1),
            )
            .unwrap();
        }
    });
    let p = LoadedPack::load(&root).unwrap();
    (d, p)
}

#[test]
fn the_deployments_future_bound_reaches_rule_sets_and_packs_may_only_tighten_it() {
    use sfd_detection::config::DurationSpec;
    let skew = |d: DurationSpec| CompileOptions {
        future_skew: sfd_packs::FutureSkewPolicy {
            default: Some(d),
            ..Default::default()
        },
        ..CompileOptions::default()
    };
    let (_d0, plain) = with_dns_skew(None);
    let base = compile_dns_config(&plain, &CompileOptions::default()).unwrap();
    assert!(base.get("max_future_skew").is_none(), "{base}");
    let same = compile_dns_config(&plain, &skew(DurationSpec::mins(15))).unwrap();
    assert_eq!(same, base);
    let tight = compile_dns_config(&plain, &skew(DurationSpec::mins(2))).unwrap();
    assert_eq!(tight["max_future_skew"], "2m");
    let (_d1, loose) = with_dns_skew(Some("1h"));
    assert_eq!(
        compile_dns_config(&loose, &CompileOptions::default()).unwrap()["max_future_skew"],
        "15m"
    );
    assert_eq!(
        compile_dns_config(&loose, &skew(DurationSpec::mins(2))).unwrap()["max_future_skew"],
        "2m"
    );
    let (_d2, strict) = with_dns_skew(Some("30s"));
    assert_eq!(
        compile_dns_config(&strict, &skew(DurationSpec::mins(2))).unwrap()["max_future_skew"],
        "30s"
    );
    let ns = must_load("network-security");
    let mut set = PackSet::new();
    set.insert(ns).unwrap();
    let k = set
        .iter()
        .flat_map(|p| p.manifest().declared_kinds())
        .collect();
    let enabled: BTreeSet<PackId> = set.ids().into_iter().collect();
    let c = set
        .compile_with(
            &enabled,
            &DeploymentPolicy::permissive([]),
            &k,
            &skew(DurationSpec::mins(2)),
        )
        .unwrap();
    let sigma: Vec<_> = c
        .plugins
        .iter()
        .filter(|p| p.effective_config.get("sigma").is_some())
        .collect();
    assert!(!sigma.is_empty());
    for p in sigma {
        assert_eq!(p.effective_config["max_future_skew"], "2m", "{}", p.id);
    }
}

#[test]
fn a_sigma_source_must_be_a_bounded_yaml_document() {
    let (_d, root) = network_copy(|root| {
        std::fs::write(root.join("detectors/sigma/bomb.md"), alias_bomb()).unwrap();
        let p = root.join("detectors/dns-sigma.yaml");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(
            &p,
            t.replace("rules: [sigma/dynamic-dns.yml]", "rules: [sigma/bomb.md]"),
        )
        .unwrap();
    });
    let started = Instant::now();
    let e = LoadedPack::load(&root).unwrap_err().to_string();
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(
        e.contains("detectors/dns-sigma.yaml") && e.contains(".yml"),
        "{e}"
    );
}

#[test]
fn a_fixture_mapping_file_must_be_a_bounded_document() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("ai-operations");
    copy_tree(&pack_dir("ai-operations"), &root);
    std::fs::write(root.join("fixtures/mappings/bomb.md"), alias_bomb()).unwrap();
    let p = root.join("fixtures/benign-data-gap.yaml");
    let t = std::fs::read_to_string(&p).unwrap();
    std::fs::write(
        &p,
        t.replace(
            "mapping_file: mappings/otel-genai-spans.yaml",
            "mapping_file: mappings/bomb.md",
        ),
    )
    .unwrap();
    let started = Instant::now();
    let e = LoadedPack::load(&root).unwrap_err().to_string();
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(
        e.contains("fixtures/benign-data-gap.yaml") && e.contains("not a structured document"),
        "{e}"
    );
}

#[tokio::test]
async fn pack_correlators_use_the_deployments_future_bound() {
    use sfd_correlation::testing::{ClockPolicy, CorrelationHarness, at, observation};
    use sfd_detection::config::DurationSpec;
    let ns = must_load("network-security");
    let compile = |bound: Option<DurationSpec>| {
        let mut set = PackSet::new();
        set.insert(ns.clone()).unwrap();
        let k = set
            .iter()
            .flat_map(|p| p.manifest().declared_kinds())
            .collect();
        let enabled: BTreeSet<PackId> = set.ids().into_iter().collect();
        set.compile_with(
            &enabled,
            &DeploymentPolicy::permissive([]),
            &k,
            &CompileOptions {
                future_skew: sfd_packs::FutureSkewPolicy {
                    default: bound,
                    ..Default::default()
                },
                ..CompileOptions::default()
            },
        )
        .unwrap()
    };
    let fires = |bound: Option<DurationSpec>, ahead: chrono::Duration| {
        let compiled = compile(bound);
        async move {
            let (_, cs) = compiled.build_plugins().unwrap();
            let c = cs
                .into_iter()
                .map(|(_, c)| c)
                .find(|c| c.descriptor().id.as_str() == "network-security--exfil-corroboration")
                .unwrap();
            let mut h = CorrelationHarness::new(vec![c]).unwrap();
            h.clock_policy = ClockPolicy::Manual;
            let now = at("2026-12-01T12:00:00Z");
            h.clock.advance_to(now);
            let end = now + ahead;
            let start = end - chrono::Duration::minutes(5);
            let batch = vec![
                observation("obs_volume")
                    .detector("network-security--outbound-volume")
                    .signal("network-security.outbound-volume")
                    .entity("host", "h1")
                    .window(start, end)
                    .build(),
                observation("obs_newdest")
                    .detector("network-security--new-destination")
                    .signal("network-security.new-destination")
                    .entity("host", "h1")
                    .window(start, end)
                    .build(),
            ];
            let mut out = h.ingest(batch).await.unwrap();
            out.extend(
                h.advance_watermark(end + chrono::Duration::hours(2))
                    .await
                    .unwrap(),
            );
            out.iter()
                .any(|o| o.signal_type.as_str() == "network-security.suspected-exfiltration")
        }
    };
    let ahead = chrono::Duration::minutes(3);
    assert!(fires(None, ahead).await, "default bound (5m): admitted");
    assert!(
        !fires(Some(DurationSpec::mins(1)), ahead).await,
        "deployment bound 1m: refused"
    );
    let near = chrono::Duration::seconds(30);
    assert!(fires(None, near).await);
    assert!(fires(Some(DurationSpec::mins(1)), near).await);
}

#[test]
fn a_per_kind_override_cannot_raise_a_rule_sets_bound_above_the_pipelines() {
    use sfd_detection::config::DurationSpec;
    let policy = |default: Option<DurationSpec>, dns: DurationSpec| CompileOptions {
        future_skew: sfd_packs::FutureSkewPolicy {
            default,
            per_kind: [("dns.query".parse().unwrap(), dns)].into_iter().collect(),
        },
        ..CompileOptions::default()
    };
    let (_d, plain) = with_dns_skew(None);
    let bound =
        |o: &CompileOptions| compile_dns_config(&plain, o).unwrap()["max_future_skew"].clone();
    assert_eq!(bound(&policy(None, DurationSpec::hours(1))), "5m");
    assert_eq!(
        bound(&policy(
            Some(DurationSpec::mins(10)),
            DurationSpec::hours(1)
        )),
        "10m"
    );
    assert_eq!(bound(&policy(None, DurationSpec::mins(2))), "2m");
}
