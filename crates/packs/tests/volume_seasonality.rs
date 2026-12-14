mod support;

use std::collections::BTreeMap;

use sfd_packs::{EvalOptions, LoadedPack, run_fixture_kept};
use support::generator::T0;
use support::*;

fn pack_with_baseline(baseline: Option<&str>) -> (LoadedPack, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("network-security");
    copy_tree(&pack_dir("network-security"), &root);
    if let Some(b) = baseline {
        let p = root.join("detectors/outbound-volume.yaml");
        let text = std::fs::read_to_string(&p).unwrap();
        let head = text.split("  baseline:").next().unwrap();
        std::fs::write(&p, format!("{head}  baseline:\n{b}")).unwrap();
    }
    (LoadedPack::load(&root).unwrap(), dir)
}

async fn per_night(
    pack: &LoadedPack,
    fixture: &str,
) -> (BTreeMap<(i64, String), usize>, Vec<String>) {
    let (run, sandbox) = run_fixture_kept(pack, fixture, &EvalOptions::default())
        .await
        .unwrap();
    let mut out = BTreeMap::new();
    {
        let mut c = sandbox.store().read().await.unwrap();
        let mut before = None;
        loop {
            let page = sfd_state::Observations::list(
                &mut c,
                sandbox.tenant(),
                chrono::DateTime::from_timestamp(T0 - 86_400, 0).unwrap(),
                chrono::DateTime::from_timestamp(T0 + 9 * 86_400, 0).unwrap(),
                before.as_ref(),
                500,
            )
            .await
            .unwrap();
            for o in page.items {
                let day = (o.window.start.timestamp() - T0).div_euclid(86_400) + 1;
                let det = o
                    .detector_id
                    .as_str()
                    .trim_start_matches("network-security--")
                    .to_string();
                *out.entry((day, det)).or_insert(0) += 1;
            }
            match page.next {
                Some(n) => before = Some(n),
                None => break,
            }
        }
    }
    let findings = run
        .findings
        .iter()
        .map(|f| {
            format!(
                "{} {} first={} rev={}",
                f.finding_type,
                f.entities
                    .iter()
                    .map(|e| format!("{}:{}", e.entity_type, e.id))
                    .collect::<Vec<_>>()
                    .join(","),
                f.first_observed_at,
                f.revision
            )
        })
        .collect();
    sandbox.close().await.unwrap();
    (out, findings)
}

fn print(label: &str, t: &BTreeMap<(i64, String), usize>, findings: &[String]) {
    println!("== {label}");
    for ((day, det), n) in t {
        println!("   day {day} {det}: {n}");
    }
    for f in findings {
        println!("   finding {f}");
    }
}

const CONFIGS: &[(&str, Option<&str>)] = &[
    ("shipped", None),
    ("non-seasonal", Some("    warmup: {min_windows: 12}\n")),
];

#[tokio::test]
async fn outbound_volume_baselines_night_by_night() {
    let mut r = BTreeMap::new();
    for fixture in [
        "established-nightly-transfer",
        "new-host-daytime-transfer",
        "benign-nightly-backup",
        "diurnal-night-transfer",
    ] {
        for (name, baseline) in CONFIGS {
            let (pack, _dir) = pack_with_baseline(*baseline);
            let (t, f) = per_night(&pack, fixture).await;
            print(&format!("{fixture} / {name}"), &t, &f);
            r.insert((fixture, *name), t);
        }
    }
    let n = |fx: &str, cfg: &str, day: i64, det: &str| {
        r[&(fx, cfg)]
            .get(&(day, det.to_string()))
            .copied()
            .unwrap_or(0)
    };
    for fx in [
        "established-nightly-transfer",
        "new-host-daytime-transfer",
        "benign-nightly-backup",
    ] {
        assert_eq!(r[&(fx, "shipped")], r[&(fx, "non-seasonal")], "{fx}");
    }
    for cfg in ["shipped", "non-seasonal"] {
        // Established host: the first night raises volume, new destination and exfiltration; the
        // volume anomaly is reported again on every later night (never absorbed).
        let fx = "established-nightly-transfer";
        assert!(n(fx, cfg, 3, "outbound-volume") > 0, "{cfg}");
        assert_eq!(n(fx, cfg, 3, "new-destination"), 1, "{cfg}");
        assert_eq!(n(fx, cfg, 3, "exfil-corroboration"), 1, "{cfg}");
        for day in 4..=7 {
            assert!(n(fx, cfg, day, "outbound-volume") > 0, "{cfg} night {day}");
            assert_eq!(n(fx, cfg, day, "new-destination"), 0, "{cfg} night {day}");
        }
        assert_eq!(
            (1..=7)
                .map(|d| n(fx, cfg, d, "recurring-connection"))
                .sum::<usize>(),
            0
        );
        let fx = "new-host-daytime-transfer";
        assert!(n(fx, cfg, 1, "outbound-volume") > 0, "{cfg}");
        assert_eq!(n(fx, cfg, 1, "exfil-corroboration"), 1, "{cfg}");
        assert_eq!(n(fx, cfg, 1, "new-destination"), 1, "{cfg}");
        let fx = "benign-nightly-backup";
        for day in 1..=3 {
            assert!(n(fx, cfg, day, "outbound-volume") > 0, "{cfg} night {day}");
        }
        let fx = "diurnal-night-transfer";
        for day in 1..=4 {
            assert_eq!(
                n(fx, cfg, day, "outbound-volume") > 0,
                cfg == "shipped" && day == 4,
                "{cfg} day {day}"
            );
        }
    }
    assert_eq!(
        n("diurnal-night-transfer", "shipped", 4, "outbound-volume"),
        2
    );
    assert_eq!(
        n(
            "diurnal-night-transfer",
            "non-seasonal",
            4,
            "outbound-volume"
        ),
        0
    );
}
