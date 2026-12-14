//! Detector versions carry a hash of the fully defaulted config.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::DetectorId;
use sfd_detection::Registry;
use sfd_detection::version::split_version;

const KIND: &str = "metric.load";

fn version(cfg: serde_json::Value) -> String {
    det(cfg).descriptor().version.clone()
}

fn minimal() -> Vec<serde_json::Value> {
    vec![
        json!({"detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "15m", "relative_drop": 0.3}),
        json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m", "above": 5}),
        json!({"detector": "rate", "signal": KIND, "key": {"entity": "host"}, "window": "1m", "ratio": 3}),
        json!({"detector": "change-point", "signal": KIND, "key": {"entity": "host"}, "window": "1m"}),
        json!({"detector": "stability", "signal": KIND, "key": {"entity": "host"}, "window": "15m", "tolerance": 0.1}),
        json!({"detector": "novelty", "signal": KIND, "key": {"entity": "host"}, "value": {"field": "dst"}}),
        json!({"detector": "periodicity", "signal": KIND, "key": {"entity": "host", "dimension": {"field": "dst"}}}),
    ]
}

#[test]
fn every_type_reports_implementation_plus_config_hash() {
    let r = Registry::builtin();
    for cfg in minimal() {
        let v = version(cfg.clone());
        let (imp, hash) = split_version(&v);
        let hash = hash.expect("config hash present");
        assert_eq!(hash.len(), 12, "{v}");
        assert!(
            hash.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{v}"
        );
        let resolved = r.resolve_inline(&cfg).unwrap();
        assert_eq!(
            resolved.version, v,
            "resolve agrees with the built detector"
        );
        assert_eq!(resolved.implementation_version, imp);
        assert_eq!(resolved.config_hash, hash);
        assert!(resolved.config.is_some());
        let info = r
            .types()
            .into_iter()
            .find(|t| t.name == resolved.detector_type)
            .unwrap();
        assert_eq!(info.implementation_version, imp);
    }
}

#[test]
fn defaults_written_out_give_the_same_hash() {
    let short = json!({
        "detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"},
        "window": "15m", "relative_drop": 0.3
    });
    let long = json!({
        "detector": "baseline-deviation", "kinds": [KIND], "key": {"entity": "host"},
        "window": "900s", "hop": "15m", "aggregate": "count",
        "direction": "drop", "relative_change": 0.30, "combine": "all",
        "sustained_windows": 1, "sustained_for": "0s",
        "min_spread": 0.0, "min_relative_spread": 0.01,
        "key_ttl": "7d", "max_keys": 100000, "source_skew": "1h", "evidence_samples": 3,
        "corrections": "ignore", "emit_signal": "anomaly.baseline_deviation", "filter": {},
        "report_insufficient_coverage": false,
        "baseline": {
            "method": "robust", "history": 64, "alpha": 2.0 / 65.0, "seasonality": "none",
            "utc_offset_minutes": 0, "bucket_history": 8,
            "warmup": {"min_windows": 12, "min_history": "0ms", "min_bucket_windows": 2},
            "poisoning": {"winsorize_k": 3.0, "quarantine_limit": 6, "max_drift": 0.25,
                          "drift_period": "1d", "drift_alarm_period": "7d"}
        }
    });
    assert_eq!(version(short.clone()), version(long));

    let pairs = [
        (
            json!({"detector": "novelty", "signal": KIND, "key": {"entity": "host"}, "value": {"field": "dst"}}),
            json!({"detector": "novelty", "kinds": [KIND], "key": {"entity": "host"}, "value": {"field": "dst"},
                   "window": "1m", "learning_period": "7d", "value_ttl": "30d", "key_ttl": "30d"}),
        ),
        (
            json!({"detector": "periodicity", "signal": KIND, "key": {"entity": "host"}}),
            json!({"detector": "periodicity", "signal": KIND, "key": {"entity": "host"},
                   "window": "1h", "max_period": "10m", "min_occurrences": 6, "sustained_windows": 1}),
        ),
        (
            json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m", "field": "v", "above": 5}),
            json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m", "field": "v",
                   "aggregate": "mean", "above": 5.0, "sustained_for": "0ms"}),
        ),
    ];
    for (a, b) in pairs {
        assert_eq!(version(a.clone()), version(b.clone()), "{a} vs {b}");
    }

    let mut other = short.clone();
    other["window"] = json!("5m");
    assert_ne!(version(short.clone()), version(other));
    let mut other = short.clone();
    other["baseline"] = json!({"history": 32});
    assert_ne!(version(short.clone()), version(other));
    let mut other = short.clone();
    other["relative_drop"] = json!(0.31);
    assert_ne!(version(short.clone()), version(other));
    let mut other = short;
    other["baseline"] = json!({"poisoning": {"max_drift": null}});
    assert_ne!(
        version(
            json!({"detector": "baseline-deviation", "signal": KIND, "key": {"entity": "host"}, "window": "15m", "relative_drop": 0.3})
        ),
        version(other),
        "null disables the cap: not the default"
    );
}

#[tokio::test]
async fn dedupe_keys_do_not_depend_on_the_version() {
    let a = det(
        json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                       "field": "value", "aggregate": "max", "above": 50.0}),
    );
    let b = det(
        json!({"detector": "threshold", "signal": KIND, "key": {"entity": "host"}, "window": "1m",
                       "field": "value", "aggregate": "max", "above": 40.0, "sustained_windows": 2}),
    );
    assert_ne!(a.descriptor().version, b.descriptor().version);
    let mut ev = series(KIND, "h1", 0, 20, 2, |m, _| {
        if (10..14).contains(&m) { 99.0 } else { 1.0 }
    });
    ev.push(flush(KIND, 100));
    ev.push(flush(KIND, 101));
    let f = feed(ev);
    let da = whole(a.as_ref(), &f).await.drafts;
    let db = whole(b.as_ref(), &f).await.drafts;
    assert!(!da.is_empty() && !db.is_empty());
    assert_eq!(da[0].dedupe_key, db[0].dedupe_key);
    assert!(!da[0].dedupe_key.as_str().contains("cfg."));
    assert_eq!(da[0].dedupe_key.as_str(), "test-detector:host:h1:rise");
}

#[test]
fn resolve_reports_errors_like_create() {
    let r = Registry::builtin();
    let e = r
        .resolve(
            "threshold",
            &json!({"signal": KIND, "key": {"entity": "host"}, "window": "1m"}),
        )
        .unwrap_err();
    assert_eq!(e.field, "above");
    assert_eq!(r.resolve("nope", &json!({})).unwrap_err().field, "detector");
    let _ = DetectorId::new("x").unwrap();
}

#[test]
fn pinned_versions_of_existing_configs() {
    let r = Registry::builtin();
    let id = DetectorId::new("x").unwrap();
    let pins = [
        (
            "baseline-deviation",
            json!({"signal": "inference.throughput", "window": "15m", "relative_drop": 0.30,
                   "sustained_for": "10m", "key": {"entity": "inference_node"},
                   "emit_signal": "test-pack.inference-throughput-degradation.trigger",
                   "field": "value", "aggregate": "mean"}),
            "2+cfg.af11cb2e96a8",
        ),
        (
            "baseline-deviation",
            json!({"signal": "inference.throughput", "window": "15m", "relative_drop": 0.30,
                   "sustained_for": "10m", "key": {"entity": "inference_node"},
                   "emit_signal": "compute-infrastructure.inference-throughput-degradation.trigger",
                   "field": "value", "aggregate": "mean"}),
            "2+cfg.3dbbee89d9d6",
        ),
        (
            "threshold",
            json!({"signal": "metric.load", "key": {"entity": "host", "dimension": {"field": "attributes.dst"}},
                   "window": "1m", "field": "attributes.value", "aggregate": "sum", "above": 5,
                   "filter": {"outcome": "failure"}}),
            "2+cfg.9a028b8a9aca",
        ),
        (
            "rate",
            json!({"signal": "auth.failure", "key": {"entity": "account"}, "window": "5m", "hop": "1m",
                   "ratio": 3, "distinct_field": "payload.device.id"}),
            "2+cfg.1fea4099beb3",
        ),
        (
            "novelty",
            json!({"signal": "network.flow", "key": {"entity": "host"}, "value": {"field": "dst_host"},
                   "learning_period": "1h"}),
            "2+cfg.0e8bf8399bd7",
        ),
        (
            "stability",
            json!({"signal": "inference.request_rate", "key": {"entity": "inference_node"}, "window": "15m",
                   "field": "value", "tolerance": 0.1}),
            "2+cfg.c536460fdbb8",
        ),
    ];
    for (t, cfg, want) in pins {
        let d = r.create(t, id.clone(), &cfg).unwrap();
        assert_eq!(d.descriptor().version, want, "{t} {cfg}");
        assert_eq!(r.resolve(t, &cfg).unwrap().version, want);
    }
}
