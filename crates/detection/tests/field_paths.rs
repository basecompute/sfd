//! Field paths: nested paths, flat dotted keys (OpenTelemetry style) through quoted segments.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::Event;
use sfd_detection::FieldPath;
use sfd_detection::testing::{Split, assert_split_invariant, event, t_ms};

fn ev_with(attrs: serde_json::Value) -> Event {
    let mut b = event("r1", "src-a", "k.x", t_ms(0)).entity("host", "h1");
    for (k, v) in attrs.as_object().unwrap() {
        b = b.attr(k, v.clone());
    }
    b.payload(json!({"x.y": {"z": 7}, "x": {"y": {"z": 8}}}))
        .build()
}

fn get(path: &str, e: &Event) -> Option<serde_json::Value> {
    FieldPath::parse(path).unwrap().lookup(e).cloned()
}

#[test]
fn dotted_literal_nested_and_both() {
    let flat = ev_with(json!({"gen_ai.usage.output_tokens": 42, "service.name": "api"}));
    assert_eq!(
        get(r#"attributes["gen_ai.usage.output_tokens"]"#, &flat),
        Some(json!(42))
    );
    assert_eq!(get(r#"["service.name"]"#, &flat), Some(json!("api")));
    assert_eq!(get("attributes['service.name']", &flat), Some(json!("api")));
    // A plain path never falls back to a flat key.
    assert_eq!(get("attributes.gen_ai.usage.output_tokens", &flat), None);

    let nested = ev_with(json!({"gen_ai": {"usage": {"output_tokens": 7}}}));
    assert_eq!(
        get("attributes.gen_ai.usage.output_tokens", &nested),
        Some(json!(7))
    );
    assert_eq!(get("gen_ai.usage.output_tokens", &nested), Some(json!(7)));
    assert_eq!(
        get(r#"attributes["gen_ai"].usage["output_tokens"]"#, &nested),
        Some(json!(7))
    );
    assert_eq!(
        get(r#"attributes["gen_ai.usage.output_tokens"]"#, &nested),
        None
    );

    let both = ev_with(
        json!({"gen_ai.usage.output_tokens": 42, "gen_ai": {"usage": {"output_tokens": 7}}}),
    );
    assert_eq!(
        get("attributes.gen_ai.usage.output_tokens", &both),
        Some(json!(7))
    );
    assert_eq!(
        get(r#"attributes["gen_ai.usage.output_tokens"]"#, &both),
        Some(json!(42))
    );

    assert_eq!(get(r#"payload["x.y"].z"#, &both), Some(json!(7)));
    assert_eq!(get("payload.x.y.z", &both), Some(json!(8)));
    assert_eq!(get(r#"payload["x"]['y']["z"]"#, &both), Some(json!(8)));
    let arr = ev_with(json!({"a.b": [10, 20, {"c.d": 5}]}));
    assert_eq!(get(r#"["a.b"].1"#, &arr), Some(json!(20)));
    assert_eq!(get(r#"["a.b"].2["c.d"]"#, &arr), Some(json!(5)));
}

#[test]
fn quoted_segments_with_quotes_brackets_and_backslashes() {
    let e = ev_with(json!({
        "a\"b]c\\d": 1,
        "it's": 2,
        "[x]": 3,
        "p.q": {"r]s": 4},
    }));
    assert_eq!(get(r#"attributes["a\"b]c\\d"]"#, &e), Some(json!(1)));
    assert_eq!(get(r#"attributes['a"b]c\\d']"#, &e), Some(json!(1)));
    assert_eq!(get(r"attributes['it\'s']", &e), Some(json!(2)));
    assert_eq!(get(r#"attributes["it's"]"#, &e), Some(json!(2)));
    assert_eq!(get(r#"["[x]"]"#, &e), Some(json!(3)));
    assert_eq!(get(r#"["p.q"]["r]s"]"#, &e), Some(json!(4)));
    let p = FieldPath::parse(r#"  attributes["a.b"]  "#).unwrap();
    assert_eq!(p.as_str(), r#"attributes["a.b"]"#);
}

#[test]
fn existing_paths_mean_what_they_meant() {
    let e = ev_with(
        json!({"bytes": 3, "a": {"0": "obj-key", "list": ["x", "y"]}, "attributes": {"k": 1}}),
    );
    assert_eq!(get("bytes", &e), Some(json!(3)));
    assert_eq!(get("attributes.bytes", &e), Some(json!(3)));
    assert_eq!(get("a.0", &e), Some(json!("obj-key")));
    assert_eq!(get("a.list.1", &e), Some(json!("y")));
    assert!(get("payload", &e).is_some());
    // A quoted digit is a key, never an array index.
    assert_eq!(get(r#"a.list["1"]"#, &e), None);
    for bad in ["", "attributes", "a..b", ".a", "a."] {
        assert!(FieldPath::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn invalid_syntax_names_the_position() {
    let cases = [
        (r#"attributes["abc"#, 10, "unterminated quoted key"),
        (r#"attributes[abc]"#, 11, "expected a quoted key"),
        (r#"attributes["a"x"#, 14, "expected `]`"),
        (r#"attributes[""]"#, 10, "empty quoted key"),
        (r#"attributes["a"]x"#, 15, "unexpected `x`"),
        (r#"attributes["a"]..b"#, 16, "empty segment"),
        (r#"attributes["a\"#, 13, "unterminated"),
        ("attributes[\"a\u{1}\"]", 13, "control character"),
        (r#"[]"#, 1, "expected a quoted key"),
        (r#"a.[b"#, 2, "empty segment"),
    ];
    for (path, pos, msg) in cases {
        let e = FieldPath::parse(path).unwrap_err();
        assert!(e.contains(&format!("at position {pos}:")), "{path}: {e}");
        assert!(e.contains(msg), "{path}: {e}");
    }
    let r = sfd_detection::Registry::builtin();
    let e = r
        .create_inline(
            sfd_contracts::DetectorId::new("x").unwrap(),
            &json!({"detector": "threshold", "signal": "k.x", "key": {"entity": "host"}, "window": "1m",
                    "field": "attributes[\"a", "aggregate": "sum", "above": 1}),
        )
        .err()
        .unwrap();
    assert_eq!(e.field, "field");
    assert!(e.message.contains("at position 10"), "{e}");
    let e = r
        .create_inline(
            sfd_contracts::DetectorId::new("x").unwrap(),
            &json!({"detector": "threshold", "signal": "k.x", "key": {"entity": "host"}, "window": "1m",
                    "filter": {"attributes[oops]": 1}, "above": 1}),
        )
        .err()
        .unwrap();
    assert_eq!(e.field, "filter.attributes[oops]");
}

/// OTel-style flat keys end to end: field, filter and key dimension, batch-split invariant.
#[tokio::test]
async fn flat_otel_keys_drive_detectors() {
    let d = det(json!({
        "detector": "threshold",
        "signal": "gen_ai.call",
        "key": {"entity": "service", "dimension": {"field": "[\"gen_ai.request.model\"]"}},
        "window": "1m",
        "field": "attributes[\"gen_ai.usage.output_tokens\"]",
        "aggregate": "sum",
        "filter": {"[\"gen_ai.system\"]": "openai"},
        "above": 10000.0
    }));
    let mut ev = Vec::new();
    for m in 0..30i64 {
        for i in 0..6i64 {
            let tokens = if m == 20 { 5000 } else { 300 };
            let system = if i == 5 { "other" } else { "openai" };
            ev.push(
                event(
                    format!("c{m}-{i}"),
                    "otel",
                    "gen_ai.call",
                    t_ms(m * MIN + i * 9000),
                )
                .entity("service", "agent-1")
                .attr("gen_ai.usage.output_tokens", tokens)
                .attr("gen_ai.request.model", "m-large")
                .attr("gen_ai.system", system)
                .build(),
            );
        }
    }
    ev.push(flush("gen_ai.call", 100));
    ev.push(flush("gen_ai.call", 101));
    let f = feed(ev);
    let out = assert_split_invariant(d.as_ref(), &f, &Split::standard(f.len(), 31)).await;
    assert_eq!(out.drafts.len(), 1);
    let o = &out.drafts[0];
    assert_eq!(ms_of(o.window.start), 20 * MIN);
    assert_eq!(
        o.observed_value,
        Some(json!(25000.0)),
        "filter excluded the non-openai call"
    );
    assert!(
        o.attributes["key"]
            .as_str()
            .unwrap()
            .contains(r#"["gen_ai.request.model"]=m-large"#)
    );
    assert!(o.dedupe_key.as_str().contains("m-large"));
}
