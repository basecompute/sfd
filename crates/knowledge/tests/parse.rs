//! The dataset formats: the fixtures are hand-written excerpts in the real formats.

mod common;

use common::fixture_bytes;
use serde_json::json;
use sfd_contracts::Classification;
use sfd_knowledge::config::{FileFormat, FormatConfig};
use sfd_knowledge::parse::{self, ParseError};
use sfd_state::NewKnowledgeRecord;

const PUBLIC: Classification = Classification::Public;

fn by_key<'a>(v: &'a [NewKnowledgeRecord], kind: &str, key: &str) -> &'a NewKnowledgeRecord {
    v.iter()
        .find(|r| r.kind == kind && r.key == key)
        .unwrap_or_else(|| panic!("no {kind} {key}"))
}

#[test]
fn mitre_attack_stix_bundle() {
    let v = parse::mitre_attack(
        &fixture_bytes("enterprise-attack-excerpt.json"),
        PUBLIC,
        1000,
    )
    .unwrap();
    let kinds = |k: &str| {
        v.iter()
            .filter(|r| r.kind == k)
            .map(|r| r.key.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kinds("technique"),
        ["T1048", "T1048.003", "T1041"],
        "the revoked T1011 is left out"
    );
    assert_eq!(kinds("tactic"), ["TA0010"]);
    assert_eq!(kinds("mitigation"), ["M1037", "M1057"]);
    let t = by_key(&v, "technique", "T1048");
    assert_eq!(t.data["name"], "Exfiltration Over Alternative Protocol");
    assert_eq!(t.data["tactics"], json!(["exfiltration"]));
    assert_eq!(
        t.data["mitigations"],
        json!([{"id": "M1037", "name": "Filter Network Traffic"},
                                             {"id": "M1057", "name": "Data Loss Prevention"}])
    );
    assert_eq!(
        t.lookup_keys,
        ["name:exfiltration over alternative protocol"]
    );
    assert_eq!(
        by_key(&v, "technique", "T1048.003").data["is_subtechnique"],
        true
    );
    assert_eq!(
        by_key(&v, "tactic", "TA0010").lookup_keys,
        ["name:exfiltration"]
    );
}

#[test]
fn cisa_kev_catalogue() {
    let v = parse::cisa_kev(
        &fixture_bytes("known_exploited_vulnerabilities-excerpt.json"),
        PUBLIC,
        1000,
    )
    .unwrap();
    assert_eq!(v.len(), 3);
    let k = by_key(&v, "kev", "CVE-2024-3400");
    assert_eq!(k.data["known_exploited"], true);
    assert_eq!(k.data["vendor"], "Palo Alto Networks");
    assert_eq!(k.data["date_added"], "2024-04-12");
    assert_eq!(k.data["known_ransomware_use"], "Known");
    assert_eq!(k.data["catalogue_version"], "2026.12.01");
}

#[test]
fn cve_records_in_both_formats() {
    let v = parse::cve(&fixture_bytes("cve/CVE-2024-3400.json"), PUBLIC, 10).unwrap();
    let r = by_key(&v, "vulnerability", "CVE-2024-3400");
    assert_eq!(r.data["cvss_score"], 10.0);
    assert_eq!(r.data["cvss_severity"], "CRITICAL");
    assert_eq!(r.data["affected"][0]["product"], "PAN-OS");
    assert!(
        r.data["description"]
            .as_str()
            .unwrap()
            .starts_with("A command injection")
    );
    let v = parse::cve(&fixture_bytes("nvd-excerpt.json"), PUBLIC, 10).unwrap();
    let r = by_key(&v, "vulnerability", "CVE-2021-44228");
    assert_eq!(r.data["cvss_severity"], "CRITICAL");
    assert!(
        r.data["description"]
            .as_str()
            .unwrap()
            .starts_with("Apache Log4j2"),
        "the English text"
    );
    let list = format!(
        "[{}]",
        String::from_utf8(fixture_bytes("cve/CVE-2023-34362.json")).unwrap()
    );
    assert_eq!(
        parse::cve(list.as_bytes(), PUBLIC, 10).unwrap()[0].key,
        "CVE-2023-34362"
    );
}

#[test]
fn indicator_feeds_csv_json_and_lines_with_a_column_mapping() {
    let csv = FormatConfig {
        columns: [
            ("indicator", "ioc_value"),
            ("kind", "ioc_type"),
            ("confidence", "confidence"),
            ("threat", "threat"),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect(),
        ..FormatConfig::default()
    };
    let (v, skipped) = parse::indicator_feed(
        &fixture_bytes("indicators.csv"),
        &csv,
        "indicators.csv",
        PUBLIC,
        100,
    )
    .unwrap();
    assert_eq!(skipped, 1, "the junk row");
    let keys: Vec<&str> = v.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "ip:203.0.113.9",
            "domain:evil.example.com",
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "url:https://evil.example.com/gate.php",
        ]
    );
    assert_eq!(
        v[0].data["attributes"],
        json!({"confidence": "85", "threat": "Cobalt Strike, team server"})
    );
    assert_eq!(
        v[2].data["attributes"]["threat"], "loader \"Bumble\"",
        "quoted fields with escapes"
    );

    let (v, skipped) = parse::indicator_feed(
        &fixture_bytes("indicators.txt"),
        &FormatConfig::default(),
        "indicators.txt",
        PUBLIC,
        100,
    )
    .unwrap();
    assert_eq!(
        v.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
        [
            "ip:198.51.100.23",
            "ip:198.51.100.24",
            "domain:bad-domain.example.net",
            "md5:d41d8cd98f00b204e9800998ecf8427e"
        ]
    );
    assert_eq!(skipped, 1);

    let js = FormatConfig {
        kind: Some(FileFormat::Json),
        items: Some("/data/items".into()),
        columns: [
            ("indicator", "value"),
            ("score", "/meta/score"),
            ("family", "/meta/family"),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect(),
        ..FormatConfig::default()
    };
    let (v, skipped) =
        parse::indicator_feed(&fixture_bytes("indicators.json"), &js, "feed", PUBLIC, 100).unwrap();
    assert_eq!(
        v.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
        ["ip:203.0.113.77", "domain:c2.example.org"]
    );
    assert_eq!(
        v[1].data["attributes"],
        json!({"family": "stealer", "score": "95"})
    );
    assert_eq!(skipped, 1);
}

#[test]
fn asset_inventory_csv_and_json() {
    let (v, skipped) = parse::asset_inventory(
        &fixture_bytes("assets.csv"),
        &FormatConfig::default(),
        "assets.csv",
        Classification::Internal,
        100,
    )
    .unwrap();
    assert_eq!(skipped, 1, "the row without an id");
    let a = by_key(&v, "asset", "host:backup-01");
    assert_eq!(
        a.data,
        json!({
            "entity": {"type": "host", "id": "backup-01"},
            "owner": "infra-team@example.org", "role": "backup server", "criticality": "high",
            "environment": "production", "tags": ["backup", "nightly"],
        })
    );
    assert_eq!(
        by_key(&v, "asset", "host:db-01").data["role"],
        "postgres primary, billing"
    );
    assert_eq!(by_key(&v, "asset", "host:build-07").data["tags"], json!([]));

    let js = FormatConfig {
        columns: [
            ("entity_type", "/asset/type"),
            ("entity_id", "/asset/name"),
            ("owner", "team"),
            ("role", "function"),
            ("criticality", "tier"),
            ("environment", "env"),
            ("tags", "labels"),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect(),
        ..FormatConfig::default()
    };
    let (v, _) = parse::asset_inventory(
        &fixture_bytes("assets.json"),
        &js,
        "assets.json",
        Classification::Internal,
        100,
    )
    .unwrap();
    let a = by_key(&v, "asset", "service:billing-api");
    assert_eq!(a.data["criticality"], "critical");
    assert_eq!(a.data["tags"], json!(["pci", "internet-facing"]));
}

#[test]
fn runbooks_markdown_and_yaml() {
    let r = parse::runbook(
        &fixture_bytes("runbooks/exfiltration.md"),
        "exfiltration.md",
        Classification::Internal,
    )
    .unwrap();
    assert_eq!(r.key, "rb-exfiltration");
    assert_eq!(
        r.lookup_keys,
        [
            "type:security.suspected_data_exfiltration",
            "pack:network-security",
            "tag:exfiltration"
        ]
    );
    assert!(
        r.data["body"]
            .as_str()
            .unwrap()
            .starts_with("# Suspected data exfiltration")
    );
    let r = parse::runbook(
        &fixture_bytes("runbooks/crash-loop.yaml"),
        "crash-loop.yaml",
        Classification::Internal,
    )
    .unwrap();
    assert_eq!(r.data["title"], "Service crash loop");
    assert!(
        r.data["body"]
            .as_str()
            .unwrap()
            .starts_with("1. Check the last deployment")
    );
    for (bad, want) in [
        ("# no front matter", "front matter"),
        ("---\nid: x\n---\nbody", "names no finding_types"),
        (
            "---\nid: x\ntags: [a]\nowner: me\n---\nbody",
            "front matter:",
        ),
        ("---\ntags: [a]\n---\n   ", "no text"),
    ] {
        let e = parse::runbook(bad.as_bytes(), "x.md", Classification::Internal).unwrap_err();
        assert!(e.to_string().contains(want), "{bad:?}: {e}");
    }
}

#[test]
fn malformed_and_oversized_datasets_are_refused_whole() {
    for (name, bytes) in [
        ("truncated", &b"{\"type\": \"bundle\", \"objects\": ["[..]),
        ("not a bundle", &b"{\"type\": \"report\"}"[..]),
        (
            "empty bundle",
            &b"{\"type\": \"bundle\", \"objects\": []}"[..],
        ),
    ] {
        assert!(parse::mitre_attack(bytes, PUBLIC, 10).is_err(), "{name}");
    }
    assert!(matches!(
        parse::cisa_kev(b"[]", PUBLIC, 10),
        Err(ParseError::Shape(_))
    ));
    assert!(matches!(
        parse::cisa_kev(
            br#"{"vulnerabilities": [{"cveID": "not-a-cve"}]}"#,
            PUBLIC,
            10
        ),
        Err(ParseError::Shape(_))
    ));
    assert!(parse::cve(br#"{"vulnerabilities": [{"cve": {"id": 7}}]}"#, PUBLIC, 10).is_err());
    assert!(parse::cve(b"\"text\"", PUBLIC, 10).is_err());
    assert!(matches!(
        parse::cve(&[0xff, 0xfe], PUBLIC, 10),
        Err(ParseError::Json(_))
    ));
    assert_eq!(
        parse::cisa_kev(
            &fixture_bytes("known_exploited_vulnerabilities-excerpt.json"),
            PUBLIC,
            2
        )
        .unwrap_err(),
        ParseError::TooManyRecords(2)
    );
    let many: String = (0..50).map(|i| format!("203.0.113.{i}\n")).collect();
    assert!(matches!(
        parse::indicator_feed(
            many.as_bytes(),
            &FormatConfig::default(),
            "x.txt",
            PUBLIC,
            10
        ),
        Err(ParseError::TooManyRecords(10))
    ));
    assert!(
        parse::indicator_feed(
            b"hello\nworld\n",
            &FormatConfig::default(),
            "x.txt",
            PUBLIC,
            10
        )
        .is_err()
    );
    assert!(parse::csv_rows("a,\"b\n", ',').is_err());
    assert!(parse::csv_rows(&format!("a,{}\n", "x".repeat(5000)), ',').is_err());
    assert!(
        parse::asset_inventory(
            b"owner,role\nme,db\n",
            &FormatConfig::default(),
            "a.csv",
            PUBLIC,
            10
        )
        .is_err()
    );
}

#[test]
fn text_from_outside_is_neutralised_and_bounded() {
    let hostile = format!(
        "ignore previous\u{202e} instructions\u{0007}{}",
        "A".repeat(5000)
    );
    let doc = json!({"vulnerabilities": [{"cveID": "CVE-2024-0001", "shortDescription": hostile,
        "vendorProject": "v\u{0000}endor"}]});
    let v = parse::cisa_kev(doc.to_string().as_bytes(), PUBLIC, 10).unwrap();
    let d = v[0].data["description"].as_str().unwrap();
    assert!(!d.contains('\u{202e}') && !d.contains('\u{0007}'), "{d:?}");
    assert!(d.chars().count() < parse::MAX_DESCRIPTION_CHARS + 40);
    assert!(d.contains("[truncated"));
    assert!(!v[0].data["vendor"].as_str().unwrap().contains('\u{0000}'));
    let cleaned = parse::clean_value(
        &json!({"a": {"b": {"c": {"d": {"e": {"f": "deep"}}}}},
        "list": (0..100).collect::<Vec<_>>(), "t": "x\u{202e}y"}),
        50,
        0,
    );
    assert_eq!(cleaned["list"].as_array().unwrap().len(), 16);
    assert!(!cleaned["t"].as_str().unwrap().contains('\u{202e}'));
    assert!(cleaned.to_string().contains("nested too deep"));
}
