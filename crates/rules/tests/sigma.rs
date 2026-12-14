//! Sigma translation: supported constructs translate and match; unsupported constructs are rejected
//! with the right reason; nothing is partially translated.

mod common;

use common::*;
use serde_json::{Value as Json, json};
use sfd_contracts::Severity;
use sfd_rules::{RejectReason, RuleDetector, SigmaReport, build_rule_detector, create_detector};

const MAPPING: &str = r#"
signal: security.sigma_match
mandatory_at_or_above: critical
logsources:
  - product: windows
    category: process_creation
    kinds: [endpoint.process_start]
    entities: [host, account]
    fields:
      Image: attributes.process.executable
      CommandLine: attributes.process.command_line
      ParentImage: attributes.process.parent.executable
      User: entity.account
      IntegrityLevel: attributes.process.integrity_level
      OriginalFileName: attributes["pe.original_file_name"]
  - product: windows
    service: security
    kinds: [auth.login]
    fields:
      EventID: attributes.event_code
      LogonType: attributes.logon_type
      IpAddress: attributes.src_ip
      TargetUserName: entity.account
      Status: attributes.status
  - category: proxy
    kinds: [network.http]
    signal: security.proxy_rule
    fields:
      c-uri: attributes.url
      c-useragent: attributes.user_agent
      sc-bytes: attributes.bytes_out
"#;

fn mapping() -> Json {
    yaml_serde::from_str(MAPPING).unwrap()
}

fn build(rules: &[&str], require_all: bool) -> Result<RuleDetector, sfd_rules::RegistryError> {
    build_rule_detector(&json!({
        "id": "sigma-rules",
        "sigma": {
            "rules": rules,
            "mapping": mapping(),
            "require_all": require_all,
        },
    }))
}

fn report(rules: &[&str]) -> SigmaReport {
    // Use one always-valid companion rule so the detector can be built even if all are rejected.
    let mut all: Vec<&str> = rules.to_vec();
    all.push(COMPANION);
    let det = build(&all, false).unwrap_or_else(|e| panic!("{e}"));
    det.sigma_report().unwrap().clone()
}

const COMPANION: &str = r#"
title: Companion
id: 00000000-0000-0000-0000-000000000000
level: low
logsource: {category: proxy}
detection:
  sel: {c-uri: '/never-matches-anything-9f1c'}
  condition: sel
"#;

const WHOAMI: &str = r#"
title: Whoami Execution Via Cmd
id: 8a4c2d1e-1111-4a5b-9c3d-000000000001
status: test
description: Detects whoami run through cmd.exe
level: high
tags: [attack.discovery, attack.t1033, attack.t1059.003]
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\cmd.exe'
    CommandLine|contains|all:
      - '/c'
      - 'whoami'
  filter_admin_tools:
    ParentImage|startswith: 'C:\Program Files\'
  condition: selection and not filter_admin_tools
falsepositives: [Admin scripts]
"#;

const POWERSHELL_ENC: &str = r#"
title: Encoded PowerShell
id: 8a4c2d1e-1111-4a5b-9c3d-000000000002
level: critical
logsource: {product: windows, category: process_creation}
detection:
  selection_img:
    Image|endswith: ['\powershell.exe', '\pwsh.exe']
  selection_ofn:
    OriginalFileName: 'PowerShell.EXE'
  selection_cli:
    CommandLine: '* -enc *'
  condition: 1 of selection_i* and selection_cli or (selection_ofn and selection_cli)
"#;

const ALL_OF_THEM: &str = r#"
title: High Integrity Shell As Specific User
id: 8a4c2d1e-1111-4a5b-9c3d-000000000003
level: medium
logsource: {product: windows, category: process_creation}
detection:
  sel_user:
    User: 'svc_backup'
  sel_integrity:
    IntegrityLevel|cased: 'High'
  _helper:
    Image: '*'
  condition: all of them
"#;

const FAILED_REMOTE_LOGON: &str = r#"
title: Failed Remote Logon From Internal Network
id: 8a4c2d1e-1111-4a5b-9c3d-000000000004
level: low
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4625
    LogonType: [3, 10]
    IpAddress|cidr: ['10.0.0.0/8', '192.168.0.0/16']
  filter_empty:
    IpAddress: '-'
  condition: selection and not filter_empty
"#;

const EXISTS_NULL: &str = r#"
title: Logon Without Status
id: 8a4c2d1e-1111-4a5b-9c3d-000000000005
level: informational
logsource: {product: windows, service: security}
detection:
  selection:
    TargetUserName|exists: true
    Status: null
  condition: selection
"#;

const PROXY: &str = r#"
title: Large Download By Bad Bot
id: 8a4c2d1e-1111-4a5b-9c3d-000000000006
level: high
logsource: {category: proxy}
detection:
  sel_bytes:
    sc-bytes|gt: 1000000
  sel_agent:
    - c-useragent|cased|startswith: 'BadBot'
    - c-uri|contains: '/payload\*.bin'
  condition:
    - sel_bytes and sel_agent
    - sel_agent and c_never
  c_never:
    c-uri: '/x'
"#;

fn proc(id: &str, image: &str, cmd: &str, parent: &str) -> Ev {
    ev(id, "endpoint.process_start", 0)
        .attrs(json!({"process": {"executable": image, "command_line": cmd,
                                   "parent": {"executable": parent}}}))
        .entity("host", "h1")
        .entity("account", "alice")
}

async fn matches(det: &RuleDetector, e: Ev) -> Vec<String> {
    let mut st = MemState::default();
    run(det, &mut st, &events(vec![e]))
        .await
        .iter()
        .map(|d| attr(d, "rule_id").as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn supported_rules_translate_and_match() {
    let det = build(
        &[
            WHOAMI,
            POWERSHELL_ENC,
            ALL_OF_THEM,
            FAILED_REMOTE_LOGON,
            EXISTS_NULL,
            PROXY,
        ],
        true,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let rep = det.sigma_report().unwrap();
    assert_eq!(rep.accepted.len(), 6, "{:#?}", rep.rejected);
    assert!(rep.rejected.is_empty());

    let w = "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000001";
    assert_eq!(
        matches(
            &det,
            proc(
                "1",
                r"C:\Windows\System32\CMD.EXE",
                "cmd /c WHOAMI /all",
                r"C:\Windows\explorer.exe"
            )
        )
        .await,
        vec![w]
    );
    assert!(
        matches(
            &det,
            proc(
                "2",
                r"C:\Windows\System32\cmd.exe",
                "cmd /c whoami",
                r"C:\Program Files\Tool\x.exe"
            )
        )
        .await
        .is_empty()
    );
    assert!(
        matches(
            &det,
            proc("3", r"C:\Windows\System32\cmd.exe", "cmd /c dir", "x")
        )
        .await
        .is_empty()
    );
    assert!(
        matches(
            &det,
            proc("4", r"C:\Windows\System32\xcmd.exe2", "cmd /c whoami", "x")
        )
        .await
        .is_empty()
    );

    let p = "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000002";
    assert_eq!(
        matches(&det, proc("5", r"C:\x\pwsh.exe", "pwsh -enc AAAA", "x")).await,
        vec![p]
    );
    let ofn = proc("6", r"C:\x\renamed.exe", "renamed -enc AAAA", "x").attrs(json!({
        "process": {"executable": r"C:\x\renamed.exe", "command_line": "renamed -enc AAAA"},
        "pe.original_file_name": "powershell.exe",
    }));
    assert_eq!(matches(&det, ofn).await, vec![p]);
    assert!(
        matches(&det, proc("7", r"C:\x\pwsh.exe", "pwsh -command x", "x"))
            .await
            .is_empty()
    );

    let a = "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000003";
    let user = |id: &str, integrity: &str, account: &str| {
        ev(id, "endpoint.process_start", 0)
            .attrs(json!({"process": {"executable": "x", "integrity_level": integrity}}))
            .entity("account", account)
    };
    assert_eq!(
        matches(&det, user("8", "High", "SVC_BACKUP")).await,
        vec![a]
    );
    assert!(
        matches(&det, user("9", "high", "svc_backup"))
            .await
            .is_empty(),
        "cased"
    );
    assert!(matches(&det, user("10", "High", "alice")).await.is_empty());

    let l = "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000004";
    let logon = |id: &str, code: Json, lt: Json, ip: &str| {
        ev(id, "auth.login", 0).attrs(json!({"event_code": code, "logon_type": lt, "src_ip": ip}))
    };
    assert_eq!(
        matches(&det, logon("11", json!(4625), json!(3), "10.2.3.4")).await,
        vec![l]
    );
    assert_eq!(
        matches(&det, logon("12", json!("4625"), json!("10"), "192.168.1.1")).await,
        vec![l]
    );
    assert!(
        matches(&det, logon("13", json!(4625), json!(2), "10.2.3.4"))
            .await
            .is_empty()
    );
    assert!(
        matches(&det, logon("14", json!(4625), json!(3), "8.8.8.8"))
            .await
            .is_empty()
    );
    assert!(
        matches(&det, logon("15", json!(4625), json!(3), "-"))
            .await
            .is_empty()
    );
    assert!(
        matches(&det, logon("16", json!(46250), json!(3), "10.2.3.4"))
            .await
            .is_empty()
    );

    let x = "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000005";
    let with_user = ev("17", "auth.login", 0)
        .attrs(json!({"event_code": 1}))
        .entity("account", "bob");
    assert_eq!(matches(&det, with_user).await, vec![x]);
    let with_status = ev("18", "auth.login", 0)
        .attrs(json!({"event_code": 1, "status": "0xc000006d"}))
        .entity("account", "bob");
    assert!(matches(&det, with_status).await.is_empty());
    let null_status = ev("19", "auth.login", 0)
        .attrs(json!({"event_code": 1, "status": null}))
        .entity("account", "bob");
    assert_eq!(matches(&det, null_status).await, vec![x]);
    assert!(
        matches(
            &det,
            ev("20", "auth.login", 0).attrs(json!({"event_code": 1}))
        )
        .await
        .is_empty()
    );

    let px = "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000006";
    let http = |id: &str, bytes: Json, ua: &str, url: &str| {
        ev(id, "network.http", 0).attrs(json!({"bytes_out": bytes, "user_agent": ua, "url": url}))
    };
    assert_eq!(
        matches(&det, http("21", json!(2_000_000), "BadBot/1.0", "/")).await,
        vec![px]
    );
    assert!(
        matches(&det, http("22", json!(2_000_000), "badbot/1.0", "/"))
            .await
            .is_empty(),
        "cased"
    );
    assert!(
        matches(&det, http("23", json!(10), "BadBot/1.0", "/"))
            .await
            .is_empty()
    );
    assert_eq!(
        matches(
            &det,
            http("24", json!("3000000"), "curl", "/a/payload*.bin?x")
        )
        .await,
        vec![px],
        "escaped wildcard matches a literal star; numeric string compares numerically"
    );
    assert!(
        matches(
            &det,
            http("25", json!(3_000_000), "curl", "/a/payloadX.bin")
        )
        .await
        .is_empty()
    );
}

#[tokio::test]
async fn translated_rules_carry_metadata() {
    let det = build(&[WHOAMI, POWERSHELL_ENC, PROXY], true).unwrap();
    let rs = det.rule_set();
    let w = rs.rules().iter().find(|r| r.id.ends_with("0001")).unwrap();
    assert_eq!(w.severity, Severity::High);
    assert!(!w.mandatory);
    assert_eq!(w.attack, vec!["T1033", "T1059.003"]);
    assert_eq!(w.kinds[0].as_str(), "endpoint.process_start");
    assert!(w.version.starts_with("sigma."));
    let p = rs.rules().iter().find(|r| r.id.ends_with("0002")).unwrap();
    assert!(p.mandatory, "critical >= mandatory_at_or_above");
    let px = rs.rules().iter().find(|r| r.id.ends_with("0006")).unwrap();
    assert_eq!(px.signal.as_str(), "security.proxy_rule");

    let rep = det.sigma_report().unwrap();
    let cond = &rep
        .accepted
        .iter()
        .find(|a| a.rule_id.ends_with("0001"))
        .unwrap()
        .condition;
    assert_eq!(
        cond,
        r"(((sigma_match(lookup(attributes, ['process', 'command_line']), '*/c*', false) && sigma_match(lookup(attributes, ['process', 'command_line']), '*whoami*', false)) && sigma_match(lookup(attributes, ['process', 'executable']), '*\\\\cmd.exe', false)) && !(sigma_match(lookup(attributes, ['process', 'parent', 'executable']), 'C:\\\\Program Files\\\\*', false)))"
    );

    let mut st = MemState::default();
    let drafts = run(
        &det,
        &mut st,
        &events(vec![proc("1", r"C:\cmd.exe", "/c whoami", "x")]),
    )
    .await;
    let d = &drafts[0];
    assert_eq!(attr(d, "rule_origin"), &json!("sigma"));
    assert_eq!(
        attr(d, "sigma_id"),
        &json!("8a4c2d1e-1111-4a5b-9c3d-000000000001")
    );
    assert_eq!(d.signal_type.as_str(), "security.sigma_match");
    let x = d.evidence[0].excerpt.as_ref().unwrap().as_object().unwrap();
    let mut keys: Vec<&str> = x.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "attributes.process.command_line",
            "attributes.process.executable",
            "attributes.process.parent.executable",
            "event_time",
            "kind"
        ]
    );
}

fn rule_with(detection: &str, extra: &str) -> String {
    format!(
        "title: T\nid: 11111111-2222-3333-4444-{:012}\nlevel: high\nlogsource: {{product: windows, category: process_creation}}\n{extra}\ndetection:\n{detection}\n",
        detection.len()
    )
}

#[tokio::test]
async fn unsupported_constructs_are_rejected_with_reasons() {
    type Case = (String, fn(&RejectReason) -> bool);
    let cases: Vec<Case> = vec![
        (
            rule_with("  sel: {Image: x}\n  condition: sel | count() by User > 5", ""),
            |r| matches!(r, RejectReason::Aggregation { .. }),
        ),
        (
            rule_with("  sel: {Image: x}\n  timeframe: 5m\n  condition: sel", ""),
            |r| matches!(r, RejectReason::Timeframe),
        ),
        (
            rule_with("  sel: {CommandLine|re: 'a.*b'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedModifier { modifier, .. } if modifier == "re"),
        ),
        (
            rule_with("  sel: {CommandLine|base64offset|contains: 'x'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedModifier { modifier, .. } if modifier == "base64offset"),
        ),
        (
            rule_with("  sel: {CommandLine|windash|contains: '-x'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedModifier { modifier, .. } if modifier == "windash"),
        ),
        (
            rule_with("  sel: {CommandLine|contains|startswith: 'x'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedModifier { .. }),
        ),
        (
            rule_with("  sel: {CommandLine|cidr|contains: 'x'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedModifier { .. }),
        ),
        (
            rule_with("  keywords: ['mimikatz', 'sekurlsa']\n  condition: keywords", ""),
            |r| matches!(r, RejectReason::KeywordSearch { selection } if selection == "keywords"),
        ),
        (
            rule_with("  sel: {'|contains': 'mimikatz'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::KeywordSearch { .. }),
        ),
        (
            rule_with("  sel: {Hashes|contains: 'MD5='}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnmappedField { field } if field == "Hashes"),
        ),
        (
            rule_with("  sel: {Image: 1.5}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedValue { .. }),
        ),
        (
            rule_with("  sel: {Image: {nested: x}}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedValue { .. }),
        ),
        (
            rule_with("  sel: {Image|exists: 'yes'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedValue { .. }),
        ),
        (
            rule_with("  sel: {Image|cidr: '10.0.0.0/99'}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedValue { .. }),
        ),
        (
            rule_with("  sel: {Image: []}\n  condition: sel", ""),
            |r| matches!(r, RejectReason::UnsupportedValue { .. }),
        ),
        (
            rule_with("  a: {Image: x}\n  b: {Image: y}\n  condition: a near b", ""),
            |r| matches!(r, RejectReason::UnsupportedConditionOperator { operator } if operator == "near"),
        ),
        (
            rule_with("  sel1: {Image: x}\n  sel2: {Image: y}\n  condition: 2 of sel*", ""),
            |r| matches!(r, RejectReason::UnsupportedConditionOperator { .. }),
        ),
        (
            rule_with("  sel: {Image: x}\n  condition: sel and other", ""),
            |r| matches!(r, RejectReason::UnknownIdentifier { name } if name == "other"),
        ),
        (
            rule_with("  sel: {Image: x}\n  condition: 1 of filter_*", ""),
            |r| matches!(r, RejectReason::PatternMatchesNothing { .. }),
        ),
        (
            rule_with("  sel: {Image: x}\n  condition: (sel", ""),
            |r| matches!(r, RejectReason::ConditionSyntax { .. }),
        ),
        (
            rule_with("  sel: {Image: x}", ""),
            |r| matches!(r, RejectReason::MissingField { field } if field == "detection.condition"),
        ),
        (
            rule_with("  sel: {Image: x}\n  condition: sel", "status: unsupported"),
            |r| matches!(r, RejectReason::UnsupportedStatus { .. }),
        ),
        (
            "title: T\nid: 11111111-2222-3333-4444-555555555555\nlevel: high\nlogsource: {product: linux, category: process_creation}\ndetection:\n  sel: {Image: x}\n  condition: sel\n".into(),
            |r| matches!(r, RejectReason::UnmappedLogsource { product: Some(p), .. } if p == "linux"),
        ),
        (
            "title: T\nlevel: high\nlogsource: {category: proxy}\ndetection:\n  sel: {c-uri: x}\n  condition: sel\n".into(),
            |r| matches!(r, RejectReason::MissingField { field } if field == "id"),
        ),
        (
            "title: T\nid: 11111111-2222-3333-4444-555555555556\nlogsource: {category: proxy}\ndetection:\n  sel: {c-uri: x}\n  condition: sel\n".into(),
            |r| matches!(r, RejectReason::MissingField { field } if field == "level"),
        ),
        (
            "title: T\nid: 11111111-2222-3333-4444-555555555557\nlevel: severe\nlogsource: {category: proxy}\ndetection:\n  sel: {c-uri: x}\n  condition: sel\n".into(),
            |r| matches!(r, RejectReason::InvalidField { field, .. } if field == "level"),
        ),
        (
            "title: Many failed logons\nid: 11111111-2222-3333-4444-555555555558\ncorrelation:\n  type: event_count\n  rules: [x]\n  timespan: 5m\n".into(),
            |r| matches!(r, RejectReason::NotADetectionRule { found } if found == "correlation"),
        ),
        (
            "title: A\nid: 1\n---\ntitle: B\n".into(),
            |r| matches!(r, RejectReason::InvalidYaml { .. }),
        ),
        (
            "- just\n- a list\n".into(),
            |r| matches!(r, RejectReason::InvalidYaml { .. }),
        ),
        (
            {
                let many: Vec<String> = (0..3_000).map(|i| format!("'value-number-{i}'")).collect();
                rule_with(&format!("  sel:\n    Image: [{}]\n  condition: sel", many.join(", ")), "")
            },
            |r| matches!(r, RejectReason::TranslationTooLarge { .. }),
        ),
    ];
    let sources: Vec<&str> = cases.iter().map(|(s, _)| s.as_str()).collect();
    let rep = report(&sources);
    assert_eq!(
        rep.accepted.len(),
        1,
        "only the companion: {:#?}",
        rep.accepted
    );
    assert_eq!(rep.rejected.len(), cases.len());
    for (i, (src, pred)) in cases.iter().enumerate() {
        let r = rep.rejected.iter().find(|r| r.index == i).unwrap();
        assert!(
            r.reasons.iter().any(pred),
            "case {i}: unexpected reasons {:?}\n{src}",
            r.reasons
        );
    }
}

#[tokio::test]
async fn a_rule_with_one_unsupported_part_is_rejected_whole() {
    // Dropping the second would change what matches, so the whole rule must go.
    let src = rule_with(
        "  sel: {Image|endswith: '\\cmd.exe'}\n  sel_re: {CommandLine|re: 'whoami$'}\n  condition: sel and sel_re",
        "",
    );
    let det = build(&[src.as_str(), COMPANION], false).unwrap();
    let rep = det.sigma_report().unwrap();
    assert_eq!(rep.rejected.len(), 1);
    assert_eq!(rep.accepted.len(), 1);
    assert!(
        det.rule_set()
            .rules()
            .iter()
            .all(|r| !r.id.starts_with("sigma-11111111"))
    );
    assert!(
        matches(&det, proc("1", r"C:\cmd.exe", "whoami", "x"))
            .await
            .is_empty()
    );

    let src = rule_with(
        "  sel: {Hashes: x, CommandLine|re: y, Image: 1.5}\n  condition: sel",
        "",
    );
    let rep = report(&[src.as_str()]);
    assert_eq!(
        rep.rejected[0].reasons.len(),
        3,
        "{:?}",
        rep.rejected[0].reasons
    );
}

#[test]
fn require_all_fails_on_any_rejection() {
    let bad = rule_with("  sel: {CommandLine|re: x}\n  condition: sel", "");
    let e = build(&[WHOAMI, bad.as_str()], true)
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("rejected") && e.contains("re"), "{e}");
    let rep = report(&[WHOAMI, WHOAMI]);
    assert!(matches!(
        rep.rejected[0].reasons[0],
        RejectReason::DuplicateId { .. }
    ));
    let native = json!({
        "id": "sigma-8a4c2d1e-1111-4a5b-9c3d-000000000001", "version": 1,
        "kinds": ["a.b"], "condition": "true", "severity": "low", "signal": "s",
    });
    let e = create_detector(
        "cel-rules",
        &json!({"id": "x", "rules": [native], "sigma": {"rules": [WHOAMI], "mapping": mapping()}}),
    )
    .err()
    .unwrap()
    .to_string();
    assert!(e.contains("duplicate"), "{e}");
}

#[test]
fn invalid_mappings_fail_construction() {
    for bad in [
        json!({"logsources": [{"product": "windows", "kinds": ["Bad Kind"], "fields": {}}]}),
        json!({"logsources": [{"product": "windows", "kinds": ["a.b"], "fields": {"X": "payload.x"}}]}),
        json!({"logsources": [{"product": "windows", "kinds": ["a.b"], "fields": {"X": "event_time"}}]}),
        json!({"logsources": [{"kinds": ["a.b"], "fields": {}}]}),
        json!({"logsources": [
            {"product": "w", "kinds": ["a.b"], "fields": {}},
            {"product": "w", "kinds": ["a.c"], "fields": {}}
        ]}),
        json!({"signal": "Not Valid", "logsources": []}),
        json!({"logsources": [], "unknown": 1}),
    ] {
        let r = build_rule_detector(&json!({
            "id": "x",
            "sigma": {"rules": [COMPANION], "mapping": bad},
        }));
        assert!(r.is_err(), "{bad}");
    }
}
