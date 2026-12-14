use super::*;
use serde_json::json;

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn parse(s: &[u8]) -> Value {
    parse_message(s, t("2026-12-12T07:00:00Z"), &ParseOptions::default())
}

#[test]
fn rfc5424_full() {
    let v = parse(
        br#"<165>1 2026-12-12T16:00:00.003+10:00 mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="App\"lic\]ation" eventID="1011"][examplePriority@32473 class="high"] BOMAn application event"#,
    );
    assert_eq!(
        v,
        json!({
            "format": "rfc5424", "facility": 20, "severity": 5,
            "facility_name": "local4", "severity_name": "notice",
            "timestamp": "2026-12-12T06:00:00.003Z",
            "hostname": "mymachine.example.com", "app_name": "evntslog", "msgid": "ID47",
            "structured_data": {
                "exampleSDID@32473": {"iut": "3", "eventSource": "App\"lic]ation", "eventID": "1011"},
                "examplePriority@32473": {"class": "high"}
            },
            "message": "BOMAn application event"
        })
    );
}

#[test]
fn rfc5424_nil_values_bom_and_repeated_params() {
    let mut raw = b"<34>1 - - - - - [a x=\"1\" x=\"2\"][a y=\"3\"] ".to_vec();
    raw.extend_from_slice(b"\xEF\xBB\xBFhello\n");
    let v = parse(&raw);
    assert_eq!(v["format"], json!("rfc5424"));
    assert!(v.get("timestamp").is_none() && v.get("hostname").is_none());
    assert_eq!(
        v["structured_data"],
        json!({"a": {"x": ["1", "2"], "y": "3"}})
    );
    assert_eq!(v["message"], json!("hello"));
    let v = parse(b"<34>1 2026-12-12T06:00:00Z h a p m -");
    assert!(v.get("message").is_none());
}

#[test]
fn rfc3164_variants_and_year_policy() {
    let v = parse(b"<34>Dec  2 03:04:05 router1 sshd[4242]: Failed password for root");
    assert_eq!(
        v,
        json!({
            "format": "rfc3164", "facility": 4, "severity": 2,
            "facility_name": "auth", "severity_name": "crit",
            "timestamp": "2026-12-02T03:04:05Z",
            "hostname": "router1", "app_name": "sshd", "procid": "4242",
            "message": "Failed password for root"
        })
    );
    let v = parse(b"<13>Dec 12 06:59:00 kernel: eth0 link up");
    assert!(v.get("hostname").is_none());
    assert_eq!(v["app_name"], json!("kernel"));
    let jan = t("2027-01-01T00:10:00Z");
    let v = parse_message(b"<13>Dec 31 23:59:59 h t: x", jan, &ParseOptions::default());
    assert_eq!(v["timestamp"], json!("2026-12-31T23:59:59Z"));
    let opts = ParseOptions {
        timezone: FixedOffset::east_opt(10 * 3600).unwrap(),
        ..Default::default()
    };
    let v = parse_message(
        b"<13>Dec 12 16:00:00 h t: x",
        t("2026-12-12T07:00:00Z"),
        &opts,
    );
    assert_eq!(v["timestamp"], json!("2026-12-12T06:00:00Z"));
    let v = parse(b"<13>2026-12-12T06:00:00.5+00:00 host app: hi");
    assert_eq!(
        (
            v["timestamp"].clone(),
            v["hostname"].clone(),
            v["message"].clone()
        ),
        (
            json!("2026-12-12T06:00:00.500Z"),
            json!("host"),
            json!("hi")
        )
    );
    let opts = ParseOptions {
        hostname: HostnamePolicy::Absent,
        ..Default::default()
    };
    let v = parse_message(
        b"<13>Dec 12 06:00:00 notahost: x",
        t("2026-12-12T07:00:00Z"),
        &opts,
    );
    assert_eq!(v["app_name"], json!("notahost"));
    let v = parse(b"<13>Dec 12 06:00:00 host just some words");
    assert_eq!(v["message"], json!("just some words"));
}

#[test]
fn unparsed_fallback_keeps_the_line() {
    let v = parse(b"hello world");
    assert_eq!(v, json!({"format": "unparsed", "message": "hello world"}));
    let v = parse(b"<13>garbage that is not a timestamp");
    assert_eq!(v["format"], json!("unparsed"));
    assert_eq!(v["severity"], json!(5));
    assert_eq!(v["message"], json!("garbage that is not a timestamp"));
}

#[test]
fn malformed_pri() {
    for raw in [
        &b"<192>1 - - - - - -"[..],
        b"<>x",
        b"<01>x",
        b"<9999>x",
        b"<-1>x",
        b"<1",
        b"<abc>x",
    ] {
        let v = parse(raw);
        assert_eq!(
            v["format"],
            json!("unparsed"),
            "{:?}",
            String::from_utf8_lossy(raw)
        );
        assert!(v.get("facility").is_none());
    }
    assert_eq!(parse(b"<0>1 - - - - - -")["facility_name"], json!("kern"));
    assert_eq!(
        parse(b"<191>1 - - - - - -")["severity_name"],
        json!("debug")
    );
}

#[test]
fn hostile_input() {
    let v = parse(b"<13>1 - h a - - - \xff\xfe bad");
    assert_eq!(v["invalid_utf8"], json!(true));
    assert!(v["message"].as_str().unwrap().contains('\u{FFFD}'));
    let mut bomb = b"<13>1 - h a - - ".to_vec();
    for i in 0..100 {
        bomb.extend_from_slice(format!("[e{i} k=\"v\"]").as_bytes());
    }
    assert_eq!(parse(&bomb)["format"], json!("unparsed"));
    let mut bomb = b"<13>1 - h a - - [e".to_vec();
    for i in 0..300 {
        bomb.extend_from_slice(format!(" k{i}=\"v\"").as_bytes());
    }
    bomb.push(b']');
    assert_eq!(parse(&bomb)["format"], json!("unparsed"));
    // Unterminated SD and bad escapes do not panic.
    for raw in [
        &b"<13>1 - h a - - [e k=\"v"[..],
        b"<13>1 - h a - - [e k=v]",
        b"<13>1 - h a - - [",
        b"<13>1 - h a - - [=]",
        b"<13>1 2026-13-45T99:99:99Z h a - - -",
        b"<13>Feb 30 25:61:61 h t: x",
        b"",
        b"<",
    ] {
        let _ = parse(raw);
    }
    let long = format!("<13>1 - {} a - - -", "h".repeat(300));
    assert_eq!(parse(long.as_bytes())["format"], json!("unparsed"));
}
