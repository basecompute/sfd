//! ArcSight Common Event Format: `CEF:Version|Device Vendor|Device Product|Device Version|Device
//! Event Class ID|Name|Severity|Extension`.

use serde_json::{Map, Value};

use super::time::{device_time, rfc3339};
use super::{Bounds, bounded, device_kind, header, split_unescaped, unescape};

const HEADERS: [&str; 7] = [
    "version",
    "device_vendor",
    "device_product",
    "device_version",
    "signature_id",
    "name",
    "severity",
];

/// Parses one CEF message.
pub fn parse(input: &str, bounds: &Bounds) -> Result<Map<String, Value>, String> {
    bounded(input, bounds.max_input_bytes, "CEF message")?;
    let body = match input.find("CEF:") {
        Some(start) => &input[start + 4..],
        None if version_led(input) => input.trim_start(),
        None => return Err("not a CEF message (no \"CEF:\")".into()),
    };
    let parts = split_unescaped(body, '|', 8);
    if parts.len() < 7 {
        return Err(format!("CEF header has {} of 7 fields", parts.len().min(7)));
    }
    let mut out = Map::new();
    let mut h = Vec::with_capacity(7);
    for (name, raw) in HEADERS.iter().zip(&parts) {
        h.push(header(&mut out, name, raw, bounds)?);
    }
    if !h[0].bytes().all(|b| b.is_ascii_digit()) || h[0].is_empty() {
        return Err("CEF version is not a number".into());
    }
    if let Some(n) = severity_number(&h[6]) {
        out.insert("severity_number".into(), n.into());
    }
    out.insert("device_kind".into(), device_kind(&h[1], &h[2]).into());
    let ext = match parts.get(7) {
        Some(e) => extension(e, bounds)?,
        None => Map::new(),
    };
    let time = ["rt", "end", "start"]
        .iter()
        .find_map(|k| ext.get(*k).and_then(Value::as_str).and_then(device_time));
    if let Some(t) = time {
        out.insert("time".into(), rfc3339(t).into());
    }
    out.insert("ext".into(), Value::Object(ext));
    Ok(out)
}

fn version_led(s: &str) -> bool {
    let s = s.trim_start();
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    (1..=3).contains(&digits) && s.as_bytes().get(digits) == Some(&b'|')
}

fn severity_number(s: &str) -> Option<u64> {
    match s.trim() {
        "Unknown" => None,
        "Low" => Some(3),
        "Medium" => Some(6),
        "High" => Some(8),
        "Very-High" => Some(10),
        n => n.parse::<u64>().ok().filter(|n| *n <= 10),
    }
}

fn key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '[' | ']')
}

fn extension(s: &str, bounds: &Bounds) -> Result<Map<String, Value>, String> {
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let bytes = s.as_bytes();
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c != '=' {
            continue;
        }
        let mut k = i;
        while k > 0 && key_char(bytes[k - 1] as char) {
            k -= 1;
        }
        let at_boundary = k == 0 || bytes[k - 1] == b' ';
        if k < i && at_boundary {
            starts.push((k, i));
            if starts.len() > bounds.max_keys {
                return Err(format!(
                    "CEF extension has more than {} keys",
                    bounds.max_keys
                ));
            }
        }
    }
    let mut out = Map::new();
    for (n, (k, eq)) in starts.iter().enumerate() {
        let key = &s[*k..*eq];
        bounded(key, bounds.max_key_bytes, "CEF extension key")?;
        let end = match starts.get(n + 1) {
            Some((next_k, _)) => next_k.saturating_sub(1).max(eq + 1),
            None => s.len(),
        };
        let raw = &s[eq + 1..end.max(eq + 1)];
        let value = unescape(raw.trim_end());
        bounded(&value, bounds.max_value_bytes, "CEF extension value")?;
        out.insert(key.to_owned(), Value::String(value));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(s: &str) -> Value {
        Value::Object(parse(s, &Bounds::default()).unwrap())
    }

    #[test]
    fn header_extension_and_escapes() {
        let v = p(
            r"<134>Dec 12 06:00:00 fw1 CEF:0|Acme\|Corp|Fire Wall|1.0|100|Port scan detected|7|src=10.0.0.1 dst=192.0.2.9 spt=51000 dpt=443 msg=a=b\=c with spaces\\ and\nnewline suser=bob rt=1765519200123",
        );
        assert_eq!(v["device_vendor"], json!("Acme|Corp"));
        assert_eq!(v["device_product"], json!("Fire Wall"));
        assert_eq!(v["signature_id"], json!("100"));
        assert_eq!(v["severity_number"], json!(7));
        assert_eq!(v["device_kind"], json!("acme_corp.fire_wall"));
        assert_eq!(v["time"], json!("2025-12-12T06:00:00.123Z"));
        let ext = &v["ext"];
        assert_eq!(ext["src"], json!("10.0.0.1"));
        assert_eq!(ext["dpt"], json!("443"));
        assert_eq!(ext["msg"], json!("a=b=c with spaces\\ and\nnewline"));
        assert_eq!(ext["suser"], json!("bob"));
    }

    #[test]
    fn severities_and_malformed_input() {
        assert_eq!(p("CEF:0|a|b|c|d|e|High|")["severity_number"], json!(8));
        assert!(
            p("CEF:0|a|b|c|d|e|Unknown|")
                .get("severity_number")
                .is_none()
        );
        assert!(parse("CEF:0|a|b|c", &Bounds::default()).is_err());
        assert!(parse("no cef here", &Bounds::default()).is_err());
        assert_eq!(
            p("0|a|b|c|d|e|1|src=1.2.3.4")["ext"]["src"],
            json!("1.2.3.4")
        );
        assert!(parse("CEF:x|a|b|c|d|e|1|", &Bounds::default()).is_err());
        let many: String = (0..300).map(|i| format!("k{i}=v ")).collect();
        let tight = Bounds {
            max_keys: 10,
            ..Bounds::default()
        };
        assert!(parse(&format!("CEF:0|a|b|c|d|e|1|{many}"), &tight).is_err());
    }
}
