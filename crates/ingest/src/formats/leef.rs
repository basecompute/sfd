//! IBM QRadar Log Event Extended Format.

use serde_json::{Map, Value};

use super::time::{java_time, rfc3339};
use super::{Bounds, bounded, device_kind, header, split_unescaped, unescape, unescape_with};

/// Parses one LEEF message.
pub fn parse(input: &str, bounds: &Bounds) -> Result<Map<String, Value>, String> {
    bounded(input, bounds.max_input_bytes, "LEEF message")?;
    let body = match input.find("LEEF:") {
        Some(start) => &input[start + 5..],
        None => {
            let t = input.trim_start();
            let head = t.split('|').next().unwrap_or("");
            let version_like = t.contains('|')
                && (1..=5).contains(&head.len())
                && head.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && head.bytes().next().is_some_and(|b| b.is_ascii_digit());
            if version_like {
                t
            } else {
                return Err("not a LEEF message (no \"LEEF:\")".into());
            }
        }
    };
    let version_end = body.find('|').ok_or("LEEF header is incomplete")?;
    let version = body[..version_end].trim();
    let v2 = match version {
        "1.0" | "1" => false,
        "2.0" | "2" => true,
        other => {
            return Err(format!(
                "unsupported LEEF version {:?}",
                other.chars().take(16).collect::<String>()
            ));
        }
    };
    let fields = if v2 { 7 } else { 6 };
    let parts = split_unescaped(body, '|', fields);
    if parts.len() < fields - 1 {
        return Err(format!(
            "LEEF header has {} of {} fields",
            parts.len(),
            fields - 1
        ));
    }
    let mut out = Map::new();
    out.insert("version".into(), Value::String(version.to_owned()));
    let vendor = header(&mut out, "vendor", parts[1], bounds)?;
    let product = header(&mut out, "product", parts[2], bounds)?;
    header(&mut out, "product_version", parts[3], bounds)?;
    header(&mut out, "event_id", parts[4], bounds)?;
    out.insert("device_kind".into(), device_kind(&vendor, &product).into());
    let (delimiter, attrs) = if v2 {
        let d = delimiter(parts.get(5).copied().unwrap_or(""))?;
        (d, parts.get(6).copied().unwrap_or(""))
    } else {
        ('\t', parts.get(5).copied().unwrap_or(""))
    };
    let attrs = attributes(attrs, delimiter, bounds)?;
    let format = attrs.get("devTimeFormat").and_then(Value::as_str);
    if let Some(t) = attrs
        .get("devTime")
        .and_then(Value::as_str)
        .and_then(|t| java_time(t, format))
    {
        out.insert("time".into(), rfc3339(t).into());
    }
    out.insert("attrs".into(), Value::Object(attrs));
    Ok(out)
}

fn delimiter(raw: &str) -> Result<char, String> {
    let r = raw.trim();
    if r.is_empty() {
        return Ok('\t');
    }
    let hex = r
        .strip_prefix("\\x")
        .or_else(|| r.strip_prefix("0x"))
        .or_else(|| r.strip_prefix("x"))
        .filter(|h| !h.is_empty() && h.len() <= 4 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    if let Some(h) = hex {
        let n = u32::from_str_radix(h, 16).map_err(|e| e.to_string())?;
        return char::from_u32(n)
            .filter(|c| *c != '=' && *c != '\\')
            .ok_or_else(|| "LEEF delimiter is not usable".to_owned());
    }
    let mut chars = r.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c != '=' && c != '\\' => Ok(c),
        _ => Err("LEEF delimiter must be one character or its hex code".into()),
    }
}

fn attributes(s: &str, delimiter: char, bounds: &Bounds) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for pair in split_unescaped(s, delimiter, usize::MAX) {
        if pair.trim().is_empty() {
            continue;
        }
        let kv = split_unescaped(pair, '=', 2);
        let [k, v] = kv.as_slice() else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        bounded(key, bounds.max_key_bytes, "LEEF attribute key")?;
        let value = unescape_with(v, delimiter);
        bounded(&value, bounds.max_value_bytes, "LEEF attribute value")?;
        out.insert(unescape(key), Value::String(value));
        if out.len() > bounds.max_keys {
            return Err(format!(
                "LEEF message has more than {} attributes",
                bounds.max_keys
            ));
        }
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
    fn leef_1_uses_tabs() {
        let v = p(
            "<13>Dec 12 06:00:00 qr LEEF:1.0|IBM|QRadar|7.5|Login\\|Failure|src=10.0.0.5\tusrName=alice\tdevTime=Dec 12 2025 06:00:00\tmsg=a\\=b",
        );
        assert_eq!(v["vendor"], json!("IBM"));
        assert_eq!(v["event_id"], json!("Login|Failure"));
        assert_eq!(v["device_kind"], json!("ibm.qradar"));
        assert_eq!(v["attrs"]["usrName"], json!("alice"));
        assert_eq!(v["attrs"]["msg"], json!("a=b"));
        assert_eq!(v["time"], json!("2025-12-12T06:00:00Z"));
    }

    #[test]
    fn leef_2_delimiters() {
        let v = p(
            "LEEF:2.0|Lancope|StealthWatch|1.0|41|^|src=10.0.0.5^dst=192.0.2.1^sev=5^devTime=2025-12-12 06:00:00.250^devTimeFormat=yyyy-MM-dd HH:mm:ss.SSS",
        );
        assert_eq!(v["attrs"]["dst"], json!("192.0.2.1"));
        assert_eq!(v["time"], json!("2025-12-12T06:00:00.250Z"));
        let v = p("LEEF:2.0|V|P|1|E|0x7c|a=1|b=2");
        assert_eq!(v["attrs"]["b"], json!("2"));
        let v = p("LEEF:2.0|V|P|1|E|x09|a=1\tb=x\\\ty");
        assert_eq!(v["attrs"]["b"], json!("x\ty"));
        assert!(parse("LEEF:3.0|V|P|1|E|a=1", &Bounds::default()).is_err());
        assert!(parse("LEEF:2.0|V|P|1|E|==|a=1", &Bounds::default()).is_err());
        assert!(parse("LEEF:1.0|V|P", &Bounds::default()).is_err());
        assert_eq!(p("1.0|V|P|1|E|a=1")["attrs"]["a"], json!("1"));
    }
}
