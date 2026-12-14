//! Device timestamps as CEF (`rt`, `start`, `end`) and LEEF (`devTime` + `devTimeFormat`) carry
//! them.

use chrono::{DateTime, NaiveDateTime, SecondsFormat, TimeZone, Utc};

/// RFC 3339 (UTC, `Z`) for the output records.
pub(crate) fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

pub(crate) fn device_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let n: i64 = s.parse().ok()?;
        return if s.len() >= 12 {
            Utc.timestamp_millis_opt(n).single()
        } else {
            Utc.timestamp_opt(n, 0).single()
        };
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    let (body, offset) = split_zone(s);
    for f in [
        "%b %d %Y %H:%M:%S%.f",
        "%b %d %Y %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
    ] {
        if let Ok(n) = NaiveDateTime::parse_from_str(body, f) {
            return Some(Utc.from_utc_datetime(&n) - chrono::TimeDelta::seconds(offset));
        }
    }
    None
}

fn split_zone(s: &str) -> (&str, i64) {
    for z in [" UTC", " GMT", "Z", " Z"] {
        if let Some(b) = s.strip_suffix(z) {
            return (b.trim_end(), 0);
        }
    }
    let bytes = s.as_bytes();
    for len in [6usize, 5] {
        if bytes.len() > len {
            let tail = &s[s.len() - len..];
            let sign = match tail.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => continue,
            };
            let digits: String = tail[1..].chars().filter(|c| *c != ':').collect();
            if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) {
                let h: i64 = digits[..2].parse().unwrap_or(0);
                let m: i64 = digits[2..].parse().unwrap_or(0);
                return (s[..s.len() - len].trim_end(), sign * (h * 3600 + m * 60));
            }
        }
    }
    (s, 0)
}

pub(crate) fn java_time(value: &str, format: Option<&str>) -> Option<DateTime<Utc>> {
    if let Some(f) = format
        && let Some(chrono_fmt) = java_to_chrono(f)
    {
        let (body, offset) = if chrono_fmt.ends_with("ZONE") {
            split_zone(value.trim())
        } else {
            (value.trim(), 0)
        };
        let fmt = chrono_fmt.trim_end_matches("ZONE").trim_end();
        if let Ok(n) = NaiveDateTime::parse_from_str(body, fmt) {
            return Some(Utc.from_utc_datetime(&n) - chrono::TimeDelta::seconds(offset));
        }
    }
    device_time(value)
}

fn java_to_chrono(f: &str) -> Option<String> {
    if f.len() > 64 {
        return None;
    }
    let mut out = String::new();
    let chars: Vec<char> = f.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let mut n = 1;
        while i + n < chars.len() && chars[i + n] == c {
            n += 1;
        }
        match (c, n) {
            ('y', 4) => out.push_str("%Y"),
            ('y', 2) => out.push_str("%y"),
            ('M', 2) => out.push_str("%m"),
            ('M', 3) => out.push_str("%b"),
            ('d', 2) => out.push_str("%d"),
            ('H', 2) => out.push_str("%H"),
            ('m', 2) => out.push_str("%M"),
            ('s', 2) => out.push_str("%S"),
            ('S', 3) => out.push_str("%3f"),
            ('z' | 'Z' | 'X', _) => {
                if i + n != chars.len() {
                    return None;
                }
                out.push_str("ZONE");
            }
            ('\'', 1) => {
                let end = chars[i + 1..].iter().position(|c| *c == '\'')?;
                out.extend(&chars[i + 1..i + 1 + end]);
                i += end + 2;
                continue;
            }
            (c, _) if !c.is_ascii_alphabetic() => {
                for _ in 0..n {
                    if c == '%' {
                        out.push_str("%%");
                    } else {
                        out.push(c);
                    }
                }
            }
            _ => return None,
        }
        i += n;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_times() {
        let t = |s: &str| device_time(s).map(rfc3339);
        assert_eq!(
            t("1765519200123").as_deref(),
            Some("2025-12-12T06:00:00.123Z")
        );
        assert_eq!(t("1765519200").as_deref(), Some("2025-12-12T06:00:00Z"));
        assert_eq!(
            t("Dec 12 2025 06:00:00").as_deref(),
            Some("2025-12-12T06:00:00Z")
        );
        assert_eq!(
            t("Dec 12 2025 06:00:00.250 UTC").as_deref(),
            Some("2025-12-12T06:00:00.250Z")
        );
        assert_eq!(
            t("Dec 12 2025 08:00:00 +02:00").as_deref(),
            Some("2025-12-12T06:00:00Z")
        );
        assert_eq!(
            t("2025-12-12T06:00:00Z").as_deref(),
            Some("2025-12-12T06:00:00Z")
        );
        assert_eq!(t("yesterday"), None);
    }

    #[test]
    fn java_formats() {
        let t = |v: &str, f: &str| java_time(v, Some(f)).map(rfc3339);
        assert_eq!(
            t("2025-12-12 06:00:00.500", "yyyy-MM-dd HH:mm:ss.SSS").as_deref(),
            Some("2025-12-12T06:00:00.500Z")
        );
        assert_eq!(
            t("Dec 12 2025 07:00:00 +0100", "MMM dd yyyy HH:mm:ss Z").as_deref(),
            Some("2025-12-12T06:00:00Z")
        );
        assert_eq!(
            t("2025-12-12T06:00:00", "yyyy-MM-dd'T'HH:mm:ss").as_deref(),
            Some("2025-12-12T06:00:00Z")
        );
        assert_eq!(
            t("1765519200000", "EEE, d MMM").as_deref(),
            Some("2025-12-12T06:00:00Z")
        );
    }
}
