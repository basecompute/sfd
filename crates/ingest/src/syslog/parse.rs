//! Syslog message parsing: RFC 5424, RFC 3164 (BSD), and an "unparsed" fallback.

use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, SecondsFormat, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];
const SEVERITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const MAX_SD_ELEMENTS: usize = 64;
const MAX_SD_PARAMS: usize = 256;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HostnamePolicy {
    #[default]
    Auto,
    Present,
    Absent,
}

/// RFC 3164 interpretation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Rfc3164Options {
    /// Fixed UTC offset for BSD timestamps, `+HH:MM` / `-HH:MM` (IANA zones are not
    /// supported: their offset depends on the date, which a BSD timestamp lacks).
    pub timezone: String,
    /// auto (default): the token after the timestamp is the hostname unless it looks like a
    /// tag. present / absent force it.
    pub hostname: HostnamePolicy,
    /// A BSD timestamp is placed in the receive year, or the year before if that would be more
    /// than this many hours in the future.
    pub future_tolerance_hours: u32,
}

impl Default for Rfc3164Options {
    fn default() -> Self {
        Self {
            timezone: "+00:00".into(),
            hostname: HostnamePolicy::Auto,
            future_tolerance_hours: 24,
        }
    }
}

impl Rfc3164Options {
    pub(crate) fn offset(&self) -> Result<FixedOffset, String> {
        parse_offset(&self.timezone).ok_or_else(|| {
            format!(
                "rfc3164.timezone {:?} is not +HH:MM / -HH:MM",
                self.timezone
            )
        })
    }
}

fn parse_offset(s: &str) -> Option<FixedOffset> {
    if s == "Z" || s == "UTC" {
        return FixedOffset::east_opt(0);
    }
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    let (h, m) = rest.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (i32, i32) = (h.parse().ok()?, m.parse().ok()?);
    if h > 23 || m > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (h * 3600 + m * 60))
}

/// Parsing options (a resolved [`Rfc3164Options`]).
#[derive(Debug, Clone)]
pub struct ParseOptions {
    pub timezone: FixedOffset,
    pub hostname: HostnamePolicy,
    pub future_tolerance_hours: u32,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            timezone: FixedOffset::east_opt(0).expect("zero offset"),
            hostname: HostnamePolicy::Auto,
            future_tolerance_hours: 24,
        }
    }
}

impl TryFrom<&Rfc3164Options> for ParseOptions {
    type Error = String;
    fn try_from(o: &Rfc3164Options) -> Result<Self, String> {
        Ok(Self {
            timezone: o.offset()?,
            hostname: o.hostname,
            future_tolerance_hours: o.future_tolerance_hours,
        })
    }
}

fn utc(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

/// Parses one syslog message (a datagram or a framed TCP message, without its framing).
pub fn parse_message(raw: &[u8], received_at: DateTime<Utc>, opts: &ParseOptions) -> Value {
    let raw = trim_trailer(raw);
    let mut rec = Map::new();
    let Some((pri, rest)) = parse_pri(raw) else {
        unparsed(&mut rec, raw);
        return Value::Object(rec);
    };
    rec.insert("facility".into(), (pri / 8).into());
    rec.insert("severity".into(), (pri % 8).into());
    rec.insert(
        "facility_name".into(),
        FACILITIES[(pri / 8) as usize].into(),
    );
    rec.insert(
        "severity_name".into(),
        SEVERITIES[(pri % 8) as usize].into(),
    );
    if rest.starts_with(b"1 ") {
        let mut r = rec.clone();
        if rfc5424(&mut r, &rest[2..]).is_some() {
            return Value::Object(r);
        }
    }
    let mut r = rec.clone();
    if rfc3164(&mut r, rest, received_at, opts).is_some() {
        return Value::Object(r);
    }
    unparsed(&mut rec, rest);
    Value::Object(rec)
}

fn trim_trailer(mut b: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = b.split_last() {
        if matches!(last, b'\n' | b'\r' | 0) {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn parse_pri(b: &[u8]) -> Option<(u8, &[u8])> {
    if b.first()? != &b'<' {
        return None;
    }
    let end = b.iter().take(5).position(|c| *c == b'>')?;
    let digits = &b[1..end];
    if digits.is_empty()
        || digits.len() > 3
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits[0] == b'0')
    {
        return None;
    }
    let n: u16 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    (n <= 191).then_some((n as u8, &b[end + 1..]))
}

fn text(b: &[u8], rec: &mut Map<String, Value>) -> String {
    let b = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
    match std::str::from_utf8(b) {
        Ok(s) => s.to_owned(),
        Err(_) => {
            rec.insert("invalid_utf8".into(), true.into());
            String::from_utf8_lossy(b).into_owned()
        }
    }
}

fn unparsed(rec: &mut Map<String, Value>, rest: &[u8]) {
    rec.retain(|k, _| {
        matches!(
            k.as_str(),
            "facility" | "severity" | "facility_name" | "severity_name"
        )
    });
    rec.insert("format".into(), "unparsed".into());
    let m = text(rest, rec);
    rec.insert("message".into(), m.into());
}

fn token(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = b.iter().position(|c| *c == b' ')?;
    Some((&b[..i], &b[i + 1..]))
}

fn header_field(rec: &mut Map<String, Value>, key: &str, v: &[u8], max: usize) -> Option<()> {
    if v.is_empty() || v.len() > max || !v.iter().all(|c| (33..=126).contains(c)) {
        return None;
    }
    if v != b"-" {
        rec.insert(key.into(), std::str::from_utf8(v).ok()?.into());
    }
    Some(())
}

fn rfc5424(rec: &mut Map<String, Value>, b: &[u8]) -> Option<()> {
    rec.insert("format".into(), "rfc5424".into());
    let (ts, b) = token(b)?;
    if ts != b"-" {
        let t = DateTime::parse_from_rfc3339(std::str::from_utf8(ts).ok()?).ok()?;
        rec.insert("timestamp".into(), utc(t.with_timezone(&Utc)).into());
    }
    let (host, b) = token(b)?;
    header_field(rec, "hostname", host, 255)?;
    let (app, b) = token(b)?;
    header_field(rec, "app_name", app, 48)?;
    let (proc_, b) = token(b)?;
    header_field(rec, "procid", proc_, 128)?;
    let (msgid, b) = token(b)?;
    header_field(rec, "msgid", msgid, 32)?;
    let (sd, rest) = structured_data(b)?;
    if let Some(sd) = sd {
        rec.insert("structured_data".into(), Value::Object(sd));
    }
    match rest.split_first() {
        None => {}
        Some((b' ', msg)) => {
            let m = text(msg, rec);
            rec.insert("message".into(), m.into());
        }
        Some(_) => return None,
    }
    Some(())
}

#[allow(clippy::type_complexity)]
fn structured_data(b: &[u8]) -> Option<(Option<Map<String, Value>>, &[u8])> {
    if let Some(rest) = b.strip_prefix(b"-") {
        return Some((None, rest));
    }
    let mut out = Map::new();
    let mut i = 0;
    let mut elements = 0;
    let mut params = 0;
    while b.get(i) == Some(&b'[') {
        elements += 1;
        if elements > MAX_SD_ELEMENTS {
            return None;
        }
        i += 1;
        let start = i;
        while i < b.len() && !matches!(b[i], b' ' | b']') {
            i += 1;
        }
        let id = sd_name(&b[start..i])?;
        let elem = out.entry(id).or_insert_with(|| Value::Object(Map::new()));
        loop {
            match b.get(i)? {
                b']' => {
                    i += 1;
                    break;
                }
                b' ' => {
                    i += 1;
                    let start = i;
                    while i < b.len() && b[i] != b'=' {
                        i += 1;
                    }
                    let name = sd_name(&b[start..i])?;
                    i += 1;
                    if b.get(i)? != &b'"' {
                        return None;
                    }
                    i += 1;
                    let mut value = Vec::new();
                    loop {
                        match b.get(i)? {
                            b'\\' if matches!(b.get(i + 1), Some(b'"' | b'\\' | b']')) => {
                                value.push(b[i + 1]);
                                i += 2;
                            }
                            b'"' => {
                                i += 1;
                                break;
                            }
                            c => {
                                value.push(*c);
                                i += 1;
                            }
                        }
                    }
                    params += 1;
                    if params > MAX_SD_PARAMS {
                        return None;
                    }
                    let value = Value::String(String::from_utf8_lossy(&value).into_owned());
                    let Value::Object(m) = elem else { return None };
                    match m.get_mut(&name) {
                        None => {
                            m.insert(name, value);
                        }
                        Some(Value::Array(a)) => a.push(value),
                        Some(prev) => {
                            let first = prev.take();
                            *prev = Value::Array(vec![first, value]);
                        }
                    }
                }
                _ => return None,
            }
        }
    }
    if elements == 0 {
        return None;
    }
    Some((Some(out), &b[i..]))
}

fn sd_name(b: &[u8]) -> Option<String> {
    let ok = !b.is_empty()
        && b.len() <= 32
        && b.iter()
            .all(|c| (33..=126).contains(c) && !matches!(c, b'=' | b']' | b'"'));
    ok.then(|| String::from_utf8_lossy(b).into_owned())
}

fn rfc3164(
    rec: &mut Map<String, Value>,
    b: &[u8],
    received_at: DateTime<Utc>,
    opts: &ParseOptions,
) -> Option<()> {
    rec.insert("format".into(), "rfc3164".into());
    let (t, rest) = bsd_timestamp(b, received_at, opts).or_else(|| iso_timestamp(b))?;
    rec.insert("timestamp".into(), utc(t).into());
    let mut rest = rest;
    let host_present = match opts.hostname {
        HostnamePolicy::Present => true,
        HostnamePolicy::Absent => false,
        HostnamePolicy::Auto => match token(rest) {
            Some((tok, _)) => !looks_like_tag(tok),
            None => false,
        },
    };
    if host_present {
        let (host, r) = token(rest)?;
        if host.is_empty() || host.len() > 255 || !host.iter().all(|c| (33..=126).contains(c)) {
            return None;
        }
        rec.insert("hostname".into(), std::str::from_utf8(host).ok()?.into());
        rest = r;
    }
    if let Some((tag, pid, msg)) = tag(rest) {
        rec.insert("app_name".into(), tag.into());
        if let Some(p) = pid {
            rec.insert("procid".into(), p.into());
        }
        rest = msg;
    }
    let m = text(rest, rec);
    rec.insert("message".into(), m.into());
    Some(())
}

fn looks_like_tag(tok: &[u8]) -> bool {
    tok.ends_with(b":") || (tok.contains(&b'[') && tok.ends_with(b"]:"))
}

fn tag(b: &[u8]) -> Option<(String, Option<String>, &[u8])> {
    let end = b.iter().take(64).position(|c| *c == b':')?;
    let head = &b[..end];
    let (name, pid) = match head.iter().position(|c| *c == b'[') {
        Some(i) if head.ends_with(b"]") => (&head[..i], Some(&head[i + 1..head.len() - 1])),
        Some(_) => return None,
        None => (head, None),
    };
    let ok = |s: &[u8]| !s.is_empty() && s.iter().all(|c| (33..=126).contains(c) && *c != b'[');
    if !ok(name) || pid.is_some_and(|p| !ok(p)) {
        return None;
    }
    let msg = &b[end + 1..];
    let msg = msg.strip_prefix(b" ").unwrap_or(msg);
    Some((
        String::from_utf8_lossy(name).into_owned(),
        pid.map(|p| String::from_utf8_lossy(p).into_owned()),
        msg,
    ))
}

fn bsd_timestamp<'a>(
    b: &'a [u8],
    received_at: DateTime<Utc>,
    opts: &ParseOptions,
) -> Option<(DateTime<Utc>, &'a [u8])> {
    if b.len() < 16 || b[15] != b' ' {
        return None;
    }
    let s = std::str::from_utf8(&b[..15]).ok()?;
    let month = MONTHS.iter().position(|m| *m == &s[..3])? as u32 + 1;
    if &s[3..4] != " " {
        return None;
    }
    let day: u32 = s[4..6].trim_start().parse().ok()?;
    if &s[6..7] != " " || &s[9..10] != ":" || &s[12..13] != ":" {
        return None;
    }
    let (h, m, sec): (u32, u32, u32) = (
        s[7..9].parse().ok()?,
        s[10..12].parse().ok()?,
        s[13..15].parse().ok()?,
    );
    let local_now = received_at.with_timezone(&opts.timezone);
    let resolve = |year: i32| {
        NaiveDate::from_ymd_opt(year, month, day)?
            .and_hms_opt(h, m, sec)
            .and_then(|n| opts.timezone.from_local_datetime(&n).single())
            .map(|t| t.with_timezone(&Utc))
    };
    let tolerance = chrono::Duration::hours(i64::from(opts.future_tolerance_hours));
    let t = match resolve(local_now.year()) {
        Some(t) if t <= received_at + tolerance => t,
        _ => resolve(local_now.year() - 1)?,
    };
    Some((t, &b[16..]))
}

fn iso_timestamp(b: &[u8]) -> Option<(DateTime<Utc>, &[u8])> {
    let (ts, rest) = token(b)?;
    let t = DateTime::parse_from_rfc3339(std::str::from_utf8(ts).ok()?).ok()?;
    Some((t.with_timezone(&Utc), rest))
}

#[cfg(test)]
mod tests;
