//! Dataset parsers: bytes in the real formats to bounded [`NewKnowledgeRecord`]s.

use serde_json::{Map, Value, json};
use sfd_contracts::Classification;
use sfd_contracts::indicator::{Indicator, IndicatorKind};
use sfd_contracts::text::neutralise_bounded;
use sfd_state::NewKnowledgeRecord;
use std::collections::BTreeMap;

use crate::config::{FileFormat, FormatConfig, SourceConfig, SourceKind};

pub const MAX_DESCRIPTION_CHARS: usize = 1200;
pub const MAX_FIELD_CHARS: usize = 200;
pub const MAX_RUNBOOK_CHARS: usize = 16_000;
pub const MAX_RUNBOOKS: usize = 256;
pub const MAX_RUNBOOK_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("not valid JSON: {0}")]
    Json(String),
    #[error("not valid UTF-8")]
    Utf8,
    #[error("unexpected shape: {0}")]
    Shape(String),
    #[error("the dataset holds more than {0} records")]
    TooManyRecords(u32),
    #[error("{0}")]
    Format(String),
}

type Result<T> = std::result::Result<T, ParseError>;

pub fn clean(s: &str, max: usize) -> String {
    neutralise_bounded(s.trim(), max).into_owned()
}

pub fn clean_value(v: &Value, max_chars: usize, depth: usize) -> Value {
    if depth > 4 {
        return Value::String("…[truncated: nested too deep]".into());
    }
    match v {
        Value::String(s) => Value::String(clean(s, max_chars)),
        Value::Array(a) => Value::Array(
            a.iter()
                .take(16)
                .map(|x| clean_value(x, max_chars, depth + 1))
                .collect(),
        ),
        Value::Object(m) => Value::Object(
            m.iter()
                .take(32)
                .map(|(k, x)| (clean(k, 64), clean_value(x, max_chars, depth + 1)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn json(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|e| ParseError::Json(e.to_string()))
}

fn text(bytes: &[u8]) -> Result<&str> {
    let s = std::str::from_utf8(bytes).map_err(|_| ParseError::Utf8)?;
    Ok(s.strip_prefix('\u{feff}').unwrap_or(s))
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn push(out: &mut Vec<NewKnowledgeRecord>, r: NewKnowledgeRecord, max: u32) -> Result<()> {
    if out.len() >= max as usize {
        return Err(ParseError::TooManyRecords(max));
    }
    out.push(r);
    Ok(())
}

fn record(
    kind: &str,
    key: String,
    lookup_keys: Vec<String>,
    data: Value,
    class: Classification,
) -> NewKnowledgeRecord {
    NewKnowledgeRecord {
        kind: kind.into(),
        key,
        lookup_keys,
        data,
        classification: class,
    }
}

fn attack_ref(o: &Value) -> Option<(String, Option<String>)> {
    o.get("external_references")?
        .as_array()?
        .iter()
        .find(|r| s(r, "source_name") == Some("mitre-attack"))
        .and_then(|r| {
            Some((
                s(r, "external_id")?.to_ascii_uppercase(),
                s(r, "url").map(|u| clean(u, MAX_FIELD_CHARS)),
            ))
        })
}

fn retired(o: &Value) -> bool {
    o.get("revoked").and_then(Value::as_bool) == Some(true)
        || o.get("x_mitre_deprecated").and_then(Value::as_bool) == Some(true)
}

pub fn mitre_attack(
    bytes: &[u8],
    class: Classification,
    max: u32,
) -> Result<Vec<NewKnowledgeRecord>> {
    let doc = json(bytes)?;
    if s(&doc, "type") != Some("bundle") {
        return Err(ParseError::Shape(
            "not a STIX bundle (`type: bundle`)".into(),
        ));
    }
    let objects = doc
        .get("objects")
        .and_then(Value::as_array)
        .ok_or_else(|| ParseError::Shape("the bundle has no `objects` list".into()))?;
    let mut mitigations: BTreeMap<&str, (String, String)> = BTreeMap::new();
    for o in objects {
        if s(o, "type") == Some("course-of-action")
            && !retired(o)
            && let (Some(id), Some((ext, _)), Some(name)) =
                (s(o, "id"), attack_ref(o), s(o, "name"))
        {
            mitigations.insert(id, (ext, clean(name, MAX_FIELD_CHARS)));
        }
    }
    let mut mitigates: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for o in objects {
        if s(o, "type") == Some("relationship")
            && s(o, "relationship_type") == Some("mitigates")
            && !retired(o)
            && let (Some(src), Some(dst)) = (s(o, "source_ref"), s(o, "target_ref"))
            && let Some((id, name)) = mitigations.get(src)
        {
            let v = mitigates.entry(dst).or_default();
            if v.len() < 8 {
                v.push(json!({"id": id, "name": name}));
            }
        }
    }
    let mut out = Vec::new();
    for o in objects {
        if retired(o) {
            continue;
        }
        let (Some(name), Some((ext, url))) = (s(o, "name"), attack_ref(o)) else {
            continue;
        };
        let name = clean(name, MAX_FIELD_CHARS);
        let description = s(o, "description").map(|d| clean(d, MAX_DESCRIPTION_CHARS));
        match s(o, "type") {
            Some("attack-pattern") => {
                let tactics: Vec<String> = o
                    .get("kill_chain_phases")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter(|p| s(p, "kill_chain_name") == Some("mitre-attack"))
                            .filter_map(|p| s(p, "phase_name"))
                            .take(8)
                            .map(|p| clean(p, 64))
                            .collect()
                    })
                    .unwrap_or_default();
                let platforms: Vec<String> = o
                    .get("x_mitre_platforms")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .take(16)
                            .map(|p| clean(p, 64))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut m = mitigates
                    .get(s(o, "id").unwrap_or_default())
                    .cloned()
                    .unwrap_or_default();
                m.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
                push(
                    &mut out,
                    record(
                        "technique",
                        ext.clone(),
                        vec![format!("name:{}", name.to_lowercase())],
                        json!({
                            "id": ext,
                            "name": name,
                            "description": description,
                            "tactics": tactics,
                            "platforms": platforms,
                            "is_subtechnique": o.get("x_mitre_is_subtechnique").and_then(Value::as_bool).unwrap_or(false),
                            "mitigations": m,
                            "url": url,
                        }),
                        class,
                    ),
                    max,
                )?;
            }
            Some("x-mitre-tactic") => push(
                &mut out,
                record(
                    "tactic",
                    ext.clone(),
                    s(o, "x_mitre_shortname")
                        .map(|n| vec![format!("name:{}", n.to_lowercase())])
                        .unwrap_or_default(),
                    json!({"id": ext, "name": name, "description": description, "url": url}),
                    class,
                ),
                max,
            )?,
            Some("course-of-action") => push(
                &mut out,
                record(
                    "mitigation",
                    ext.clone(),
                    Vec::new(),
                    json!({"id": ext, "name": name, "description": description, "url": url}),
                    class,
                ),
                max,
            )?,
            _ => {}
        }
    }
    if out.is_empty() {
        return Err(ParseError::Shape(
            "the bundle holds no ATT&CK technique, tactic or mitigation".into(),
        ));
    }
    Ok(dedupe(out))
}

fn dedupe(mut v: Vec<NewKnowledgeRecord>) -> Vec<NewKnowledgeRecord> {
    let mut seen = std::collections::BTreeSet::new();
    v.retain(|r| seen.insert((r.kind.clone(), r.key.clone())));
    v
}

pub fn cisa_kev(bytes: &[u8], class: Classification, max: u32) -> Result<Vec<NewKnowledgeRecord>> {
    let doc = json(bytes)?;
    let list = doc
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ParseError::Shape("no `vulnerabilities` list (not a KEV catalogue)".into())
        })?;
    let version = s(&doc, "catalogVersion").map(|v| clean(v, 64));
    let mut out = Vec::new();
    for v in list {
        let id = s(v, "cveID")
            .and_then(|i| Indicator::parse_as(IndicatorKind::Cve, i))
            .ok_or_else(|| ParseError::Shape("a KEV entry has no valid `cveID`".into()))?;
        let f = |k: &str, n: usize| s(v, k).map(|x| clean(x, n));
        push(
            &mut out,
            record(
                "kev",
                id.value.clone(),
                Vec::new(),
                json!({
                    "cve": id.value,
                    "known_exploited": true,
                    "vendor": f("vendorProject", MAX_FIELD_CHARS),
                    "product": f("product", MAX_FIELD_CHARS),
                    "name": f("vulnerabilityName", MAX_FIELD_CHARS),
                    "date_added": f("dateAdded", 32),
                    "due_date": f("dueDate", 32),
                    "description": f("shortDescription", MAX_DESCRIPTION_CHARS),
                    "required_action": f("requiredAction", 600),
                    "known_ransomware_use": f("knownRansomwareCampaignUse", 32),
                    "catalogue_version": version,
                }),
                class,
            ),
            max,
        )?;
    }
    Ok(dedupe(out))
}

fn english(descriptions: Option<&Value>) -> Option<String> {
    let a = descriptions?.as_array()?;
    a.iter()
        .find(|d| s(d, "lang").is_some_and(|l| l.starts_with("en")))
        .or(a.first())
        .and_then(|d| s(d, "value"))
        .map(|d| clean(d, MAX_DESCRIPTION_CHARS))
}

fn cve5(v: &Value, class: Classification) -> Option<NewKnowledgeRecord> {
    let meta = v.get("cveMetadata")?;
    let id = Indicator::parse_as(IndicatorKind::Cve, s(meta, "cveId")?)?;
    let cna = v.get("containers").and_then(|c| c.get("cna"));
    let cvss = cna
        .and_then(|c| c.get("metrics"))
        .and_then(Value::as_array)
        .and_then(|m| {
            m.iter().find_map(|x| {
                ["cvssV4_0", "cvssV3_1", "cvssV3_0"]
                    .iter()
                    .find_map(|k| x.get(*k))
            })
        });
    let affected: Vec<Value> = cna
        .and_then(|c| c.get("affected"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(8)
                .map(|x| {
                    json!({
                        "vendor": s(x, "vendor").map(|t| clean(t, MAX_FIELD_CHARS)),
                        "product": s(x, "product").map(|t| clean(t, MAX_FIELD_CHARS)),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(record(
        "vulnerability",
        id.value.clone(),
        Vec::new(),
        json!({
            "cve": id.value,
            "state": s(meta, "state").map(|t| clean(t, 32)),
            "published": s(meta, "datePublished").map(|t| clean(t, 40)),
            "title": cna.and_then(|c| s(c, "title")).map(|t| clean(t, MAX_FIELD_CHARS)),
            "description": english(cna.and_then(|c| c.get("descriptions"))),
            "cvss_score": cvss.and_then(|c| c.get("baseScore")).and_then(Value::as_f64),
            "cvss_severity": cvss.and_then(|c| s(c, "baseSeverity")).map(|t| clean(t, 16)),
            "affected": affected,
        }),
        class,
    ))
}

fn nvd(v: &Value, class: Classification) -> Option<NewKnowledgeRecord> {
    let cve = v.get("cve")?;
    let id = Indicator::parse_as(IndicatorKind::Cve, s(cve, "id")?)?;
    let cvss = cve.get("metrics").and_then(|m| {
        ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30"]
            .iter()
            .find_map(|k| m.get(*k)?.as_array()?.first()?.get("cvssData"))
    });
    Some(record(
        "vulnerability",
        id.value.clone(),
        Vec::new(),
        json!({
            "cve": id.value,
            "state": s(cve, "vulnStatus").map(|t| clean(t, 32)),
            "published": s(cve, "published").map(|t| clean(t, 40)),
            "description": english(cve.get("descriptions")),
            "cvss_score": cvss.and_then(|c| c.get("baseScore")).and_then(Value::as_f64),
            "cvss_severity": cvss.and_then(|c| s(c, "baseSeverity")).map(|t| clean(t, 16)),
        }),
        class,
    ))
}

pub fn cve(bytes: &[u8], class: Classification, max: u32) -> Result<Vec<NewKnowledgeRecord>> {
    let doc = json(bytes)?;
    let mut out = Vec::new();
    let add = |r: Option<NewKnowledgeRecord>, out: &mut Vec<NewKnowledgeRecord>| -> Result<()> {
        match r {
            Some(r) => push(out, r, max),
            None => Err(ParseError::Shape(
                "an entry is neither a CVE JSON 5 record nor an NVD CVE item".into(),
            )),
        }
    };
    if doc.get("cveMetadata").is_some() {
        add(cve5(&doc, class), &mut out)?;
    } else if let Some(list) = doc.get("vulnerabilities").and_then(Value::as_array) {
        for v in list {
            add(nvd(v, class), &mut out)?;
        }
    } else if let Some(list) = doc.as_array() {
        for v in list {
            add(cve5(v, class), &mut out)?;
        }
    } else {
        return Err(ParseError::Shape(
            "not a CVE record, a list of CVE records or an NVD `vulnerabilities` document".into(),
        ));
    }
    if out.is_empty() {
        return Err(ParseError::Shape("the file holds no CVE record".into()));
    }
    Ok(dedupe(out))
}

pub fn csv_rows(text: &str, delimiter: char) -> Result<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut row_started = false;
    let mut chars = text.chars().peekable();
    let finish_row = |row: &mut Vec<String>, field: &mut String, rows: &mut Vec<Vec<String>>| {
        row.push(std::mem::take(field));
        let comment = row.first().is_some_and(|f| f.trim_start().starts_with('#'));
        let empty = row.len() == 1 && row[0].trim().is_empty();
        let r = std::mem::take(row);
        if !comment && !empty {
            rows.push(r);
        }
    };
    while let Some(c) = chars.next() {
        if field.len() > 4096 || row.len() > 256 {
            return Err(ParseError::Format(format!(
                "CSV row {}: a field over 4096 bytes or more than 256 fields",
                rows.len() + 1
            )));
        }
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => {
                in_quotes = true;
                row_started = true;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                finish_row(&mut row, &mut field, &mut rows);
                row_started = false;
            }
            c if c == delimiter => {
                row.push(std::mem::take(&mut field));
                row_started = true;
            }
            c => {
                field.push(c);
                row_started = true;
            }
        }
    }
    if in_quotes {
        return Err(ParseError::Format(
            "CSV: an unterminated quoted field".into(),
        ));
    }
    if row_started || !field.is_empty() || !row.is_empty() {
        finish_row(&mut row, &mut field, &mut rows);
    }
    Ok(rows)
}

enum Table {
    Csv {
        header: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Json(Vec<Value>),
}

impl Table {
    fn len(&self) -> usize {
        match self {
            Self::Csv { rows, .. } => rows.len(),
            Self::Json(v) => v.len(),
        }
    }

    fn get(&self, i: usize, column: &str) -> Option<String> {
        match self {
            Self::Csv { header, rows } => {
                let idx = header
                    .iter()
                    .position(|h| h.trim().eq_ignore_ascii_case(column))
                    .or_else(|| column.parse::<usize>().ok())?;
                rows.get(i)?.get(idx).map(|s| s.trim().to_owned())
            }
            Self::Json(items) => {
                let item = items.get(i)?;
                let v = if column.starts_with('/') {
                    item.pointer(column)?
                } else {
                    item.get(column)?
                };
                match v {
                    Value::String(s) => Some(s.trim().to_owned()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    Value::Array(a) => Some(
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(";"),
                    ),
                    _ => None,
                }
            }
        }
    }

    fn columns(&self) -> Vec<String> {
        match self {
            Self::Csv { header, .. } => header.clone(),
            Self::Json(items) => items
                .first()
                .and_then(Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default(),
        }
    }
}

fn format_of(f: &FormatConfig, file_name: &str) -> FileFormat {
    f.kind.unwrap_or_else(|| {
        let lower = file_name.to_ascii_lowercase();
        if lower.ends_with(".csv") {
            FileFormat::Csv
        } else if lower.ends_with(".json") {
            FileFormat::Json
        } else {
            FileFormat::Lines
        }
    })
}

fn table(bytes: &[u8], f: &FormatConfig, format: FileFormat) -> Result<Table> {
    match format {
        FileFormat::Json => {
            let doc = json(bytes)?;
            let items = match &f.items {
                Some(p) => doc.pointer(p).cloned().ok_or_else(|| {
                    ParseError::Shape(format!("nothing at the `items` pointer {p:?}"))
                })?,
                None => doc,
            };
            match items {
                Value::Array(a) => Ok(Table::Json(a)),
                _ => Err(ParseError::Shape("the items are not a JSON array".into())),
            }
        }
        FileFormat::Csv | FileFormat::Lines => {
            let mut rows = csv_rows(text(bytes)?, f.delimiter.unwrap_or(','))?;
            let header = if f.header.unwrap_or(true) && !rows.is_empty() {
                rows.remove(0)
            } else {
                Vec::new()
            };
            Ok(Table::Csv { header, rows })
        }
    }
}

pub fn indicator_feed(
    bytes: &[u8],
    cfg: &FormatConfig,
    file_name: &str,
    class: Classification,
    max: u32,
) -> Result<(Vec<NewKnowledgeRecord>, u64)> {
    let format = format_of(cfg, file_name);
    let mut out = Vec::new();
    let mut skipped = 0u64;
    let rec = |i: Indicator, attrs: Map<String, Value>| {
        record(
            "indicator",
            i.key(),
            Vec::new(),
            json!({"indicator": i.value, "kind": i.kind.as_str(), "attributes": attrs}),
            class,
        )
    };
    if format == FileFormat::Lines {
        for line in text(bytes)?.lines() {
            let line = line.split('#').next().unwrap_or_default();
            let Some(token) = line.split_whitespace().next() else {
                continue;
            };
            match Indicator::parse_hinted(token, true) {
                Some(i) if i.kind != IndicatorKind::Technique => {
                    push(&mut out, rec(i, Map::new()), max)?
                }
                _ => skipped += 1,
            }
        }
    } else {
        let t = table(bytes, cfg, format)?;
        let col = |name: &str| cfg.columns.get(name).cloned();
        let indicator_col = col("indicator").unwrap_or_else(|| "indicator".into());
        let kind_col = col("kind");
        for i in 0..t.len() {
            let Some(raw) = t.get(i, &indicator_col) else {
                skipped += 1;
                continue;
            };
            let kind = kind_col
                .as_ref()
                .and_then(|c| t.get(i, c))
                .and_then(|k| IndicatorKind::parse(&k.to_ascii_lowercase()));
            let parsed = match kind {
                Some(k) => Indicator::parse_as(k, &raw),
                None => Indicator::parse_hinted(&raw, true),
            };
            let Some(ind) = parsed.filter(|i| i.kind != IndicatorKind::Technique) else {
                skipped += 1;
                continue;
            };
            let mut attrs = Map::new();
            for (name, column) in cfg.columns.iter().take(16) {
                if name == "indicator" || name == "kind" {
                    continue;
                }
                if let Some(v) = t.get(i, column).filter(|v| !v.is_empty()) {
                    attrs.insert(clean(name, 64), Value::String(clean(&v, MAX_FIELD_CHARS)));
                }
            }
            push(&mut out, rec(ind, attrs), max)?;
        }
    }
    if out.is_empty() {
        return Err(ParseError::Shape(format!(
            "the feed holds no recognisable indicator ({skipped} row(s) skipped)"
        )));
    }
    Ok((dedupe(out), skipped))
}

pub fn asset_key(entity_type: &str, entity_id: &str) -> String {
    format!("{entity_type}:{entity_id}")
}

fn asset_record(
    entity_type: &str,
    entity_id: &str,
    get: &dyn Fn(&str) -> Option<String>,
    class: Classification,
) -> NewKnowledgeRecord {
    let f = |k: &str| {
        get(k)
            .filter(|v| !v.is_empty())
            .map(|v| clean(&v, MAX_FIELD_CHARS))
    };
    let tags: Vec<String> = get("tags")
        .map(|t| {
            t.split([';', '|'])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .take(16)
                .map(|x| clean(x, 64))
                .collect()
        })
        .unwrap_or_default();
    record(
        "asset",
        asset_key(entity_type, entity_id),
        Vec::new(),
        json!({
            "entity": {"type": entity_type, "id": entity_id},
            "owner": f("owner"),
            "role": f("role"),
            "criticality": f("criticality"),
            "environment": f("environment"),
            "tags": tags,
        }),
        class,
    )
}

pub fn asset_inventory(
    bytes: &[u8],
    cfg: &FormatConfig,
    file_name: &str,
    class: Classification,
    max: u32,
) -> Result<(Vec<NewKnowledgeRecord>, u64)> {
    let format = match format_of(cfg, file_name) {
        FileFormat::Lines => FileFormat::Csv,
        f => f,
    };
    let t = table(bytes, cfg, format)?;
    let columns = t.columns();
    let has = |c: &str| columns.iter().any(|h| h.trim().eq_ignore_ascii_case(c));
    let col = |name: &str| -> Option<String> {
        cfg.columns.get(name).cloned().or_else(|| {
            let candidates: &[&str] = match name {
                "entity_id" => &["entity_id", "id", "hostname", "host", "name"],
                other => return has(other).then(|| other.to_owned()),
            };
            candidates.iter().find(|c| has(c)).map(|c| (*c).to_owned())
        })
    };
    let id_col = col("entity_id").ok_or_else(|| {
        ParseError::Shape(
            "no entity id column (name one in format.columns.entity_id, or call it entity_id, \
             id, hostname, host or name)"
                .into(),
        )
    })?;
    let type_col = col("entity_type");
    let default_type = cfg.entity_type.clone().unwrap_or_else(|| "host".into());
    let mut out = Vec::new();
    let mut skipped = 0u64;
    for i in 0..t.len() {
        let id = t.get(i, &id_col).unwrap_or_default();
        let ty = type_col
            .as_ref()
            .and_then(|c| t.get(i, c))
            .filter(|x| !x.is_empty())
            .unwrap_or_else(|| default_type.clone());
        if sfd_contracts::EntityId::new(id.clone()).is_err()
            || sfd_contracts::EntityType::new(ty.clone()).is_err()
        {
            skipped += 1;
            continue;
        }
        let get = |name: &str| col(name).and_then(|c| t.get(i, &c));
        push(&mut out, asset_record(&ty, &id, &get, class), max)?;
    }
    if out.is_empty() {
        return Err(ParseError::Shape(format!(
            "the inventory holds no entity ({skipped} row(s) skipped)"
        )));
    }
    Ok((dedupe(out), skipped))
}

pub fn asset_from_fields(entity_type: &str, entity_id: &str, fields: &Map<String, Value>) -> Value {
    let get = |name: &str| -> Option<String> {
        match fields.get(name)? {
            Value::String(s) => Some(s.clone()),
            Value::Array(a) => Some(
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(";"),
            ),
            Value::Null => None,
            other => Some(other.to_string()),
        }
    };
    asset_record(entity_type, entity_id, &get, Classification::Internal).data
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RunbookMeta {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    finding_types: Vec<String>,
    #[serde(default)]
    packs: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    steps: Vec<String>,
}

pub fn runbook(bytes: &[u8], file_name: &str, class: Classification) -> Result<NewKnowledgeRecord> {
    let t = text(bytes)?;
    let lower = file_name.to_ascii_lowercase();
    let (meta, body): (RunbookMeta, String) = if lower.ends_with(".md") {
        let rest = t
            .strip_prefix("---\n")
            .or_else(|| t.strip_prefix("---\r\n"))
            .ok_or_else(|| {
                ParseError::Format("no front matter (the file starts with `---`)".into())
            })?;
        let end = rest.find("\n---").ok_or_else(|| {
            ParseError::Format("the front matter is not closed with `---`".into())
        })?;
        let meta: RunbookMeta = yaml_serde::from_str(&rest[..end])
            .map_err(|e| ParseError::Format(format!("front matter: {e}")))?;
        let after = &rest[end + 4..];
        (
            meta,
            after.trim_start_matches(['-', '\r']).trim().to_owned(),
        )
    } else {
        let mut meta: RunbookMeta =
            yaml_serde::from_str(t).map_err(|e| ParseError::Format(format!("YAML: {e}")))?;
        let body = match meta.body.take() {
            Some(b) => b,
            None => meta
                .steps
                .iter()
                .enumerate()
                .map(|(i, s)| format!("{}. {s}", i + 1))
                .collect::<Vec<_>>()
                .join("\n"),
        };
        (meta, body)
    };
    if body.trim().is_empty() {
        return Err(ParseError::Format("the runbook has no text".into()));
    }
    let stem = file_name
        .rsplit_once('.')
        .map_or(file_name, |(a, _)| a)
        .to_owned();
    let id = clean(meta.id.as_deref().unwrap_or(&stem), 128);
    let norm = |v: &[String]| -> Vec<String> {
        v.iter()
            .map(|x| clean(x, 128))
            .filter(|x| !x.is_empty())
            .take(32)
            .collect()
    };
    let (types, packs, tags) = (
        norm(&meta.finding_types),
        norm(&meta.packs),
        norm(&meta.tags),
    );
    if types.is_empty() && packs.is_empty() && tags.is_empty() {
        return Err(ParseError::Format(
            "the runbook names no finding_types, packs or tags to match by".into(),
        ));
    }
    let keys = types
        .iter()
        .map(|t| format!("type:{t}"))
        .chain(packs.iter().map(|p| format!("pack:{p}")))
        .chain(tags.iter().map(|t| format!("tag:{t}")))
        .collect();
    Ok(record(
        "runbook",
        id.clone(),
        keys,
        json!({
            "id": id,
            "title": clean(meta.title.as_deref().unwrap_or(&id), MAX_FIELD_CHARS),
            "finding_types": types,
            "packs": packs,
            "tags": tags,
            "body": clean(&body, MAX_RUNBOOK_CHARS),
        }),
        class,
    ))
}

pub fn dataset(
    source: &SourceConfig,
    bytes: &[u8],
    file_name: &str,
) -> Result<(Vec<NewKnowledgeRecord>, u64)> {
    let class = source.record_classification();
    let max = source.max_records;
    let default_format = FormatConfig::default();
    let format = source.format.as_ref().unwrap_or(&default_format);
    match source.kind {
        SourceKind::MitreAttack => mitre_attack(bytes, class, max).map(|r| (r, 0)),
        SourceKind::CisaKev => cisa_kev(bytes, class, max).map(|r| (r, 0)),
        SourceKind::Cve => cve(bytes, class, max).map(|r| (r, 0)),
        SourceKind::IndicatorFeed => indicator_feed(bytes, format, file_name, class, max),
        SourceKind::AssetInventory => asset_inventory(bytes, format, file_name, class, max),
        SourceKind::Runbooks => runbook(bytes, file_name, class).map(|r| (vec![r], 0)),
        SourceKind::HttpLookup | SourceKind::EnvironmentFacts => Err(ParseError::Format(format!(
            "a `{}` source has no dataset to load",
            source.kind.as_str()
        ))),
    }
}
