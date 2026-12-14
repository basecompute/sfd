//! Fixtures (`fixtures/`), evaluations (`evaluations/`) and event-kind schemas (`schemas/`).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sfd_contracts::{
    Classification, EntityRef, Event, EventKind, FindingType, Severity, SinkId, SourceId, TenantId,
};
use sfd_detection::DurationSpec;
use sfd_ingest::{MappingConfig, Normaliser, RecordContext};
use sfd_replay::LatenessSpec;

use crate::components::Ctx;
use crate::error::{ErrorKind, PackError};
use crate::ids::check_local_id;
use crate::schema::EventSchema;
use crate::yaml::{from_value, parse_typed, parse_value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataOrigin {
    Synthetic,
    Recorded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixtureFormat {
    Raw,
    Events,
    OtlpJson,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratorInfo {
    pub name: String,
    pub seed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
}

fn default_tenant() -> TenantId {
    TenantId::new("fixture").expect("valid")
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureDoc {
    id: String,
    description: String,
    data: DataOrigin,
    #[serde(default)]
    generator: Option<GeneratorInfo>,
    format: FixtureFormat,
    #[serde(default = "default_tenant")]
    tenant: TenantId,
    inputs: Vec<InputDoc>,
    #[serde(default)]
    lateness: LatenessSpec,
    #[serde(default)]
    ingest_delay_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct InputDoc {
    file: String,
    #[serde(default)]
    source_id: Option<SourceId>,
    #[serde(default)]
    mapping: Option<Value>,
    #[serde(default)]
    mapping_file: Option<String>,
    #[serde(default)]
    otlp_mapping: Option<Value>,
    #[serde(default)]
    otlp_mapping_file: Option<String>,
    #[serde(default)]
    default_classification: Classification,
}

/// One validated input of a fixture.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FixtureInput {
    pub file: String,
    #[serde(skip)]
    pub content: String,
    pub source_id: Option<SourceId>,
    pub mapping: Option<MappingConfig>,
    pub otlp_mapping: Option<sfd_ingest::OtlpMappingConfig>,
    pub default_classification: Classification,
    pub records: usize,
}

/// A validated fixture.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Fixture {
    pub id: String,
    pub file: String,
    pub description: String,
    pub data: DataOrigin,
    pub generator: Option<GeneratorInfo>,
    pub format: FixtureFormat,
    pub tenant: TenantId,
    pub inputs: Vec<FixtureInput>,
    #[serde(skip)]
    pub lateness: LatenessSpec,
    pub ingest_delay_ms: Option<u64>,
    pub kinds: BTreeSet<EventKind>,
    pub first_event_time: Option<DateTime<Utc>>,
    pub last_event_time: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Anomaly,
    Benign,
    BenignFlagged,
}

fn default_count() -> usize {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedFinding {
    #[serde(rename = "type")]
    pub finding_type: FindingType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<EntityRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<DurationSpec>,
    #[serde(default = "default_count")]
    pub count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered_to: Vec<SinkId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_contains: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MustNotFire {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub finding_type: Option<FindingType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<EntityRef>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    #[serde(default)]
    pub findings: Vec<ExpectedFinding>,
    #[serde(default)]
    pub must_not_fire: Vec<MustNotFire>,
    #[serde(default)]
    pub allow_other_findings: bool,
}

/// A validated evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    #[serde(skip_deserializing, default)]
    pub id: String,
    #[serde(skip_deserializing, default)]
    pub file: String,
    pub fixture: String,
    pub description: String,
    pub label: Label,
    #[serde(default)]
    pub expect: Expect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation: Option<crate::triage::ScriptedInvestigation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cascade: Option<crate::cascade::CascadeSpec>,
}

/// Loads `schemas/`.
pub(crate) fn load_schemas(ctx: &Ctx<'_>) -> (BTreeMap<EventKind, EventSchema>, Vec<PackError>) {
    let mut out = BTreeMap::new();
    let mut errors = Vec::new();
    let declared = ctx.manifest.declared_kinds();
    for (file, text) in ctx.files.iter().filter(|(p, _)| p.starts_with("schemas/")) {
        if file.ends_with(".md") {
            continue;
        }
        let Some(kind) = file
            .strip_prefix("schemas/")
            .and_then(|r| r.strip_suffix(".json"))
            .filter(|r| !r.contains('/'))
        else {
            errors.push(ctx.err(
                ErrorKind::Path,
                file,
                "",
                "schemas/ holds `<event kind>.json` files",
            ));
            continue;
        };
        let kind = match EventKind::new(kind) {
            Ok(k) => k,
            Err(e) => {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    "",
                    format!("file name is not an event kind: {e}"),
                ));
                continue;
            }
        };
        if !declared.contains(&kind) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                file,
                "",
                format!("event kind {kind} is not declared in the manifest"),
            ));
            continue;
        }
        let v: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(e) => {
                errors.push(
                    ctx.err(ErrorKind::Syntax, file, "", e.to_string())
                        .at_line(e.line(), e.column()),
                );
                continue;
            }
        };
        match EventSchema::parse(v) {
            Ok(s) => {
                out.insert(kind, s);
            }
            Err((at, m)) => errors.push(ctx.err(ErrorKind::Invalid, file, &at, m)),
        }
    }
    (out, errors)
}

fn check_event(
    ctx: &Ctx<'_>,
    file: &str,
    line: usize,
    ev: &Event,
    schemas: &BTreeMap<EventKind, EventSchema>,
    declared: &BTreeSet<EventKind>,
    errors: &mut Vec<PackError>,
) -> bool {
    let at = |m: String| ctx.err(ErrorKind::Invalid, file, "", m).at_line(line, 1);
    if !declared.contains(&ev.kind) {
        errors.push(at(format!(
            "record has event kind {}, which the manifest does not declare",
            ev.kind
        )));
        return false;
    }
    if let Some(s) = schemas.get(&ev.kind)
        && let Err((p, m)) = s.validate(&Value::Object(ev.attributes.clone()))
    {
        errors.push(at(format!(
            "attributes do not match schemas/{}.json at {p}: {m}",
            ev.kind
        )));
        return false;
    }
    true
}

/// Loads and validates `fixtures/`.
pub(crate) fn load_fixtures(
    ctx: &Ctx<'_>,
    schemas: &BTreeMap<EventKind, EventSchema>,
) -> (BTreeMap<String, Fixture>, Vec<PackError>) {
    let mut out = BTreeMap::new();
    let mut errors = Vec::new();
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    let declared = ctx.manifest.declared_kinds();
    for (file, text) in ctx.files.in_dir("fixtures", &[".yaml", ".yml"]) {
        let doc: FixtureDoc = match parse_typed(file, text) {
            Ok(d) => d,
            Err(e) => {
                errors.push(e.for_pack(ctx.pack.as_str()));
                continue;
            }
        };
        let stem = file
            .trim_start_matches("fixtures/")
            .rsplit_once('.')
            .map_or("", |(s, _)| s);
        if let Err(e) = check_local_id(&doc.id) {
            errors.push(ctx.err(ErrorKind::Invalid, file, "id", e));
            continue;
        }
        if doc.id != stem {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "id",
                format!("id {:?} must equal the file name stem {stem:?}", doc.id),
            ));
            continue;
        }
        if let Err(m) =
            crate::manifest::check_text(&doc.description, crate::manifest::MAX_TEXT_CHARS)
        {
            errors.push(ctx.err(ErrorKind::Invalid, file, "description", m));
        }
        if doc.inputs.is_empty() {
            errors.push(ctx.err(
                ErrorKind::Invalid,
                file,
                "inputs",
                "a fixture needs at least one input",
            ));
            continue;
        }
        let mut inputs = Vec::new();
        let mut kinds = BTreeSet::new();
        let mut first: Option<DateTime<Utc>> = None;
        let mut last: Option<DateTime<Utc>> = None;
        let mut bad = false;
        for (i, inp) in doc.inputs.iter().enumerate() {
            let at = format!("inputs[{i}]");
            let (data_path, content) = match ctx.files.resolve("fixtures", &inp.file) {
                Ok(x) => x,
                Err(e) => {
                    errors.push(ctx.err(ErrorKind::Path, file, &format!("{at}.file"), e));
                    bad = true;
                    continue;
                }
            };
            if !data_path.ends_with(".jsonl") {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    &format!("{at}.file"),
                    "fixture data files are JSONL",
                ));
                bad = true;
                continue;
            }
            referenced.insert(data_path.clone());
            match doc.format {
                FixtureFormat::Raw => {
                    if inp.otlp_mapping.is_some() || inp.otlp_mapping_file.is_some() {
                        errors.push(ctx.err(
                            ErrorKind::Invalid,
                            file,
                            &at,
                            "a raw input takes `mapping` or `mapping_file`; OTLP mappings belong to `format: otlp_json`",
                        ));
                        bad = true;
                        continue;
                    }
                    let Some(source) = &inp.source_id else {
                        errors.push(ctx.err(
                            ErrorKind::Invalid,
                            file,
                            &format!("{at}.source_id"),
                            "a raw input needs `source_id`",
                        ));
                        bad = true;
                        continue;
                    };
                    let mv = match (&inp.mapping, &inp.mapping_file) {
                        (Some(m), None) => {
                            Some((file.to_string(), format!("{at}.mapping"), m.clone()))
                        }
                        (None, Some(f)) => match ctx.files.resolve_document("fixtures", f) {
                            Ok((p, t)) => {
                                referenced.insert(p.clone());
                                match parse_value(&p, t) {
                                    Ok(v) => Some((p, String::new(), v)),
                                    Err(e) => {
                                        errors.push(e.for_pack(ctx.pack.as_str()));
                                        None
                                    }
                                }
                            }
                            Err(e) => {
                                errors.push(ctx.err(
                                    ErrorKind::Path,
                                    file,
                                    &format!("{at}.mapping_file"),
                                    e,
                                ));
                                None
                            }
                        },
                        _ => {
                            errors.push(ctx.err(
                                ErrorKind::Invalid,
                                file,
                                &at,
                                "give exactly one of `mapping` or `mapping_file`",
                            ));
                            None
                        }
                    };
                    let Some((mfile, mpath, mv)) = mv else {
                        bad = true;
                        continue;
                    };
                    let mv = match sfd_ingest::presets::resolve(mv) {
                        Ok(v) => v,
                        Err(e) => {
                            errors.push(ctx.err(ErrorKind::Invalid, &mfile, &mpath, e));
                            bad = true;
                            continue;
                        }
                    };
                    let m: MappingConfig = match from_value(&mfile, &mpath, &mv) {
                        Ok(m) => m,
                        Err(e) => {
                            errors.push(e.for_pack(ctx.pack.as_str()));
                            bad = true;
                            continue;
                        }
                    };
                    let norm = match Normaliser::new(doc.tenant.clone(), source.clone(), m.clone())
                    {
                        Ok(n) => n,
                        Err(e) => {
                            errors.push(ctx.err(ErrorKind::Invalid, &mfile, &mpath, e.to_string()));
                            bad = true;
                            continue;
                        }
                    };
                    let rc = RecordContext {
                        ingest_time: DateTime::<Utc>::UNIX_EPOCH,
                        default_classification: inp.default_classification,
                        offset: None,
                    };
                    let mut n = 0;
                    for (ln, line) in content.lines().enumerate() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        n += 1;
                        let rec: Value = match serde_json::from_str(line) {
                            Ok(v) => v,
                            Err(e) => {
                                errors.push(
                                    ctx.err(ErrorKind::Syntax, &data_path, "", e.to_string())
                                        .at_line(ln + 1, e.column()),
                                );
                                bad = true;
                                break;
                            }
                        };
                        match norm.normalise(&rec, &rc) {
                            Ok(ev) => {
                                if !check_event(
                                    ctx,
                                    &data_path,
                                    ln + 1,
                                    &ev,
                                    schemas,
                                    &declared,
                                    &mut errors,
                                ) {
                                    bad = true;
                                    break;
                                }
                                kinds.insert(ev.kind.clone());
                                first = Some(first.map_or(ev.event_time, |f| f.min(ev.event_time)));
                                last = Some(last.map_or(ev.event_time, |f| f.max(ev.event_time)));
                            }
                            Err(e) => {
                                errors.push(
                                    ctx.err(
                                        ErrorKind::Invalid,
                                        &data_path,
                                        "",
                                        format!("record rejected by the mapping: {e}"),
                                    )
                                    .at_line(ln + 1, 1),
                                );
                                bad = true;
                                break;
                            }
                        }
                    }
                    inputs.push(FixtureInput {
                        file: data_path.clone(),
                        content: content.to_string(),
                        source_id: Some(source.clone()),
                        mapping: Some(m),
                        otlp_mapping: None,
                        default_classification: inp.default_classification,
                        records: n,
                    });
                }
                FixtureFormat::OtlpJson => {
                    let Some(source) = &inp.source_id else {
                        errors.push(ctx.err(
                            ErrorKind::Invalid,
                            file,
                            &format!("{at}.source_id"),
                            "an otlp_json input needs `source_id`",
                        ));
                        bad = true;
                        continue;
                    };
                    if inp.mapping.is_some() || inp.mapping_file.is_some() {
                        errors.push(ctx.err(
                            ErrorKind::Invalid,
                            file,
                            &at,
                            "an otlp_json input takes `otlp_mapping` or `otlp_mapping_file`, not a record mapping",
                        ));
                        bad = true;
                        continue;
                    }
                    let mv = match (&inp.otlp_mapping, &inp.otlp_mapping_file) {
                        (Some(m), None) => {
                            Some((file.to_string(), format!("{at}.otlp_mapping"), m.clone()))
                        }
                        (None, Some(f)) => match ctx.files.resolve_document("fixtures", f) {
                            Ok((p, t)) => {
                                referenced.insert(p.clone());
                                match parse_value(&p, t) {
                                    Ok(v) => Some((p, String::new(), v)),
                                    Err(e) => {
                                        errors.push(e.for_pack(ctx.pack.as_str()));
                                        None
                                    }
                                }
                            }
                            Err(e) => {
                                errors.push(ctx.err(
                                    ErrorKind::Path,
                                    file,
                                    &format!("{at}.otlp_mapping_file"),
                                    e,
                                ));
                                None
                            }
                        },
                        _ => {
                            errors.push(ctx.err(
                                ErrorKind::Invalid,
                                file,
                                &at,
                                "give exactly one of `otlp_mapping` or `otlp_mapping_file`",
                            ));
                            None
                        }
                    };
                    let Some((mfile, mpath, mv)) = mv else {
                        bad = true;
                        continue;
                    };
                    let m: sfd_ingest::OtlpMappingConfig = match from_value(&mfile, &mpath, &mv) {
                        Ok(m) => m,
                        Err(e) => {
                            errors.push(e.for_pack(ctx.pack.as_str()));
                            bad = true;
                            continue;
                        }
                    };
                    let norm = match sfd_ingest::OtlpNormaliser::new(
                        doc.tenant.clone(),
                        source.clone(),
                        m.clone(),
                    ) {
                        Ok(n) => n,
                        Err(e) => {
                            errors.push(ctx.err(ErrorKind::Invalid, &mfile, &mpath, e.to_string()));
                            bad = true;
                            continue;
                        }
                    };
                    let mut n = 0;
                    for (ln, line) in content.lines().enumerate() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let fail = |m: String| {
                            ctx.err(ErrorKind::Invalid, &data_path, "", m)
                                .at_line(ln + 1, 1)
                        };
                        let payload = match sfd_ingest::otlp::decode_otlp_json(line.as_bytes()) {
                            Ok(p) => p,
                            Err(e) => {
                                errors.push(fail(e).with_kind(ErrorKind::Syntax));
                                bad = true;
                                break;
                            }
                        };
                        let rc = sfd_ingest::otlp::OtlpRecordContext {
                            ingest_time: DateTime::<Utc>::UNIX_EPOCH,
                            default_classification: inp.default_classification,
                            line_offset: None,
                        };
                        let out = match norm.expand(&payload, &rc) {
                            Ok(o) => o,
                            Err(e) => {
                                errors.push(fail(e.to_string()));
                                bad = true;
                                break;
                            }
                        };
                        if let Some((_, why)) = out.rejected.first() {
                            errors.push(fail(format!(
                                "{} OTLP item(s) rejected by the mapping, first: {why}",
                                out.rejected.len()
                            )));
                            bad = true;
                            break;
                        }
                        n += out.items;
                        for ev in &out.events {
                            if !check_event(
                                ctx,
                                &data_path,
                                ln + 1,
                                ev,
                                schemas,
                                &declared,
                                &mut errors,
                            ) {
                                bad = true;
                                break;
                            }
                            kinds.insert(ev.kind.clone());
                            first = Some(first.map_or(ev.event_time, |f| f.min(ev.event_time)));
                            last = Some(last.map_or(ev.event_time, |f| f.max(ev.event_time)));
                        }
                        if bad {
                            break;
                        }
                    }
                    inputs.push(FixtureInput {
                        file: data_path.clone(),
                        content: content.to_string(),
                        source_id: Some(source.clone()),
                        mapping: None,
                        otlp_mapping: Some(m),
                        default_classification: inp.default_classification,
                        records: n,
                    });
                }
                FixtureFormat::Events => {
                    if inp.source_id.is_some()
                        || inp.mapping.is_some()
                        || inp.mapping_file.is_some()
                        || inp.otlp_mapping.is_some()
                        || inp.otlp_mapping_file.is_some()
                    {
                        errors.push(ctx.err(
                            ErrorKind::Invalid,
                            file,
                            &at,
                            "an events input has only `file`",
                        ));
                        bad = true;
                        continue;
                    }
                    let mut n = 0;
                    for (ln, line) in content.lines().enumerate() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        n += 1;
                        let ev: Event = match serde_json::from_str(line) {
                            Ok(v) => v,
                            Err(e) => {
                                errors.push(
                                    ctx.err(
                                        ErrorKind::Syntax,
                                        &data_path,
                                        "",
                                        format!("not an event: {e}"),
                                    )
                                    .at_line(ln + 1, e.column()),
                                );
                                bad = true;
                                break;
                            }
                        };
                        if ev.tenant_id != doc.tenant {
                            errors.push(
                                ctx.err(
                                    ErrorKind::Invalid,
                                    &data_path,
                                    "",
                                    format!(
                                        "event tenant {} differs from the fixture tenant {}",
                                        ev.tenant_id, doc.tenant
                                    ),
                                )
                                .at_line(ln + 1, 1),
                            );
                            bad = true;
                            break;
                        }
                        if !check_event(
                            ctx,
                            &data_path,
                            ln + 1,
                            &ev,
                            schemas,
                            &declared,
                            &mut errors,
                        ) {
                            bad = true;
                            break;
                        }
                        kinds.insert(ev.kind.clone());
                        first = Some(first.map_or(ev.event_time, |f| f.min(ev.event_time)));
                        last = Some(last.map_or(ev.event_time, |f| f.max(ev.event_time)));
                    }
                    inputs.push(FixtureInput {
                        file: data_path.clone(),
                        content: content.to_string(),
                        source_id: None,
                        mapping: None,
                        otlp_mapping: None,
                        default_classification: inp.default_classification,
                        records: n,
                    });
                }
            }
        }
        if bad {
            continue;
        }
        out.insert(
            doc.id.clone(),
            Fixture {
                id: doc.id,
                file: file.to_string(),
                description: doc.description,
                data: doc.data,
                generator: doc.generator,
                format: doc.format,
                tenant: doc.tenant,
                inputs,
                lateness: doc.lateness,
                ingest_delay_ms: doc.ingest_delay_ms,
                kinds,
                first_event_time: first,
                last_event_time: last,
            },
        );
    }
    for (file, _) in ctx.files.iter().filter(|(p, _)| p.starts_with("fixtures/")) {
        let top_yaml =
            file.matches('/').count() == 1 && (file.ends_with(".yaml") || file.ends_with(".yml"));
        if !top_yaml && !file.ends_with(".md") && !referenced.contains(file) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                file,
                "",
                "file is not referenced by any fixture",
            ));
        }
    }
    (out, errors)
}

/// Loads `evaluations/`.
pub(crate) fn load_evaluations(
    ctx: &Ctx<'_>,
    fixtures: &BTreeMap<String, Fixture>,
) -> (Vec<Evaluation>, Vec<PackError>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for (file, text) in ctx
        .files
        .iter()
        .filter(|(p, _)| p.starts_with("evaluations/"))
    {
        if file.ends_with(".md") {
            continue;
        }
        if file.matches('/').count() != 1 || !(file.ends_with(".yaml") || file.ends_with(".yml")) {
            errors.push(ctx.err(
                ErrorKind::Path,
                file,
                "",
                "evaluations/ holds one YAML evaluation per file",
            ));
            continue;
        }
        let mut ev: Evaluation = match parse_typed(file, text) {
            Ok(e) => e,
            Err(e) => {
                errors.push(e.for_pack(ctx.pack.as_str()));
                continue;
            }
        };
        ev.id = file
            .trim_start_matches("evaluations/")
            .rsplit_once('.')
            .map_or("", |(s, _)| s)
            .to_string();
        ev.file = file.to_string();
        if !fixtures.contains_key(&ev.fixture) {
            errors.push(ctx.err(
                ErrorKind::Reference,
                file,
                "fixture",
                format!("no fixture {:?} in fixtures/", ev.fixture),
            ));
            continue;
        }
        match ev.label {
            Label::Benign if !ev.expect.findings.is_empty() => {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    "expect.findings",
                    "a benign evaluation expects no findings",
                ));
                continue;
            }
            Label::Anomaly | Label::BenignFlagged if ev.expect.findings.is_empty() => {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    "expect.findings",
                    "an anomaly or benign_flagged evaluation lists the findings it expects",
                ));
                continue;
            }
            _ => {}
        }
        let mut bad = false;
        for (i, f) in ev.expect.findings.iter().enumerate() {
            if f.count == 0 {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    &format!("expect.findings[{i}].count"),
                    "use must_not_fire for absence",
                ));
                bad = true;
            }
            if f.tolerance.is_some() && f.at.is_none() {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    &format!("expect.findings[{i}].tolerance"),
                    "tolerance needs `at`",
                ));
                bad = true;
            }
        }
        for (i, m) in ev.expect.must_not_fire.iter().enumerate() {
            if m.finding_type.is_none() && m.entity.is_none() {
                errors.push(ctx.err(
                    ErrorKind::Invalid,
                    file,
                    &format!("expect.must_not_fire[{i}]"),
                    "give a type and/or an entity",
                ));
                bad = true;
            }
        }
        if !bad {
            out.push(ev);
        }
    }
    (out, errors)
}
