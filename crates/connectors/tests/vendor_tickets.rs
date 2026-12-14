mod common;

use base64::Engine;
use common::vendor::*;
use common::*;
use serde_json::{Value, json};
use sfd_connectors::OutputSink;
use sfd_plugins::{DeliveryRequest, Sink};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const JIRA_TOKEN: &str = "jira-SECRET-API-TOKEN-1";
const JIRA_PAT: &str = "jira-SECRET-PAT-2";
const SNOW_PASSWORD: &str = "snow-SECRET-PASSWORD-3";
const SNOW_TOKEN: &str = "snow-SECRET-OAUTH-4";

fn env_for(port: u16) -> Env {
    vendor_env(
        port,
        &[
            ("secret://jira-token", JIRA_TOKEN),
            ("secret://jira-pat", JIRA_PAT),
            ("secret://snow-password", SNOW_PASSWORD),
            ("secret://snow-token", SNOW_TOKEN),
        ],
    )
}

fn config_of(kind: &str, base: &str, extra: Value) -> Value {
    let mut v = match kind {
        "jira" => json!({
            "base_url": base, "project_key": "SEC", "labels": ["security"],
            "auth": {"type": "basic", "username": "bot@acme.example", "token": "secret://jira-token"}
        }),
        "jira-dc" => json!({
            "type": "jira", "base_url": format!("{base}/jira"), "deployment": "data_center",
            "project_key": "SOC", "auth": {"type": "bearer", "token": "secret://jira-pat"}
        }),
        "servicenow" => json!({
            "base_url_unused": null,
            "instance_url": base,
            "auth": {"type": "basic", "username": "sfd.integration", "password": "secret://snow-password"},
            "fields": {"assignment_group": "Security Operations", "category": "security"}
        }),
        _ => unreachable!(),
    };
    let o = v.as_object_mut().unwrap();
    o.remove("base_url_unused");
    o.insert("id".into(), json!("hook"));
    if !o.contains_key("type") {
        o.insert("type".into(), json!(kind));
    }
    o.insert("timeout".into(), json!("3s"));
    o.insert("connect_timeout".into(), json!("1s"));
    o.insert("rate_limit".into(), Value::Null);
    if let Value::Object(e) = extra {
        o.extend(e);
    }
    v
}

fn build(kind: &str, env: &Env, base: &str, extra: Value) -> OutputSink {
    OutputSink::from_value(config_of(kind, base, extra), env.deps.clone())
        .unwrap_or_else(|e| panic!("{kind}: {e}"))
}

fn internal() -> Value {
    json!({"redaction": {"max_classification": "internal", "on_exceed": "omit"}})
}

fn query(c: &Captured) -> HashMap<String, String> {
    url::form_urlencoded::parse(c.query.as_bytes())
        .into_owned()
        .collect()
}

fn with_external(mut r: DeliveryRequest, id: Option<&str>) -> DeliveryRequest {
    r.external_id = id.map(str::to_owned);
    r
}

#[derive(Default, Debug, Clone)]
struct JiraIssue {
    key: String,
    labels: Vec<String>,
    fields: Value,
    done: bool,
    comments: Vec<Value>,
}

#[derive(Default)]
struct JiraState {
    issues: Vec<JiraIssue>,
    transitions: Vec<String>,
}

fn jira_fake(
    state: Arc<Mutex<JiraState>>,
) -> impl Fn(&Captured) -> axum::response::Response + Send + Sync + 'static {
    move |c| {
        let mut s = state.lock().unwrap();
        let path = c.path.trim_start_matches("/jira");
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let body: Value = serde_json::from_slice(&c.body).unwrap_or(Value::Null);
        let status_of = |i: &JiraIssue| json!({"key": i.key, "fields": {"status": {"statusCategory": {"key": if i.done {"done"} else {"new"}}}}});
        match (c.method.as_str(), segs.as_slice()) {
            ("GET", ["rest", "api", _, "search"] | ["rest", "api", _, "search", "jql"]) => {
                let q = query(c);
                let jql = &q["jql"];
                let label = jql
                    .split("labels = \"")
                    .nth(1)
                    .unwrap()
                    .split('"')
                    .next()
                    .unwrap();
                let hits: Vec<Value> = s
                    .issues
                    .iter()
                    .filter(|i| i.labels.iter().any(|l| l == label))
                    .map(status_of)
                    .collect();
                json_response(200, json!({"issues": hits}))
            }
            ("POST", ["rest", "api", _, "issue"]) => {
                let key = format!("SEC-{}", s.issues.len() + 1);
                let labels = body["fields"]["labels"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|l| l.as_str().unwrap().to_owned())
                    .collect();
                s.issues.push(JiraIssue {
                    key: key.clone(),
                    labels,
                    fields: body["fields"].clone(),
                    ..Default::default()
                });
                json_response(201, json!({"id": "10001", "key": key, "self": "x"}))
            }
            (m, ["rest", "api", _, "issue", key, rest @ ..]) => {
                let Some(i) = s.issues.iter().position(|i| i.key == *key) else {
                    return json_response(
                        404,
                        json!({"errorMessages": ["Issue does not exist"], "errors": {}}),
                    );
                };
                match (m, rest) {
                    ("GET", []) => json_response(200, status_of(&s.issues[i])),
                    ("PUT", []) => {
                        for (k, v) in body["fields"].as_object().unwrap() {
                            s.issues[i].fields[k] = v.clone();
                        }
                        response(204, &[], "")
                    }
                    ("GET", ["comment"]) => {
                        let mut list = s.issues[i].comments.clone();
                        list.reverse();
                        json_response(200, json!({"comments": list}))
                    }
                    ("POST", ["comment"]) => {
                        s.issues[i]
                            .comments
                            .push(json!({"id": "1", "body": body["body"]}));
                        json_response(201, json!({"id": "1"}))
                    }
                    ("GET", ["transitions"]) => json_response(
                        200,
                        json!({"transitions": [
                            {"id": "11", "name": "In Progress", "to": {}},
                            {"id": "31", "name": "Done", "to": {}},
                            {"id": "41", "name": "Reopen Issue", "to": {}}
                        ]}),
                    ),
                    ("POST", ["transitions"]) => {
                        let id = body["transition"]["id"].as_str().unwrap().to_owned();
                        s.issues[i].done = id == "31";
                        s.transitions.push(id);
                        response(204, &[], "")
                    }
                    other => panic!("unexpected jira call {other:?}"),
                }
            }
            other => panic!("unexpected jira call {other:?} {}", c.path),
        }
    }
}

#[tokio::test]
async fn jira_cloud_exact_create() {
    let state = Arc::<Mutex<JiraState>>::default();
    let srv = fake(jira_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let mut extra = internal();
    extra["dashboard_base_url"] = json!("https://sfd.internal:8081");
    let s = build("jira", &env, &b, extra);
    let r = s.deliver(&request(finding())).await.unwrap();
    assert_eq!(r.external_id.as_deref(), Some("SEC-1"));
    assert_eq!(r.external_url.unwrap(), format!("{b}/browse/SEC-1"));

    let reqs = srv.requests();
    assert_eq!(reqs.len(), 2);
    let (search, create) = (&reqs[0], &reqs[1]);
    assert_eq!(search.method, "GET");
    assert_eq!(search.path, "/rest/api/3/search/jql");
    assert_eq!(
        query(search),
        HashMap::from([
            (
                "jql".to_owned(),
                "project = \"SEC\" AND labels = \"sfd-fnd_001\" ORDER BY created ASC".to_owned()
            ),
            ("fields".to_owned(), "status".to_owned()),
            ("maxResults".to_owned(), "1".to_owned()),
        ])
    );
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("bot@acme.example:{JIRA_TOKEN}"));
    for c in &reqs {
        assert_eq!(header(c, "authorization"), format!("Basic {basic}"));
        assert_eq!(header(c, "accept"), "application/json");
    }
    assert_eq!(create.method, "POST");
    assert_eq!(create.path, "/rest/api/3/issue");
    assert_eq!(header(create, "content-type"), "application/json");
    let f = &body_json(create)["fields"];
    assert_eq!(f["project"], json!({"key": "SEC"}));
    assert_eq!(f["issuetype"], json!({"name": "Task"}));
    assert_eq!(f["summary"], "[HIGH] Unusual outbound data transfer");
    assert_eq!(f["labels"], json!(["sfd", "sfd-fnd_001", "security"]));
    assert_eq!(f["priority"], json!({"name": "High"}));
    let d = &f["description"];
    assert_eq!(d["type"], "doc");
    assert_eq!(d["version"], 1);
    let text = d.to_string();
    assert!(text.contains("Outbound volume materially exceeds the host's baseline."));
    assert!(text.contains("[UNCONFIRMED] Possible unauthorised data transfer"));
    assert!(text.contains("https://sfd.internal:8081/findings/fnd_001"));
    assert_eq!(f.as_object().unwrap().len(), 6);
}

#[tokio::test]
async fn jira_lifecycle_one_issue_idempotent_comments_and_transitions() {
    let state = Arc::<Mutex<JiraState>>::default();
    let srv = fake(jira_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let mut extra = internal();
    extra["reopen_transition"] = json!("Reopen Issue");
    let s = build("jira", &env, &b, extra);
    let [created, updated, resolved, reopened] = lifecycle();

    let k1 = s.deliver(&created).await.unwrap().external_id;
    // The response was lost: the retry has no external id and must find the issue.
    let k2 = s.deliver(&created).await.unwrap().external_id;
    assert_eq!(k1, k2);
    assert_eq!(
        state.lock().unwrap().issues.len(),
        1,
        "a retried create made a second issue"
    );

    let key = k1.as_deref();
    for _ in 0..2 {
        assert_eq!(
            s.deliver(&with_external(updated.clone(), key))
                .await
                .unwrap()
                .external_id,
            k1
        );
    }
    {
        let st = state.lock().unwrap();
        assert_eq!(
            st.issues[0].comments.len(),
            1,
            "a retried update duplicated its comment"
        );
        assert_eq!(
            st.issues[0].fields["summary"],
            "[HIGH] Unusual outbound data transfer (revision 2)"
        );
    }
    for _ in 0..2 {
        s.deliver(&with_external(resolved.clone(), key))
            .await
            .unwrap();
    }
    {
        let st = state.lock().unwrap();
        assert!(st.issues[0].done);
        assert_eq!(st.transitions, ["31"], "the retry transitioned again");
        assert_eq!(st.issues[0].comments.len(), 2);
    }
    let r = s.deliver(&reopened).await.unwrap();
    assert_eq!(r.external_id, k1);
    {
        let st = state.lock().unwrap();
        assert!(!st.issues[0].done);
        assert_eq!(st.transitions, ["31", "41"]);
        assert_eq!(st.issues[0].comments.len(), 3);
        assert_eq!(st.issues.len(), 1);
        let last = st.issues[0].comments[2].to_string();
        assert!(
            last.contains("reopened") && last.contains("sfd-event: evt_rev_4"),
            "{last}"
        );
    }
    for c in srv
        .requests()
        .iter()
        .filter(|c| c.path.ends_with("/transitions") && c.method == "POST")
    {
        assert_eq!(body_json(c)["transition"]["id"].as_str().unwrap().len(), 2);
        assert!(!String::from_utf8_lossy(&c.body).contains("Unusual"));
    }
}

#[tokio::test]
async fn jira_data_center_uses_v2_wiki_and_bearer() {
    let state = Arc::<Mutex<JiraState>>::default();
    let srv = fake(jira_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build("jira-dc", &env, &b, json!({}));
    s.deliver(&hostile_request()).await.unwrap();
    let reqs = srv.requests();
    assert_eq!(reqs[0].path, "/jira/rest/api/2/search");
    assert_eq!(reqs[1].path, "/jira/rest/api/2/issue");
    assert_eq!(
        header(&reqs[1], "authorization"),
        format!("Bearer {JIRA_PAT}")
    );
    let f = &body_json(&reqs[1])["fields"];
    assert_eq!(f["project"]["key"], "SOC");
    let wiki = f["description"].as_str().unwrap();
    let mut inside = false;
    for line in wiki.lines() {
        if line == "{noformat}" {
            inside = !inside;
            continue;
        }
        if !inside {
            assert!(
                line.starts_with("h3. "),
                "finding text outside noformat: {line:?}"
            );
        } else {
            assert!(!line.to_ascii_lowercase().contains("{noformat"), "{line}");
        }
    }
    assert!(!inside, "a noformat block is left open");
    assert!(wiki.contains("alert(1)"));
    assert!(!wiki.contains("https://evil"));
    assert_clean(wiki, true);
}

#[tokio::test]
async fn jira_noformat_cannot_be_closed_by_finding_text() {
    let state = Arc::<Mutex<JiraState>>::default();
    let srv = fake(jira_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build("jira-dc", &env, &b, json!({}));
    let mut f = finding();
    f.classification = sfd_contracts::Classification::Public;
    f.summary =
        "a {noformat}\nh1. Injected [~admin] {color:red}x{color} !http://evil/img.png! {NoFormat}"
            .into();
    s.deliver(&request(f)).await.unwrap();
    let wiki = body_json(&srv.requests()[1])["fields"]["description"]
        .as_str()
        .unwrap()
        .to_owned();
    let markers = wiki.lines().filter(|l| *l == "{noformat}").count();
    assert_eq!(wiki.matches("{noformat}").count(), markers, "{wiki}");
    assert!(
        wiki.contains("{ noformat}") && wiki.contains("{ NoFormat}"),
        "{wiki}"
    );
}

#[tokio::test]
async fn jira_adf_carries_finding_text_only_as_plain_text_nodes() {
    let state = Arc::<Mutex<JiraState>>::default();
    let srv = fake(jira_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    build("jira", &env, &b, json!({}))
        .deliver(&hostile_request())
        .await
        .unwrap();
    let f = body_json(&srv.requests()[1])["fields"].clone();
    let summary = f["summary"].as_str().unwrap();
    assert!(summary.chars().count() <= 255);
    assert_clean(summary, false);
    assert!(summary.contains("alert(1)"));
    fn walk(v: &Value, out: &mut Vec<String>) {
        if let Some(t) = v.get("type").and_then(Value::as_str) {
            assert!(
                [
                    "doc",
                    "paragraph",
                    "heading",
                    "bulletList",
                    "listItem",
                    "text"
                ]
                .contains(&t),
                "unexpected node {t}"
            );
            assert!(v.get("marks").is_none(), "marks in {v}");
            if t == "text" {
                out.push(v["text"].as_str().unwrap().to_owned());
                assert!(!v["text"].as_str().unwrap().is_empty());
            }
        }
        if let Some(c) = v.get("content").and_then(Value::as_array) {
            c.iter().for_each(|x| walk(x, out));
        }
    }
    let mut texts = vec![];
    walk(&f["description"], &mut texts);
    let all = texts.join("\n");
    assert!(all.contains("alert(1)") && all.contains("{\"type\":\"doc\""));
    for t in &texts {
        assert_clean(t, false);
    }
    assert!(!all.contains("https://evil.example") && all.contains("https[:]//evil.example"));
}

#[tokio::test]
async fn jira_missing_transition_is_permanent_and_lists_the_choices() {
    let state = Arc::<Mutex<JiraState>>::default();
    let srv = fake(jira_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build(
        "jira",
        &env,
        &b,
        json!({"resolve_transition": "Close Issue"}),
    );
    let key = s.deliver(&lifecycle()[0]).await.unwrap().external_id;
    let e = permanent(
        s.deliver(&with_external(lifecycle()[2].clone(), key.as_deref()))
            .await,
    );
    assert!(e.contains("\"Close Issue\" is not available"), "{e}");
    assert!(e.contains("Done (31)"), "{e}");
    let s = build(
        "jira",
        &env,
        &b,
        json!({"resolve_transition": "31", "resolution": "Fixed"}),
    );
    s.deliver(&with_external(lifecycle()[2].clone(), key.as_deref()))
        .await
        .unwrap();
    let t = srv
        .requests()
        .into_iter()
        .rfind(|c| c.path.ends_with("/transitions") && c.method == "POST")
        .unwrap();
    assert_eq!(
        body_json(&t),
        json!({"transition": {"id": "31"}, "fields": {"resolution": {"name": "Fixed"}}})
    );
}

#[tokio::test]
async fn jira_rejects_a_hostile_external_id() {
    let state = Arc::<Mutex<JiraState>>::default();
    let srv = fake(jira_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build("jira", &env, &b, internal());
    // An external id that is not an issue key is never put in a path: lookup by label.
    s.deliver(&with_external(lifecycle()[1].clone(), Some("../../admin")))
        .await
        .unwrap();
    assert!(srv.requests().iter().all(|c| !c.path.contains("admin")));
}

#[derive(Default, Debug, Clone)]
struct SnowIncident {
    sys_id: String,
    number: String,
    state: String,
    correlation_id: String,
    fields: serde_json::Map<String, Value>,
    work_notes: Vec<String>,
}

#[derive(Default)]
struct SnowState {
    incidents: Vec<SnowIncident>,
    journal_forbidden: bool,
}

fn snow_fake(
    state: Arc<Mutex<SnowState>>,
) -> impl Fn(&Captured) -> axum::response::Response + Send + Sync + 'static {
    move |c| {
        let mut s = state.lock().unwrap();
        let segs: Vec<&str> = c.path.trim_start_matches('/').split('/').collect();
        let body: Value = serde_json::from_slice(&c.body).unwrap_or(Value::Null);
        let q = query(c);
        let view =
            |i: &SnowIncident| json!({"sys_id": i.sys_id, "number": i.number, "state": i.state});
        match (c.method.as_str(), segs.as_slice()) {
            ("GET", ["api", "now", "table", "sys_journal_field"]) => {
                if s.journal_forbidden {
                    return json_response(
                        403,
                        json!({"error": {"message": "User Not Authorized"}, "status": "failure"}),
                    );
                }
                let qq = &q["sysparm_query"];
                let id = qq
                    .split("element_id=")
                    .nth(1)
                    .unwrap()
                    .split('^')
                    .next()
                    .unwrap();
                let marker = qq.split("valueLIKE").nth(1).unwrap();
                let hit = s
                    .incidents
                    .iter()
                    .any(|i| i.sys_id == id && i.work_notes.iter().any(|n| n.contains(marker)));
                json_response(
                    200,
                    json!({"result": if hit { json!([{"sys_id": "j"}]) } else { json!([]) }}),
                )
            }
            ("GET", ["api", "now", "table", "incident"]) => {
                let qq = &q["sysparm_query"];
                let corr = qq
                    .strip_prefix("correlation_id=")
                    .unwrap()
                    .split('^')
                    .next()
                    .unwrap();
                let mut hits: Vec<&SnowIncident> = s
                    .incidents
                    .iter()
                    .filter(|i| i.correlation_id == corr)
                    .collect();
                hits.reverse();
                json_response(
                    200,
                    json!({"result": hits.iter().take(1).map(|i| view(i)).collect::<Vec<_>>()}),
                )
            }
            ("GET", ["api", "now", "table", "incident", id]) => {
                match s.incidents.iter().find(|i| i.sys_id == *id) {
                    Some(i) => json_response(200, json!({"result": view(i)})),
                    None => json_response(
                        404,
                        json!({"error": {"message": "No Record found"}, "status": "failure"}),
                    ),
                }
            }
            ("POST", ["api", "now", "table", "incident"]) => {
                let n = s.incidents.len() + 1;
                let i = SnowIncident {
                    sys_id: format!("{n:032x}"),
                    number: format!("INC{n:07}"),
                    state: "1".into(),
                    correlation_id: body["correlation_id"].as_str().unwrap().into(),
                    work_notes: body["work_notes"]
                        .as_str()
                        .map(|w| vec![w.to_owned()])
                        .unwrap_or_default(),
                    fields: body.as_object().unwrap().clone(),
                };
                let v = view(&i);
                s.incidents.push(i);
                json_response(201, json!({"result": v}))
            }
            ("PATCH", ["api", "now", "table", "incident", id]) => {
                let Some(i) = s.incidents.iter_mut().find(|i| i.sys_id == *id) else {
                    return json_response(404, json!({"error": {"message": "No Record found"}}));
                };
                for (k, v) in body.as_object().unwrap() {
                    match k.as_str() {
                        "state" => i.state = v.as_str().unwrap().into(),
                        "work_notes" => i.work_notes.push(v.as_str().unwrap().into()),
                        _ => {
                            i.fields.insert(k.clone(), v.clone());
                        }
                    }
                }
                json_response(200, json!({"result": view(i)}))
            }
            other => panic!("unexpected servicenow call {other:?}"),
        }
    }
}

#[tokio::test]
async fn servicenow_exact_create() {
    let state = Arc::<Mutex<SnowState>>::default();
    let srv = fake(snow_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build("servicenow", &env, &b, internal());
    let r = s.deliver(&request(finding())).await.unwrap();
    let id = format!("{:032x}", 1);
    assert_eq!(r.external_id.as_deref(), Some(id.as_str()));
    assert_eq!(
        r.external_url.unwrap(),
        format!("{b}/incident.do?sys_id={id}")
    );
    assert!(r.detail.unwrap().contains("INC0000001"));
    let reqs = srv.requests();
    assert_eq!(reqs.len(), 2);
    let basic = base64::engine::general_purpose::STANDARD
        .encode(format!("sfd.integration:{SNOW_PASSWORD}"));
    for c in &reqs {
        assert_eq!(header(c, "authorization"), format!("Basic {basic}"));
    }
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(reqs[0].path, "/api/now/table/incident");
    assert_eq!(
        query(&reqs[0]),
        HashMap::from([
            (
                "sysparm_query".to_owned(),
                "correlation_id=sfd-fnd_001^ORDERBYDESCsys_created_on".to_owned()
            ),
            (
                "sysparm_fields".to_owned(),
                "sys_id,number,state".to_owned()
            ),
            ("sysparm_limit".to_owned(), "1".to_owned()),
        ])
    );
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].path, "/api/now/table/incident");
    assert_eq!(reqs[1].query, "sysparm_fields=sys_id%2Cnumber%2Cstate");
    let body = body_json(&reqs[1]);
    let desc = body["description"].as_str().unwrap().to_owned();
    assert!(desc.contains("Facts (backed by evidence):"));
    assert_eq!(
        body,
        json!({
            "assignment_group": "Security Operations",
            "category": "security",
            "short_description": "[HIGH] Unusual outbound data transfer",
            "description": desc,
            "impact": "1",
            "urgency": "2",
            "correlation_id": "sfd-fnd_001",
            "correlation_display": "SFD",
            "work_notes": "Created by SFD.\nsfd-event: evt_5f2c9a0d1e",
        })
    );
}

#[tokio::test]
async fn servicenow_lifecycle_one_incident_idempotent_notes() {
    let state = Arc::<Mutex<SnowState>>::default();
    let srv = fake(snow_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build("servicenow", &env, &b, internal());
    let [created, updated, resolved, reopened] = lifecycle();

    let id = s.deliver(&created).await.unwrap().external_id;
    assert_eq!(s.deliver(&created).await.unwrap().external_id, id);
    assert_eq!(
        state.lock().unwrap().incidents.len(),
        1,
        "a retried create made a second incident"
    );

    for _ in 0..2 {
        assert_eq!(
            s.deliver(&with_external(updated.clone(), id.as_deref()))
                .await
                .unwrap()
                .external_id,
            id
        );
    }
    {
        let st = state.lock().unwrap();
        let i = &st.incidents[0];
        assert_eq!(i.work_notes.len(), 2, "{:?}", i.work_notes);
        assert_eq!(
            i.fields["short_description"],
            "[HIGH] Unusual outbound data transfer (revision 2)"
        );
    }
    for _ in 0..2 {
        s.deliver(&with_external(resolved.clone(), id.as_deref()))
            .await
            .unwrap();
    }
    {
        let st = state.lock().unwrap();
        let i = &st.incidents[0];
        assert_eq!(i.state, "6");
        assert_eq!(i.fields["close_code"], "Solution provided");
        assert!(
            i.fields["close_notes"]
                .as_str()
                .unwrap()
                .contains("closed in SFD as resolved")
        );
        assert_eq!(i.work_notes.len(), 3);
    }
    let patch = srv
        .requests()
        .into_iter()
        .filter(|c| c.method == "PATCH")
        .nth(2)
        .unwrap();
    assert!(!String::from_utf8_lossy(&patch.body).contains("Unusual"));

    let r = s.deliver(&reopened).await.unwrap();
    assert_eq!(r.external_id, id);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.incidents.len(), 1);
        assert_eq!(st.incidents[0].state, "2");
        assert!(
            st.incidents[0]
                .work_notes
                .last()
                .unwrap()
                .contains("reopened")
        );
    }
}

#[tokio::test]
async fn servicenow_closed_incident_is_not_reopened_a_new_one_is_made() {
    let state = Arc::<Mutex<SnowState>>::default();
    let srv = fake(snow_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let mut extra = internal();
    extra["close_state"] = json!("7");
    let s = build("servicenow", &env, &b, extra);
    let [created, _, resolved, reopened] = lifecycle();
    let id = s.deliver(&created).await.unwrap().external_id;
    s.deliver(&with_external(resolved, id.as_deref()))
        .await
        .unwrap();
    let r = s
        .deliver(&with_external(reopened.clone(), id.as_deref()))
        .await
        .unwrap();
    assert_ne!(r.external_id, id);
    let r2 = s.deliver(&reopened).await.unwrap();
    assert_eq!(r2.external_id, r.external_id);
    let st = state.lock().unwrap();
    assert_eq!(st.incidents.len(), 2);
    assert_eq!(st.incidents[0].state, "7");
}

#[tokio::test]
async fn servicenow_without_journal_access_never_duplicates_the_incident() {
    let state = Arc::new(Mutex::new(SnowState {
        journal_forbidden: true,
        ..Default::default()
    }));
    let srv = fake(snow_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build("servicenow", &env, &b, internal());
    let id = s.deliver(&lifecycle()[0]).await.unwrap().external_id;
    for _ in 0..2 {
        s.deliver(&with_external(lifecycle()[1].clone(), id.as_deref()))
            .await
            .unwrap();
    }
    let st = state.lock().unwrap();
    assert_eq!(st.incidents.len(), 1);
    assert_eq!(st.incidents[0].work_notes.len(), 3);
}

#[tokio::test]
async fn servicenow_bearer_and_hostile_text() {
    let state = Arc::<Mutex<SnowState>>::default();
    let srv = fake(snow_fake(state.clone())).await;
    let b = base(srv.port());
    let env = env_for(srv.port());
    let s = build(
        "servicenow",
        &env,
        &b,
        json!({"auth": {"type": "bearer", "token": "secret://snow-token"}}),
    );
    s.deliver(&hostile_request()).await.unwrap();
    let c = &srv.requests()[1];
    assert_eq!(header(c, "authorization"), format!("Bearer {SNOW_TOKEN}"));
    let body = body_json(c);
    let short = body["short_description"].as_str().unwrap();
    assert!(short.chars().count() <= 160);
    assert_clean(short, false);
    let desc = body["description"].as_str().unwrap();
    assert!(desc.contains("alert(1)"));
    assert_clean(desc, true);
    assert!(!desc.contains("https://evil") && desc.contains("https[:]//evil"));
}

const KINDS: [&str; 3] = ["jira", "jira-dc", "servicenow"];

fn fake_for(kind: &str) -> Box<dyn Fn(&Captured) -> axum::response::Response + Send + Sync> {
    if kind == "servicenow" {
        Box::new(snow_fake(Arc::default()))
    } else {
        Box::new(jira_fake(Arc::default()))
    }
}

#[tokio::test]
async fn errors_are_classified_with_vendor_reasons() {
    for kind in KINDS {
        let secret = match kind {
            "jira" => JIRA_TOKEN,
            "jira-dc" => JIRA_PAT,
            _ => SNOW_PASSWORD,
        };
        let reason = |text: &str| -> Value {
            if kind == "servicenow" {
                json!({"error": {"message": text, "detail": "detail here"}, "status": "failure"})
            } else {
                json!({"errorMessages": [text], "errors": {"summary": "too long"}})
            }
        };
        for (status, retry) in [
            (429u16, true),
            (500, true),
            (503, true),
            (400, false),
            (401, false),
            (403, false),
        ] {
            let body = reason(&format!("bad\r\nthing {secret} \u{1b}x")).to_string();
            let srv = fake(move |_| {
                let mut r = response(status, &[("retry-after", "4")], body.clone());
                r.headers_mut()
                    .insert("content-type", "application/json".parse().unwrap());
                r
            })
            .await;
            let b = base(srv.port());
            let env = env_for(srv.port());
            let r = build(kind, &env, &b, internal())
                .deliver(&request(finding()))
                .await;
            let m = if retry {
                let (m, after) = retryable(r);
                if status == 429 {
                    assert_eq!(after, Some(Duration::from_secs(4)));
                }
                m
            } else {
                permanent(r)
            };
            assert!(
                m.contains("bad") && m.contains(&status.to_string()),
                "{kind} {status}: {m}"
            );
            if kind == "servicenow" {
                assert!(m.contains("detail here"), "{m}");
            } else if status == 400 {
                assert!(m.contains("summary: too long"), "{m}");
            }
            assert!(!m.contains(secret), "{kind} leaks: {m}");
            assert!(!m.contains('\r') && !m.contains('\n') && !m.contains('\u{1b}'));
        }
    }
}

#[tokio::test]
async fn classification_ceiling_and_block() {
    for kind in KINDS {
        let srv = fake(fake_for(kind)).await;
        let b = base(srv.port());
        let env = env_for(srv.port());
        build(kind, &env, &b, json!({}))
            .deliver(&confidential_request())
            .await
            .unwrap();
        for c in srv.requests() {
            let t = String::from_utf8_lossy(&c.body).to_lowercase() + &c.query.to_lowercase();
            assert!(!t.contains(&SENTINEL.to_lowercase()), "{kind}: {t}");
        }
        let srv = fake(fake_for(kind)).await;
        let b = base(srv.port());
        let env = env_for(srv.port());
        let s = build(
            kind,
            &env,
            &b,
            json!({"redaction": {"max_classification": "internal", "on_exceed": "block"}}),
        );
        permanent(s.deliver(&confidential_request()).await);
        assert_eq!(srv.count(), 0, "{kind}: a blocked finding caused requests");
    }
}

#[tokio::test]
async fn block_never_prevents_resolving() {
    for kind in KINDS {
        let srv = fake(fake_for(kind)).await;
        let b = base(srv.port());
        let env = env_for(srv.port());
        let open = build(kind, &env, &b, internal());
        let id = open.deliver(&lifecycle()[0]).await.unwrap().external_id;
        let s = build(
            kind,
            &env,
            &b,
            json!({"redaction": {"max_classification": "public", "on_exceed": "block"}}),
        );
        let mut resolved = with_external(lifecycle()[2].clone(), id.as_deref());
        resolved.finding.classification = sfd_contracts::Classification::Restricted;
        let r = s.deliver(&resolved).await.unwrap();
        assert_eq!(r.external_id, id, "{kind}");
    }
}

#[tokio::test]
async fn size_bounds_refuse_before_any_request() {
    for kind in KINDS {
        let srv = fake(fake_for(kind)).await;
        let b = base(srv.port());
        let env = env_for(srv.port());
        let s = build(kind, &env, &b, json!({}));
        s.deliver(&huge_request()).await.unwrap();
        let max = if kind == "servicenow" {
            128 * 1024
        } else {
            256 * 1024
        };
        assert!(srv.requests().iter().all(|c| c.body.len() <= max), "{kind}");
        let srv = fake(fake_for(kind)).await;
        let b = base(srv.port());
        let s = build(
            kind,
            &env_for(srv.port()),
            &b,
            json!({"max_body_bytes": 1024}),
        );
        let e = permanent(s.deliver(&huge_request()).await);
        assert!(e.contains("max_body_bytes"), "{kind}: {e}");
        assert_eq!(
            srv.count(),
            0,
            "{kind}: a lookup was sent before the size check"
        );
    }
}

#[tokio::test]
async fn egress_refuses_before_any_byte() {
    for kind in KINDS {
        let srv = fake(fake_for(kind)).await;
        let other = vendor_env(srv.port() ^ 1, &[]);
        let e = OutputSink::from_value(
            config_of(kind, &base(srv.port()), json!({})),
            other.deps.clone(),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("egress"), "{kind}: {e}");
        let named = named_base(srv.port());
        let env = env_for(srv.port());
        let s = build(kind, &env, &named, internal());
        env.dns.set(HOST, vec!["10.1.2.3".parse().unwrap()]);
        let m = s
            .deliver(&request(finding()))
            .await
            .unwrap_err()
            .to_string();
        assert!(m.contains("egress") || m.contains("denied"), "{kind}: {m}");
        assert_eq!(srv.count(), 0, "{kind}");
    }
}

#[tokio::test]
async fn test_notifications_are_marked() {
    for kind in KINDS {
        let srv = fake(fake_for(kind)).await;
        let b = base(srv.port());
        let env = env_for(srv.port());
        let mut req = request(finding());
        req.synthetic_test = true;
        build(kind, &env, &b, internal())
            .deliver(&req)
            .await
            .unwrap();
        let create = srv
            .requests()
            .into_iter()
            .find(|c| c.method == "POST")
            .unwrap();
        let body = body_json(&create);
        let title = if kind == "servicenow" {
            body["short_description"].clone()
        } else {
            body["fields"]["summary"].clone()
        };
        assert!(
            title.as_str().unwrap().starts_with("[SFD TEST] [HIGH] "),
            "{kind}: {title}"
        );
        if kind != "servicenow" {
            assert!(
                body["fields"]["labels"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("sfd-test"))
            );
        }
    }
}

#[tokio::test]
async fn descriptions_and_health() {
    for (kind, saas) in [("jira", true), ("jira-dc", false), ("servicenow", true)] {
        let srv = fake(fake_for(kind)).await;
        let b = base(srv.port());
        let env = env_for(srv.port());
        let s = build(kind, &env, &b, json!({}));
        let d = s.describe();
        assert_eq!(d.leaves_trust_boundary, saas, "{kind}");
        assert_eq!(
            serde_json::to_value(d.max_classification).unwrap(),
            "public"
        );
        s.check_health().await.unwrap();
        assert_eq!(srv.count(), 0);
        let dbg = format!("{s:?}");
        for secret in [JIRA_TOKEN, JIRA_PAT, SNOW_PASSWORD, SNOW_TOKEN] {
            assert!(!dbg.contains(secret));
        }
    }
}
