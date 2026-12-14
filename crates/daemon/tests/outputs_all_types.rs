mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use common::api::{Api, Auth};
use common::{TENANT, fixtures, jsonl_source, loud, write_file};
use serde_json::{Value, json};
use sfd_contracts::{ManualClock, SharedClock};
use sfd_daemon::{Daemon, DaemonOptions};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ev {
    Create,
    Update,
    Resolve,
}

#[derive(Clone, Debug)]
struct Msg {
    method: String,
    path: String,
    auth: String,
    body: String,
}

impl Msg {
    fn route(&self) -> &str {
        self.path.split('?').next().unwrap_or_default()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

type Respond = fn(&Msg, &[Msg]) -> (u16, String);

#[derive(Clone, Copy)]
enum Proto {
    Http(Respond),
    Syslog,
    Smtp,
}

#[derive(Clone)]
struct Fake {
    msgs: Arc<Mutex<Vec<Msg>>>,
    respond: Respond,
}

impl Fake {
    fn msgs(&self) -> Vec<Msg> {
        self.msgs.lock().unwrap().clone()
    }

    fn push(&self, m: Msg) {
        self.msgs.lock().unwrap().push(m);
    }
}

struct Kind {
    ty: &'static str,
    id: &'static str,
    transport: &'static str,
    proto: Proto,
    yaml: fn(u16) -> String,
    secrets: fn(u16) -> Vec<(&'static str, String)>,
    classify: fn(&Msg) -> Option<Ev>,
    credential: fn(&Msg) -> bool,
}

const PD_KEY: &str = "R0123456789abcdef0123456789abcde";
const SPLUNK_TOKEN: &str = "11111111-2222-3333-4444-555555555555";
const OPSGENIE_KEY: &str = "og-key-0123456789abcdef";
const ES_KEY: &str = "ZXMta2V5LWVuY29kZWQtMDEyMw==";
const JIRA_BASIC: &str = "Basic c2ZkLWJvdEBleGFtcGxlLmNvbTpqaXJhLWFwaS10b2tlbi0wMTIzNDU2Nzg5";
const SNOW_BASIC: &str = "Basic c2ZkLmludGVncmF0aW9uOnNub3ctcGFzc3dvcmQtMDEyMzQ1Njc4OQ==";
const SNOW_SYS_ID: &str = "5f3c0d2e8a1b4c6d9e7f0a1b2c3d4e5f";

fn event_type(v: &Value) -> Option<Ev> {
    match v.as_str()? {
        "finding.created" => Some(Ev::Create),
        "finding.updated" => Some(Ev::Update),
        "finding.resolved" => Some(Ev::Resolve),
        _ => None,
    }
}

fn reply(status: u16, body: Value) -> (u16, String) {
    (status, body.to_string())
}

fn kinds() -> Vec<Kind> {
    vec![
        Kind {
            ty: "pagerduty",
            id: "pd",
            transport: "http",
            proto: Proto::Http(|m, _| {
                reply(
                    202,
                    json!({"status": "success", "message": "Event processed",
                        "dedup_key": m.json()["dedup_key"]}),
                )
            }),
            yaml: |p| {
                format!(
                    "    routing_key: secret://pd-routing-key\n    api_base: http://127.0.0.1:{p}\n"
                )
            },
            secrets: |_| vec![("pd-routing-key", PD_KEY.into())],
            classify: |m| {
                if m.route() != "/v2/enqueue" {
                    return None;
                }
                let v = m.json();
                match v["event_action"].as_str()? {
                    "trigger" if v["payload"]["custom_details"]["status"] == "acknowledged" => {
                        Some(Ev::Update)
                    }
                    "trigger" => Some(Ev::Create),
                    "acknowledge" => Some(Ev::Update),
                    "resolve" => Some(Ev::Resolve),
                    _ => None,
                }
            },
            credential: |m| m.json()["routing_key"] == PD_KEY,
        },
        Kind {
            ty: "splunk",
            id: "hec",
            transport: "http",
            proto: Proto::Http(|_, _| reply(200, json!({"text": "Success", "code": 0}))),
            yaml: |p| {
                format!(
                    "    endpoint: http://127.0.0.1:{p}\n    token: secret://splunk-hec-token\n    index: sfd\n"
                )
            },
            secrets: |_| vec![("splunk-hec-token", SPLUNK_TOKEN.into())],
            classify: |m| {
                (m.route() == "/services/collector/event")
                    .then(|| event_type(&m.json()["fields"]["sfd_event_type"]))
                    .flatten()
            },
            credential: |m| m.auth == format!("Splunk {SPLUNK_TOKEN}"),
        },
        Kind {
            ty: "teams",
            id: "teams",
            transport: "http",
            proto: Proto::Http(|_, _| (202, String::new())),
            yaml: |p| {
                format!(
                    "    endpoint: http://127.0.0.1:{p}\n    webhook_url: secret://teams-webhook-url\n"
                )
            },
            secrets: |p| {
                vec![(
                    "teams-webhook-url",
                    format!(
                        "http://127.0.0.1:{p}/workflows/abc123/triggers/manual/paths/invoke?sig=teams-sig-0123456789"
                    ),
                )]
            },
            classify: |m| {
                let v = m.json();
                let heading = v["attachments"][0]["content"]["body"][0]["text"].as_str()?;
                if heading.starts_with("New finding") {
                    Some(Ev::Create)
                } else if heading.starts_with("Updated") {
                    Some(Ev::Update)
                } else if heading.starts_with("Resolved") {
                    Some(Ev::Resolve)
                } else {
                    None
                }
            },
            credential: |m| {
                m.route() == "/workflows/abc123/triggers/manual/paths/invoke"
                    && m.path.ends_with("?sig=teams-sig-0123456789")
            },
        },
        Kind {
            ty: "opsgenie",
            id: "genie",
            transport: "http",
            proto: Proto::Http(|_, _| {
                reply(
                    202,
                    json!({"result": "Request will be processed", "took": 0.01,
                        "requestId": "43a29c5c-3dbf-4fa4-9c26-f4f71023e120"}),
                )
            }),
            yaml: |p| {
                format!("    api_key: secret://opsgenie-key\n    api_base: http://127.0.0.1:{p}\n")
            },
            secrets: |_| vec![("opsgenie-key", OPSGENIE_KEY.into())],
            classify: |m| {
                let r = m.route();
                match m.method.as_str() {
                    "POST" if r == "/v2/alerts" => Some(Ev::Create),
                    "PUT" if r.starts_with("/v2/alerts/sfd-") => Some(Ev::Update),
                    "POST" if r.starts_with("/v2/alerts/sfd-") && r.ends_with("/close") => {
                        Some(Ev::Resolve)
                    }
                    _ => None,
                }
            },
            credential: |m| m.auth == format!("GenieKey {OPSGENIE_KEY}"),
        },
        Kind {
            ty: "elasticsearch",
            id: "es",
            transport: "http",
            proto: Proto::Http(|m, _| {
                let id = m.route().rsplit('/').next().unwrap_or_default().to_owned();
                reply(
                    201,
                    json!({"_index": "sfd-findings", "_id": id, "_version": 1,
                        "result": "created", "_shards": {"total": 1, "successful": 1, "failed": 0}}),
                )
            }),
            yaml: |p| {
                format!(
                    "    endpoint: http://127.0.0.1:{p}\n    index: sfd-findings\n    auth: {{type: api_key, api_key: secret://es-api-key}}\n"
                )
            },
            secrets: |_| vec![("es-api-key", ES_KEY.into())],
            classify: |m| {
                (m.method == "PUT" && m.route().starts_with("/sfd-findings/_create/"))
                    .then(|| event_type(&m.json()["sfd"]["event_type"]))
                    .flatten()
            },
            credential: |m| m.auth == format!("ApiKey {ES_KEY}"),
        },
        Kind {
            ty: "jira",
            id: "tickets",
            transport: "http",
            proto: Proto::Http(jira),
            yaml: |p| {
                format!(
                    "    base_url: http://127.0.0.1:{p}\n    project_key: SEC\n    auth: {{type: basic, username: sfd-bot@example.com, token: secret://jira-api-token}}\n"
                )
            },
            secrets: |_| vec![("jira-api-token", "jira-api-token-0123456789".into())],
            classify: |m| match (m.method.as_str(), m.route()) {
                ("POST", "/rest/api/3/issue") => Some(Ev::Create),
                ("PUT", "/rest/api/3/issue/SEC-1") => Some(Ev::Update),
                ("POST", "/rest/api/3/issue/SEC-1/transitions") => Some(Ev::Resolve),
                _ => None,
            },
            credential: |m| m.auth == JIRA_BASIC,
        },
        Kind {
            ty: "servicenow",
            id: "itsm",
            transport: "http",
            proto: Proto::Http(servicenow),
            yaml: |p| {
                format!(
                    "    instance_url: http://127.0.0.1:{p}\n    auth: {{type: basic, username: sfd.integration, password: secret://snow-password}}\n"
                )
            },
            secrets: |_| vec![("snow-password", "snow-password-0123456789".into())],
            classify: |m| {
                let incident = format!("/api/now/table/incident/{SNOW_SYS_ID}");
                match m.method.as_str() {
                    "POST" if m.route() == "/api/now/table/incident" => Some(Ev::Create),
                    "PATCH" if m.route() == incident && m.json()["state"] == "6" => {
                        Some(Ev::Resolve)
                    }
                    "PATCH" if m.route() == incident => Some(Ev::Update),
                    _ => None,
                }
            },
            credential: |m| m.auth == SNOW_BASIC,
        },
        Kind {
            ty: "syslog",
            id: "siem",
            transport: "syslog",
            proto: Proto::Syslog,
            yaml: |p| format!("    host: 127.0.0.1\n    port: {p}\n    transport: tcp\n"),
            secrets: |_| vec![],
            classify: |m| event_type(&json!(m.path)),
            credential: |_| true,
        },
        Kind {
            ty: "email",
            id: "mail",
            transport: "smtp",
            proto: Proto::Smtp,
            yaml: |p| {
                format!(
                    "    host: 127.0.0.1\n    port: {p}\n    tls: none\n    from: sfd@example.com\n    to: [soc@example.com]\n"
                )
            },
            secrets: |_| vec![],
            classify: |m| event_type(&json!(m.path)),
            credential: |m| m.auth.is_empty(),
        },
    ]
}

fn jira(m: &Msg, prior: &[Msg]) -> (u16, String) {
    let seen = |method: &str, route: &str| {
        prior
            .iter()
            .any(|p| p.method == method && p.route() == route)
    };
    let created = seen("POST", "/rest/api/3/issue");
    let done = seen("POST", "/rest/api/3/issue/SEC-1/transitions");
    let category = if done { "done" } else { "new" };
    let issue = json!({"id": "10001", "key": "SEC-1",
        "fields": {"status": {"name": if done { "Done" } else { "To Do" },
            "statusCategory": {"key": category}}}});
    match (m.method.as_str(), m.route()) {
        ("GET", "/rest/api/3/search/jql") => {
            let issues = if created { vec![issue] } else { vec![] };
            reply(200, json!({"issues": issues}))
        }
        ("POST", "/rest/api/3/issue") => reply(
            201,
            json!({"id": "10001", "key": "SEC-1", "self": "http://jira.test/rest/api/3/issue/10001"}),
        ),
        ("GET", "/rest/api/3/issue/SEC-1") if created => reply(200, issue),
        ("PUT", "/rest/api/3/issue/SEC-1") if created => (204, String::new()),
        ("GET", "/rest/api/3/issue/SEC-1/comment") if created => {
            let comments: Vec<Value> = prior
                .iter()
                .filter(|p| p.method == "POST" && p.route() == "/rest/api/3/issue/SEC-1/comment")
                .map(Msg::json)
                .collect();
            reply(200, json!({"total": comments.len(), "comments": comments}))
        }
        ("POST", "/rest/api/3/issue/SEC-1/comment") if created => reply(201, json!({"id": "1"})),
        ("GET", "/rest/api/3/issue/SEC-1/transitions") if created => reply(
            200,
            json!({"transitions": [{"id": "21", "name": "In Progress"}, {"id": "31", "name": "Done"}]}),
        ),
        ("POST", "/rest/api/3/issue/SEC-1/transitions") if created => (204, String::new()),
        _ => reply(
            404,
            json!({"errorMessages": ["Issue does not exist"], "errors": {}}),
        ),
    }
}

fn servicenow(m: &Msg, prior: &[Msg]) -> (u16, String) {
    let path = format!("/api/now/table/incident/{SNOW_SYS_ID}");
    let created = prior
        .iter()
        .any(|p| p.method == "POST" && p.route() == "/api/now/table/incident");
    let mut state = if prior
        .iter()
        .any(|p| p.method == "PATCH" && p.json()["state"] == "6")
    {
        "6"
    } else {
        "1"
    };
    if m.method == "PATCH" && m.json()["state"] == "6" {
        state = "6";
    }
    let incident = json!({"sys_id": SNOW_SYS_ID, "number": "INC0010001", "state": state});
    match (m.method.as_str(), m.route()) {
        ("GET", "/api/now/table/incident") => {
            let result = if created { vec![incident] } else { vec![] };
            reply(200, json!({"result": result}))
        }
        ("GET", "/api/now/table/sys_journal_field") => reply(200, json!({"result": []})),
        ("POST", "/api/now/table/incident") => reply(201, json!({"result": incident})),
        ("GET" | "PATCH", r) if r == path && created => reply(200, json!({"result": incident})),
        _ => reply(
            404,
            json!({"error": {"message": "No Record found", "detail": ""}, "status": "failure"}),
        ),
    }
}

async fn http_fake(
    State(f): State<Fake>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, [(header::HeaderName, &'static str); 1], String) {
    let m = Msg {
        method: method.to_string(),
        path: uri
            .path_and_query()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default(),
        auth: headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let (status, text) = {
        let mut g = f.msgs.lock().unwrap();
        let r = (f.respond)(&m, &g);
        g.push(m);
        r
    };
    (
        StatusCode::from_u16(status).unwrap(),
        [(header::CONTENT_TYPE, "application/json")],
        text,
    )
}

fn frames(mut b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(sp) = b.iter().position(|c| *c == b' ') {
        let Some(n) = std::str::from_utf8(&b[..sp])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        let end = (sp + 1 + n).min(b.len());
        out.push(String::from_utf8_lossy(&b[sp + 1..end]).into_owned());
        b = &b[end..];
    }
    if out.is_empty() && !b.is_empty() {
        out.push(String::from_utf8_lossy(b).into_owned());
    }
    out
}

async fn syslog_conn(mut s: TcpStream, f: Fake) {
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    for frame in frames(&buf) {
        let msgid = frame.split(' ').nth(5).unwrap_or_default().to_owned();
        f.push(Msg {
            method: "SYSLOG".into(),
            path: msgid,
            auth: String::new(),
            body: frame,
        });
    }
}

async fn smtp_conn(s: TcpStream, f: Fake) -> std::io::Result<()> {
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    w.write_all(b"220 relay.test ESMTP fake\r\n").await?;
    let mut auth = String::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let cmd = line.trim_end();
        let verb = cmd
            .split(' ')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let answer: &[u8] = match verb.as_str() {
            "EHLO" | "HELO" => b"250-relay.test\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n",
            "AUTH" => {
                auth = cmd.splitn(3, ' ').nth(2).unwrap_or_default().to_owned();
                b"235 2.7.0 Authentication successful\r\n"
            }
            "MAIL" | "RCPT" | "RSET" | "NOOP" => b"250 2.0.0 OK\r\n",
            "DATA" => {
                w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await?;
                let mut data = String::new();
                loop {
                    let mut l = String::new();
                    if r.read_line(&mut l).await? == 0 {
                        return Ok(());
                    }
                    if l.trim_end_matches(['\r', '\n']) == "." {
                        break;
                    }
                    data.push_str(&l);
                }
                let event = data
                    .lines()
                    .find_map(|l| l.strip_prefix("X-SFD-Event: "))
                    .unwrap_or_default()
                    .to_owned();
                f.push(Msg {
                    method: "SMTP".into(),
                    path: event,
                    auth: auth.clone(),
                    body: data,
                });
                b"250 2.0.0 Ok: queued\r\n"
            }
            "QUIT" => {
                w.write_all(b"221 2.0.0 Bye\r\n").await?;
                return Ok(());
            }
            _ => b"502 5.5.2 Command not recognized\r\n",
        };
        w.write_all(answer).await?;
    }
}

async fn start_fake(proto: Proto) -> (u16, Fake) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let respond = match proto {
        Proto::Http(r) => r,
        Proto::Syslog | Proto::Smtp => |_: &Msg, _: &[Msg]| (500, String::new()),
    };
    let fake = Fake {
        msgs: Arc::default(),
        respond,
    };
    let f = fake.clone();
    match proto {
        Proto::Http(_) => {
            let app = Router::new().fallback(http_fake).with_state(f);
            tokio::spawn(async move {
                let _ = axum::serve(l, app).await;
            });
        }
        Proto::Syslog | Proto::Smtp => {
            tokio::spawn(async move {
                while let Ok((s, _)) = l.accept().await {
                    let f = f.clone();
                    tokio::spawn(async move {
                        if matches!(proto, Proto::Syslog) {
                            syslog_conn(s, f).await;
                        } else {
                            let _ = smtp_conn(s, f).await;
                        }
                    });
                }
            });
        }
    }
    (port, fake)
}

#[derive(Clone, Default)]
struct Silent {
    conns: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
}

async fn start_silent() -> (u16, Silent) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let s = Silent::default();
    let c = s.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = l.accept().await {
            c.conns.fetch_add(1, Ordering::SeqCst);
            let bytes = c.bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    bytes.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    (port, s)
}

fn origin(kind: &Kind, port: u16) -> String {
    let scheme = if kind.transport == "smtp" {
        "smtp"
    } else if kind.transport == "syslog" {
        "syslog"
    } else {
        "http"
    };
    format!("{scheme}://127.0.0.1:{port}")
}

fn write_config(
    dir: &Path,
    sources: &str,
    outputs: &[(&Kind, u16)],
    allow: &[(&str, u16)],
    tail: &str,
) -> PathBuf {
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let mut outs = String::new();
    let mut grants = Vec::new();
    for (k, port) in outputs {
        outs.push_str(&format!(
            "\n  - id: {}\n    type: {}\n    min_severity: low\n{}",
            k.id,
            k.ty,
            (k.yaml)(*port)
        ));
        for (name, value) in (k.secrets)(*port) {
            std::fs::write(dir.join("secrets").join(name), value).unwrap();
            grants.push(format!(
                "{{secret: secret://{name}, consumers: [output:{}], destinations: [{}]}}",
                k.id,
                origin(k, *port)
            ));
        }
    }
    let mut rules = String::new();
    for t in ["http", "syslog", "smtp"] {
        let ports: Vec<String> = allow
            .iter()
            .filter(|(tr, _)| *tr == t)
            .map(|(_, p)| p.to_string())
            .collect();
        if ports.is_empty() {
            continue;
        }
        let transports = if t == "http" {
            String::new()
        } else {
            format!(", transports: [{t}]")
        };
        rules.push_str(&format!(
            "\n    - {{host: 127.0.0.1, ports: [{}], class: loopback{transports}}}",
            ports.join(", ")
        ));
    }
    let cfg = dir.join("sfd.yaml");
    write_file(
        &cfg,
        &format!(
            r#"
runtime: {{tenant: {TENANT}, shutdown_drain: 10s, health_log_interval: 1h}}
state: {{provider: sqlite, path: ./data/state.db, durability: normal}}
stream: {{provider: in-process}}
sources:{sources}
outputs:{outs}
egress:
  allow:{rules}
secrets: {{directory: ./secrets, env_prefix: null, grants: [{grants}]}}
delivery: {{idle_poll: 50ms, base_backoff: 1s, max_backoff: 2s}}
{tail}"#,
            grants = grants.join(", "),
        ),
    );
    cfg
}

async fn wait_stage(
    kinds: &[Kind],
    fakes: &[Fake],
    marks: &[usize],
    ev: Ev,
    clock: &ManualClock,
    timeout: Duration,
) -> Vec<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        let got: Vec<bool> = kinds
            .iter()
            .zip(fakes)
            .zip(marks)
            .map(|((k, f), m)| {
                f.msgs()
                    .get(*m..)
                    .unwrap_or_default()
                    .iter()
                    .any(|x| (k.classify)(x) == Some(ev))
            })
            .collect();
        if got.iter().all(|b| *b) || Instant::now() >= deadline {
            return got;
        }
        clock.advance_by(chrono::Duration::seconds(1));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_drained(daemon: &Daemon, timeout: Duration) {
    let hs = daemon.health_state();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        hs.refresh().await;
        let h = hs.snapshot();
        if h.delivery
            .as_ref()
            .is_some_and(|d| d.sinks.iter().all(|s| s.pending == 0 && s.leased == 0))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn unapproved(kinds: &[Kind]) -> (Vec<Option<String>>, Vec<Silent>) {
    let mut problems = Vec::new();
    let mut silents = Vec::new();
    for k in kinds {
        let (port, silent) = start_silent().await;
        silents.push(silent);
        let approved = common::free_port();
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("in.jsonl");
        write_file(&input, "");
        let cfg = write_config(
            dir.path(),
            &jsonl_source("files", &input),
            &[(k, port)],
            &[(k.transport, approved)],
            "",
        );
        let problem = match sfd_daemon::config::load(&cfg) {
            Err(e) => {
                let t = e.to_string();
                (!(t.contains("refused by the egress policy") && t.contains(k.id))).then(|| {
                    format!(
                        "the configuration was refused, but not for egress naming the output: {t}"
                    )
                })
            }
            Ok(loaded) => match Daemon::start(&loaded, DaemonOptions::new(common::clock())).await {
                Err(e) => {
                    let t = e.to_string();
                    (!t.contains("egress")).then(|| format!("startup failed, not for egress: {t}"))
                }
                Ok(d) => {
                    let _ = d.stop().await;
                    Some("a destination the egress policy does not approve was accepted".into())
                }
            },
        };
        problems.push(problem);
    }
    (problems, silents)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_output_type_delivers_updates_resolves_and_respects_egress() {
    common::test_logs();
    let t0 = Instant::now();
    let kinds = kinds();
    let mut problems: Vec<Vec<String>> = kinds.iter().map(|_| Vec::new()).collect();

    let (refusals, silents) = unapproved(&kinds).await;
    for (i, p) in refusals.into_iter().enumerate() {
        if let Some(p) = p {
            problems[i].push(format!("unapproved destination: {p}"));
        }
    }
    loud(&format!(
        "unapproved destinations checked in {:?}",
        t0.elapsed()
    ));

    let mut fakes = Vec::new();
    let mut placed = Vec::new();
    for k in &kinds {
        let (port, fake) = start_fake(k.proto).await;
        fakes.push(fake);
        placed.push(port);
    }
    let set = fixtures::load_packs();
    let dir = tempfile::tempdir().unwrap();
    let inputs_dir = dir.path().join("inputs");
    std::fs::create_dir_all(&inputs_dir).unwrap();
    let mut inputs = fixtures::inputs_for(
        set.get("network-security").unwrap(),
        "dns-tunnel",
        &inputs_dir,
        None,
    );
    // Only the burst matters (a deterministic rule: 20 long DNS queries in 10 minutes), so feed the
    // DNS log around it and nothing else: seconds instead of eight hours of steps.
    let from: chrono::DateTime<chrono::Utc> = "2026-12-01T04:55:00Z".parse().unwrap();
    let to = from + chrono::Duration::minutes(30);
    for i in &mut inputs {
        if i.source_id == "zeek-dns" {
            i.lines.retain(|(t, _)| *t >= from && *t < to);
        } else {
            i.lines.clear();
        }
    }
    let outputs: Vec<(&Kind, u16)> = kinds.iter().zip(placed.iter().copied()).collect();
    let allow: Vec<(&str, u16)> = kinds
        .iter()
        .zip(placed.iter().copied())
        .map(|(k, p)| (k.transport, p))
        .collect();
    let cfg = write_config(
        dir.path(),
        &fixtures::sources_yaml(&inputs),
        &outputs,
        &allow,
        &format!(
            r#"packs:
  directory: {packs}
  enabled: [{{id: network-security}}]
web:
  enabled: true
  listen: "127.0.0.1:0"
  session: {{absolute: 30d, idle: 24h}}
  password: {{memory_kib: 19456, iterations: 2, parallelism: 1}}
"#,
            packs = fixtures::packs_dir().display()
        ),
    );
    let loaded = sfd_daemon::config::load(&cfg).expect("the configuration with every type loads");
    let mclock = ManualClock::new(fixtures::first_time(&inputs) - chrono::Duration::minutes(1));
    let shared: SharedClock = Arc::new(mclock.clone());
    let daemon = Daemon::start(&loaded, DaemonOptions::new(shared))
        .await
        .expect("daemon starts");
    loud(&format!("daemon started in {:?}", t0.elapsed()));
    let api = Api::for_daemon(&daemon);
    let (r, admin) = api.setup("admin", None).await;
    let admin = Auth::Session(admin.unwrap_or_else(|| panic!("setup: {} {}", r.status, r.text)));

    let dns = inputs.iter().find(|i| !i.lines.is_empty()).unwrap();
    mclock.advance_to(fixtures::last_time(&inputs) + chrono::Duration::seconds(1));
    let text: String = dns.lines.iter().map(|(_, l)| format!("{l}\n")).collect();
    common::append(&dns.path, &text);
    let n = dns.lines.len() as u64;
    common::wait_for(Duration::from_secs(60), "the burst processed", || async {
        let h = daemon.health();
        let m = &h.pipeline.metrics;
        (m.events_processed + m.duplicates_skipped >= n).then_some(())
    })
    .await;
    loud(&format!("burst fed in {:?}", t0.elapsed()));
    let zero = vec![0; kinds.len()];
    let created = wait_stage(
        &kinds,
        &fakes,
        &zero,
        Ev::Create,
        &mclock,
        Duration::from_secs(60),
    )
    .await;
    wait_drained(&daemon, Duration::from_secs(30)).await;
    let list = api.get("/v1/findings?limit=100", &admin).await;
    let items = list.json()["items"].as_array().cloned().unwrap_or_default();
    assert_eq!(
        items.len(),
        1,
        "dns-tunnel makes one finding: {}",
        list.text
    );
    let fid = items[0]["finding_id"].as_str().unwrap().to_owned();
    let path = format!("/v1/findings/{fid}");
    let rev = api.get(&path, &admin).await.etag();

    let marks: Vec<usize> = fakes.iter().map(|f| f.msgs().len()).collect();
    let r = api
        .patch(&path, &admin, json!({"action": "acknowledge"}), &rev)
        .await;
    assert_eq!(r.status.as_u16(), 200, "{}", r.text);
    let rev = r.etag();
    let updated = wait_stage(
        &kinds,
        &fakes,
        &marks,
        Ev::Update,
        &mclock,
        Duration::from_secs(30),
    )
    .await;
    wait_drained(&daemon, Duration::from_secs(15)).await;

    let marks: Vec<usize> = fakes.iter().map(|f| f.msgs().len()).collect();
    let r = api
        .patch(&path, &admin, json!({"action": "resolve"}), &rev)
        .await;
    assert_eq!(r.status.as_u16(), 200, "{}", r.text);
    let resolved = wait_stage(
        &kinds,
        &fakes,
        &marks,
        Ev::Resolve,
        &mclock,
        Duration::from_secs(30),
    )
    .await;
    wait_drained(&daemon, Duration::from_secs(15)).await;
    loud(&format!("lifecycle delivered in {:?}", t0.elapsed()));

    let deliveries = api
        .get(&format!("/v1/findings/{fid}/deliveries"), &admin)
        .await
        .json();
    let deliveries = deliveries["items"].as_array().cloned().unwrap_or_default();
    for (i, k) in kinds.iter().enumerate() {
        for (ok, stage) in [
            (created[i], "created"),
            (updated[i], "updated (acknowledged)"),
            (resolved[i], "resolved"),
        ] {
            if !ok {
                problems[i].push(format!("the finding {stage} never reached the destination"));
            }
        }
        let msgs = fakes[i].msgs();
        if let Some(m) = msgs.iter().find(|m| !(k.credential)(m)) {
            problems[i].push(format!(
                "a request without the configured credential: {} {} (authorization {:?})",
                m.method, m.path, m.auth
            ));
        }
        let mine: Vec<&Value> = deliveries
            .iter()
            .filter(|d| d["output_id"] == k.id)
            .collect();
        if let Some(d) = mine.iter().find(|d| d["state"] != "delivered") {
            problems[i].push(format!("an outbox delivery is not delivered: {d}"));
        }
        if !problems[i].is_empty() {
            let seen: Vec<String> = msgs
                .iter()
                .map(|m| format!("{} {}", m.method, m.path))
                .collect();
            problems[i].push(format!("the fake received: {seen:?}"));
            let states: Vec<String> = mine.iter().map(|d| d.to_string()).collect();
            problems[i].push(format!("outbox deliveries: {states:?}"));
        }
    }
    daemon.stop().await.expect("clean stop");

    for (i, s) in silents.iter().enumerate() {
        let (c, b) = (
            s.conns.load(Ordering::SeqCst),
            s.bytes.load(Ordering::SeqCst),
        );
        if c != 0 || b != 0 {
            problems[i].push(format!(
                "the unapproved destination received {c} connection(s) and {b} byte(s)"
            ));
        }
    }

    let mut report = String::new();
    for ((k, p), f) in kinds.iter().zip(&problems).zip(&fakes) {
        if p.is_empty() {
            let msgs = f.msgs();
            let count = |ev| msgs.iter().filter(|m| (k.classify)(m) == Some(ev)).count();
            report.push_str(&format!(
                "PASS {} ({} requests: {} create, {} update, {} resolve)\n",
                k.ty,
                msgs.len(),
                count(Ev::Create),
                count(Ev::Update),
                count(Ev::Resolve)
            ));
        } else {
            report.push_str(&format!("FAIL {}:\n  {}\n", k.ty, p.join("\n  ")));
        }
    }
    loud(&format!("{report}(total {:?})", t0.elapsed()));
    assert!(problems.iter().all(Vec::is_empty), "{report}");
}
