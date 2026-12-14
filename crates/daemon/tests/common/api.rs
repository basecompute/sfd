//! A small client for the daemon's API over a real socket: sessions (cookie + CSRF), bearer tokens,
//! JSON requests, and a live `GET /v1/events/stream` reader.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

pub const PASSWORD: &str = "correct horse battery staple";

#[derive(Clone, Debug)]
pub struct Session {
    pub cookie: String,
    pub csrf: String,
    pub user_id: String,
}

#[derive(Clone, Debug)]
pub enum Auth {
    None,
    Session(Session),
    Bearer(String),
}

#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub text: String,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
    }
    pub fn etag(&self) -> String {
        self.header("etag")
            .expect("etag")
            .trim_matches('"')
            .to_owned()
    }
}

#[derive(Clone)]
pub struct Api {
    pub base: String,
    pub client: reqwest::Client,
    pub setup_token: Option<String>,
}

impl Api {
    pub fn new(base: String, client: reqwest::Client) -> Self {
        Self {
            base,
            client,
            setup_token: None,
        }
    }

    pub fn for_daemon(daemon: &sfd_daemon::Daemon) -> Self {
        Self::http(daemon.api_addr().expect("API listener"))
            .with_setup_token(daemon.setup_token().map(str::to_owned))
    }

    pub fn with_setup_token(mut self, token: Option<String>) -> Self {
        self.setup_token = token;
        self
    }

    pub fn http(addr: std::net::SocketAddr) -> Self {
        Self::new(format!("http://{addr}"), super::http_client())
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        auth: &Auth,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Resp {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base, path))
            .timeout(std::time::Duration::from_secs(60));
        match auth {
            Auth::None => {}
            Auth::Session(s) => {
                req = req
                    .header("cookie", &s.cookie)
                    .header("x-csrf-token", &s.csrf);
            }
            Auth::Bearer(t) => {
                req = req.header("authorization", format!("Bearer {t}"));
            }
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&b).unwrap());
        }
        let r = req.send().await.unwrap();
        let status = r.status();
        let headers = r.headers().clone();
        let text = r.text().await.unwrap_or_default();
        Resp {
            status,
            headers,
            text,
        }
    }

    pub async fn get(&self, path: &str, auth: &Auth) -> Resp {
        self.send(Method::GET, path, auth, None, &[]).await
    }

    pub async fn post(&self, path: &str, auth: &Auth, body: Value) -> Resp {
        self.send(Method::POST, path, auth, Some(body), &[]).await
    }

    pub async fn put(&self, path: &str, auth: &Auth, body: Value) -> Resp {
        self.send(Method::PUT, path, auth, Some(body), &[]).await
    }

    pub async fn patch(&self, path: &str, auth: &Auth, body: Value, if_match: &str) -> Resp {
        let quoted = format!("\"{if_match}\"");
        self.send(
            Method::PATCH,
            path,
            auth,
            Some(body),
            &[("if-match", &quoted)],
        )
        .await
    }

    pub async fn setup(
        &self,
        username: &str,
        setup_token: Option<&str>,
    ) -> (Resp, Option<Session>) {
        let mut body = json!({"username": username, "password": PASSWORD});
        if let Some(t) = setup_token.or(self.setup_token.as_deref()) {
            body["setup_token"] = json!(t);
        }
        let r = self.post("/v1/setup", &Auth::None, body).await;
        let s = (r.status == StatusCode::CREATED).then(|| session_from(&r));
        (r, s)
    }

    pub async fn login_ok(&self, username: &str, password: &str) -> Session {
        let r = self
            .post(
                "/v1/auth/login",
                &Auth::None,
                json!({"username": username, "password": password}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        session_from(&r)
    }

    pub async fn user(&self, admin: &Session, username: &str, role: &str) -> Session {
        let r = self
            .post(
                "/v1/users",
                &Auth::Session(admin.clone()),
                json!({"username": username, "password": PASSWORD, "role": role}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        self.login_ok(username, PASSWORD).await
    }

    pub async fn token(&self, admin: &Session, scopes: &[&str]) -> String {
        self.token_for(admin, scopes, &[]).await
    }

    pub async fn token_for(&self, admin: &Session, scopes: &[&str], sources: &[&str]) -> String {
        let mut body = json!({"name": format!("t-{}", scopes.join("-")), "scopes": scopes});
        if !sources.is_empty() {
            body["sources"] = json!(sources);
        }
        let r = self
            .post("/v1/tokens", &Auth::Session(admin.clone()), body)
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json()["secret"].as_str().unwrap().to_owned()
    }

    pub async fn stream(&self, auth: &Auth) -> Stream {
        self.sse("/v1/events/stream", auth).await
    }

    pub async fn sse(&self, path: &str, auth: &Auth) -> Stream {
        let mut req = self.client.get(format!("{}{}", self.base, path));
        match auth {
            Auth::Session(s) => req = req.header("cookie", &s.cookie),
            Auth::Bearer(t) => req = req.header("authorization", format!("Bearer {t}")),
            Auth::None => {}
        }
        let resp = req.timeout(Duration::from_secs(3600)).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (e, done) = (events.clone(), ended.clone());
        tokio::spawn(async move {
            let mut resp = resp;
            let mut buf = String::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(i) = buf.find("\n\n") {
                    let frame: String = buf.drain(..i + 2).collect();
                    let mut name = "message".to_owned();
                    let mut data = String::new();
                    for line in frame.lines() {
                        if let Some(v) = line.strip_prefix("event:") {
                            name = v.trim().to_owned();
                        } else if let Some(v) = line.strip_prefix("data:") {
                            data.push_str(v.trim_start());
                        }
                    }
                    let v = serde_json::from_str(&data).unwrap_or(Value::Null);
                    e.lock().unwrap().push((name, v));
                }
            }
            done.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        Stream { events, ended }
    }
}

impl Stream {
    pub fn named(&self, name: &str) -> Vec<Value> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect()
    }
}

pub struct Stream {
    pub events: Arc<Mutex<Vec<(String, Value)>>>,
    pub ended: Arc<std::sync::atomic::AtomicBool>,
}

impl Stream {
    pub fn changes(&self) -> Vec<Value> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, _)| n == "change")
            .map(|(_, v)| v.clone())
            .collect()
    }
    pub fn names(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }
    pub fn ended(&self) -> bool {
        self.ended.load(std::sync::atomic::Ordering::SeqCst)
    }
}

pub fn session_from(r: &Resp) -> Session {
    let cookie = r.header("set-cookie").expect("set-cookie");
    let pair = cookie.split(';').next().unwrap().to_owned();
    let v = r.json();
    Session {
        cookie: pair,
        csrf: v["csrf_token"].as_str().unwrap().to_owned(),
        user_id: v["user"]["user_id"].as_str().unwrap().to_owned(),
    }
}
