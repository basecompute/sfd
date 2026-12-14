#![allow(dead_code)]

use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

#[derive(Debug, Clone)]
pub enum Act {
    Bytes(Vec<u8>),
    Sleep(Duration),
    Abort,
    HoldUntilClosed,
}

#[derive(Clone)]
pub struct Raw {
    pub port: u16,
    pub scripts: Arc<Mutex<VecDeque<Vec<Act>>>>,
    pub bodies: Arc<Mutex<Vec<Value>>>,
    pub closed_by_client: Arc<AtomicUsize>,
    pub closed: Arc<Notify>,
}

impl Raw {
    pub fn push(&self, acts: Vec<Act>) {
        self.scripts.lock().unwrap().push_back(acts);
    }
    pub fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().unwrap().clone()
    }
}

async fn read_request(sock: &mut TcpStream, buf: &mut Vec<u8>) -> Option<(String, Vec<u8>)> {
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let len = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while buf.len() < end + 4 + len {
                let mut tmp = [0u8; 8192];
                let n = sock.read(&mut tmp).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = buf[end + 4..end + 4 + len].to_vec();
            buf.drain(..end + 4 + len);
            let line = head.lines().next().unwrap_or("").to_owned();
            return Some((line, body));
        }
        let mut tmp = [0u8; 8192];
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

pub async fn start() -> Raw {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw = Raw {
        port: listener.local_addr().unwrap().port(),
        scripts: Arc::default(),
        bodies: Arc::default(),
        closed_by_client: Arc::default(),
        closed: Arc::new(Notify::new()),
    };
    let r = raw.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let r = r.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while let Some((line, body)) = read_request(&mut sock, &mut buf).await {
                    if line.starts_with("GET /v1/models") {
                        let b = json!({"object": "list", "data": [{"id": "m", "loaded": true,
                            "meta": {"n_ctx": 100000}, "runtime": {"id": "mock", "version": "1"},
                            "capabilities": {"descriptor_version": 1, "load": {"max_batch_size": 8},
                                "workload": {"causal_generation": true}, "dialect": {"enable_thinking": true}}}]})
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{b}",
                            b.len()
                        );
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    r.bodies
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap_or(Value::Null));
                    let acts = r.scripts.lock().unwrap().pop_front().unwrap_or_default();
                    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for a in acts {
                        match a {
                            Act::Bytes(b) => {
                                let mut c = format!("{:x}\r\n", b.len()).into_bytes();
                                c.extend_from_slice(&b);
                                c.extend_from_slice(b"\r\n");
                                if sock.write_all(&c).await.is_err() || sock.flush().await.is_err()
                                {
                                    return;
                                }
                            }
                            Act::Sleep(d) => tokio::time::sleep(d).await,
                            Act::Abort => return,
                            Act::HoldUntilClosed => {
                                let mut tmp = [0u8; 1024];
                                loop {
                                    match sock.read(&mut tmp).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {}
                                    }
                                }
                                r.closed_by_client.fetch_add(1, Ordering::SeqCst);
                                r.closed.notify_waiters();
                                return;
                            }
                        }
                    }
                    if sock.write_all(b"0\r\n\r\n").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    raw
}

pub fn split_at(bytes: &[u8], cuts: &[usize]) -> Vec<Act> {
    let mut out = Vec::new();
    let mut last = 0;
    let mut cuts: Vec<usize> = cuts
        .iter()
        .copied()
        .filter(|c| *c > 0 && *c < bytes.len())
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    for c in cuts {
        out.push(Act::Bytes(bytes[last..c].to_vec()));
        last = c;
    }
    out.push(Act::Bytes(bytes[last..].to_vec()));
    out
}

pub fn every_byte(bytes: &[u8]) -> Vec<Act> {
    bytes.iter().map(|b| Act::Bytes(vec![*b])).collect()
}
