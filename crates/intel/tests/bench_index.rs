//! Throughput and storage of the classification index (ignored; run in release): `cargo test -p
//! sfd-intel --release --test bench_index -- --ignored --nocapture`

mod common;

use std::time::Instant;

use common::*;
use sfd_contracts::Classification;
use sfd_intel::classes::EVENT_CLASS_NAMESPACE;
use sfd_intel::{IntelConfig, IntelStage};

const EVENTS: u64 = 20_000;
const BATCH: usize = 256;

async fn bench(label: &str, class_of: impl Fn(u64) -> Classification) {
    let (_c, shared) = clock();
    let s = store(&shared).await;
    let t = tenant();
    // A routed detector that never emits: the cost measured is the stage's own.
    let stage = IntelStage::builder(IntelConfig::default())
        .detector(arc(Counting::new(
            "logins",
            &["auth.login"],
            "auth.burst",
            u64::MAX,
        )))
        .build()
        .unwrap();
    let events: Vec<_> = (0..EVENTS)
        .map(|n| {
            classified(
                event_for(
                    &t,
                    n,
                    n as i64,
                    "auth.login",
                    &format!("h{}", n % 50),
                    class_of(n),
                ),
                n,
            )
        })
        .collect();
    let started = Instant::now();
    for part in events.chunks(BATCH) {
        run_batch(&stage, &s, &t, part, &shared).await.unwrap();
    }
    let secs = started.elapsed().as_secs_f64();
    let file_bytes: u64 = ["", "-wal"]
        .iter()
        .map(|sfx| {
            std::fs::metadata(format!("{}{sfx}", s.path().display()))
                .map(|m| m.len())
                .unwrap_or(0)
        })
        .sum();
    let mut conn = s.read().await.unwrap();
    let mut rows = 0u64;
    let mut bytes = 0u64;
    let mut after: Option<String> = None;
    loop {
        let page = sfd_state::KvState::scan(
            &mut conn,
            &t,
            EVENT_CLASS_NAMESPACE,
            "",
            after.as_deref(),
            1000,
        )
        .await
        .unwrap();
        for e in &page.entries {
            rows += 1;
            bytes += (e.key.len() + e.value.len()) as u64;
        }
        match page.next_after {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    println!(
        "{label}: {EVENTS} events in {secs:.2} s = {:.0} events/s; index rows {rows} ({:.3}/event), \
         key+value bytes {bytes} ({:.1}/event); database+WAL {:.1} MB",
        EVENTS as f64 / secs,
        rows as f64 / EVENTS as f64,
        bytes as f64 / EVENTS as f64,
        file_bytes as f64 / 1e6
    );
}

#[tokio::test]
#[ignore]
async fn classification_index_cost() {
    bench("uniform source", |_| Classification::Internal).await;
    bench("mixed source (1 in 100 restricted)", |n| {
        if n % 100 == 37 {
            Classification::Restricted
        } else {
            Classification::Internal
        }
    })
    .await;
}
