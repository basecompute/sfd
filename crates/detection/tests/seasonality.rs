//! Safe seasonality: a cold hour bucket is judged against the global baseline, and a window
//! anomalous against it is never folded into the cold bucket.

mod common;

use common::*;
use serde_json::json;
use sfd_contracts::Event;
use sfd_detection::testing::{Rng, Split, assert_split_invariant, event, t_ms};

const FLOW: &str = "network.flow";
const HOUR: i64 = 60 * MIN;
const DAY: i64 = 24 * HOUR;

fn cfg(fill_empty: bool) -> serde_json::Value {
    let mut c = json!({
        "detector": "baseline-deviation", "signal": FLOW, "key": {"entity": "host"},
        "field": "orig_bytes", "aggregate": "sum", "window": "15m", "direction": "rise",
        "z_threshold": 6, "relative_rise": 2.0, "combine": "all", "sustained_windows": 1,
        "baseline": {"seasonality": "hour_of_day", "warmup": {"min_windows": 12}}
    });
    if fill_empty {
        c["fill_empty_windows"] = json!("1d");
    }
    c
}

fn flow(host: &str, ms: i64, bytes: f64, seq: u64) -> Event {
    event(format!("{host}-{ms}-{seq}"), "zeek", FLOW, t_ms(ms))
        .entity("host", host)
        .attr("orig_bytes", bytes)
        .build()
}

fn background(rng: &mut Rng, host: &str, days: i64, from_h: i64, to_h: i64) -> Vec<Event> {
    let mut out = Vec::new();
    for d in 0..days {
        let mut t = d * DAY + from_h * HOUR;
        while t < d * DAY + to_h * HOUR {
            out.push(flow(
                host,
                t + rng.below(60_000) as i64,
                5_000.0 + 30_000.0 * rng.f64(),
                0,
            ));
            t += 2 * MIN;
        }
    }
    out
}

fn transfer(rng: &mut Rng, host: &str, start: i64) -> Vec<Event> {
    (0..30)
        .map(|i| {
            flow(
                host,
                start + i * MIN + rng.below(50_000) as i64,
                140e6 * (0.9 + 0.2 * rng.f64()),
                1,
            )
        })
        .collect()
}

fn finish(mut ev: Vec<Event>, end: i64) -> sfd_detection::testing::Feed {
    ev.sort_by(|a, b| {
        a.event_time
            .cmp(&b.event_time)
            .then(a.event_id.cmp(&b.event_id))
    });
    ev.push(flow("flush", end, 1.0, 0));
    ev.push(flow("flush", end + MIN, 1.0, 1));
    feed(ev)
}

fn fired(drafts: &[sfd_plugins::ObservationDraft], host: &str) -> Vec<(i64, i64)> {
    for_host(drafts, host)
        .iter()
        .map(|d| {
            let s = ms_of(d.window.start);
            (s / DAY, (s % DAY) / HOUR)
        })
        .collect()
}

#[tokio::test]
async fn established_host_first_night_is_caught_and_repeats_keep_firing() {
    for fill in [false, true] {
        let mut rng = Rng::new(3);
        let mut ev = background(&mut rng, "h13", 7, 0, 24);
        ev.extend(background(&mut rng, "h14", 7, 0, 24));
        for night in 2..7 {
            ev.extend(transfer(&mut rng, "h13", night * DAY + 2 * HOUR));
        }
        let f = finish(ev, 7 * DAY + HOUR);
        let d = det(cfg(fill));
        let out = assert_split_invariant(d.as_ref(), &f, &[Split::Whole, Split::Chunks(997)]).await;
        let got = fired(&out.drafts, "h13");
        for night in 2..7 {
            assert!(
                got.contains(&(night, 2)),
                "fill={fill}: night {night} reported: {got:?}"
            );
        }
        assert!(
            got.iter().all(|(_, h)| *h == 2),
            "fill={fill}: only the transfers: {got:?}"
        );
        assert!(
            fired(&out.drafts, "h14").is_empty(),
            "fill={fill}: quiet host stays quiet"
        );
    }
}

#[tokio::test]
async fn new_host_first_activity_in_an_hour_is_caught() {
    for fill in [false, true] {
        let mut rng = Rng::new(4);
        let mut ev = background(&mut rng, "h13", 1, 0, 6);
        ev.extend(background(&mut rng, "h13", 1, 7, 24));
        for h in ["h11", "h12", "h14"] {
            ev.extend(background(&mut rng, h, 1, 0, 24));
        }
        ev.extend(transfer(&mut rng, "h13", 6 * HOUR));
        let f = finish(ev, DAY + HOUR);
        let d = det(cfg(fill));
        let out = assert_split_invariant(d.as_ref(), &f, &[Split::Whole, Split::Chunks(501)]).await;
        let got = fired(&out.drafts, "h13");
        assert!(
            got.contains(&(0, 6)),
            "fill={fill}: first-day transfer reported: {got:?}"
        );
        let first = for_host(&out.drafts, "h13")[0];
        assert_eq!(first.attributes["coverage"]["status"], "learning");
        assert!(first.attributes["population"]["floor"].as_f64().unwrap() > 0.0);
    }
}

#[tokio::test]
async fn quiet_hours_and_a_night_transfer() {
    for fill in [false, true] {
        let mut rng = Rng::new(5);
        let mut ev = background(&mut rng, "h20", 5, 8, 18);
        ev.extend(transfer(&mut rng, "h20", 4 * DAY + 2 * HOUR));
        let f = finish(ev, 5 * DAY);
        let d = det(cfg(fill));
        let out = assert_split_invariant(d.as_ref(), &f, &[Split::Whole, Split::Chunks(333)]).await;
        let got = fired(&out.drafts, "h20");
        assert!(
            got.contains(&(4, 2)),
            "fill={fill}: night transfer reported: {got:?}"
        );
        assert!(got.iter().all(|(_, h)| *h == 2), "fill={fill}: {got:?}");
    }
}

#[tokio::test]
async fn nightly_job_from_the_first_night_behaves_as_without_seasonality() {
    let mut rng = Rng::new(6);
    let mut ev = background(&mut rng, "h15", 3, 0, 24);
    for h in ["h11", "h12", "h14"] {
        ev.extend(background(&mut rng, h, 3, 0, 24));
    }
    for night in 0..3 {
        ev.extend(transfer(&mut rng, "h15", night * DAY + 2 * HOUR));
    }
    let f = finish(ev, 3 * DAY + HOUR);
    let mut plain = cfg(false);
    plain["baseline"] = json!({"warmup": {"min_windows": 12}});
    let a = whole(det(plain).as_ref(), &f).await;
    let b = whole(det(cfg(false)).as_ref(), &f).await;
    let nights = |v: Vec<(i64, i64)>| {
        v.into_iter()
            .map(|(d, _)| d)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        nights(fired(&a.drafts, "h15")),
        nights(fired(&b.drafts, "h15"))
    );
    assert_eq!(
        nights(fired(&b.drafts, "h15")),
        [0, 1, 2].into_iter().collect()
    );
}
