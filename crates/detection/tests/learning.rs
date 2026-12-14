mod common;

use common::*;
use serde_json::json;
use sfd_contracts::Event;
use sfd_detection::testing::{
    Rng, Split, assert_crash_invariant, assert_split_invariant, event, standard_crashes, t_ms,
};

const FLOW: &str = "network.flow";
const HOUR: i64 = 60 * MIN;
const DAY: i64 = 24 * HOUR;

fn volume(seasonal: bool) -> serde_json::Value {
    let mut baseline = json!({"warmup": {"min_windows": 12}});
    if seasonal {
        baseline["seasonality"] = json!("hour_of_day");
    }
    json!({
        "detector": "baseline-deviation", "signal": FLOW, "key": {"entity": "host"},
        "field": "orig_bytes", "aggregate": "sum", "window": "15m", "direction": "rise",
        "z_threshold": 6, "relative_rise": 2.0, "combine": "all", "sustained_windows": 1,
        "baseline": baseline
    })
}

fn flow(host: &str, ms: i64, bytes: f64, seq: u64) -> Event {
    event(format!("{host}-{ms}-{seq}"), "zeek", FLOW, t_ms(ms))
        .entity("host", host)
        .attr("orig_bytes", bytes)
        .build()
}

fn host(rng: &mut Rng, name: &str, from_ms: i64, days: i64, day_factor: f64) -> Vec<Event> {
    let mut out = Vec::new();
    let mut t = from_ms;
    while t < days * DAY {
        let hour = (t % DAY) / HOUR;
        let f = if (8..20).contains(&hour) {
            day_factor
        } else {
            1.0
        };
        out.push(flow(
            name,
            t + rng.below(170_000) as i64,
            (5_000.0 + 30_000.0 * rng.f64()) * f,
            0,
        ));
        t += 3 * MIN;
    }
    out
}

fn diurnal() -> Vec<Event> {
    let mut rng = Rng::new(109);
    let mut ev = Vec::new();
    for (i, h) in ["h11", "h12", "h13", "h14"].iter().enumerate() {
        ev.extend(host(&mut rng, h, 0, 4, if i == 2 { 20.0 } else { 1.0 }));
    }
    for i in 0..20 {
        ev.push(flow(
            "h13",
            3 * DAY + 2 * HOUR + i * 90_000 + rng.below(30_000) as i64,
            150_000.0 + 100_000.0 * rng.f64(),
            7,
        ));
    }
    ev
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

fn rises(drafts: &[sfd_plugins::ObservationDraft], host: &str) -> Vec<(i64, i64)> {
    for_host(drafts, host)
        .iter()
        .filter(|d| d.signal_type.as_str() != "detection.insufficient_coverage")
        .map(|d| {
            let s = d.attributes["window_start_ms"].as_i64().unwrap()
                - sfd_detection::testing::origin().timestamp_millis();
            (s / DAY, s % DAY / MIN)
        })
        .collect()
}

#[tokio::test]
async fn a_diurnal_host_is_learned_and_its_night_transfer_still_caught() {
    let f = finish(diurnal(), 4 * DAY);
    for seasonal in [true, false] {
        let d = det(volume(seasonal));
        let out = whole(d.as_ref(), &f).await;
        let got = rises(&out.drafts, "h13");
        let per_day: Vec<usize> = (0..4)
            .map(|day| got.iter().filter(|(d, _)| *d == day).count())
            .collect();
        println!("seasonal={seasonal}: h13 observations per day {per_day:?}: {got:?}");
        if seasonal {
            assert!(
                got.iter().all(|(_, m)| !(8 * 60..20 * 60).contains(m)),
                "{got:?}"
            );
            assert!(
                got.contains(&(3, 120)) || got.contains(&(3, 135)),
                "{got:?}"
            );
        }
        for h in ["h11", "h12", "h14"] {
            assert!(rises(&out.drafts, h).is_empty(), "seasonal={seasonal} {h}");
        }
    }
}

#[tokio::test]
async fn learning_is_visible_and_split_and_crash_invariant() {
    let f = finish(diurnal(), 4 * DAY);
    let mut c = volume(true);
    c["report_insufficient_coverage"] = json!(true);
    let d = det(c);
    let out = assert_split_invariant(
        d.as_ref(),
        &f,
        &[Split::Whole, Split::Chunks(997), Split::Chunks(5000)],
    )
    .await;
    let cov: Vec<_> = with_signal(&out.drafts, "detection.insufficient_coverage")
        .into_iter()
        .filter(|d| d.attributes["coverage"]["status"] == "learning")
        .collect();
    assert!(!cov.is_empty(), "a key in learning says so");
    let until = cov[0].attributes["coverage"]["until_ms"].as_i64().unwrap();
    assert_eq!(
        until - sfd_detection::testing::origin().timestamp_millis(),
        24 * HOUR,
        "learning lasts one cycle"
    );
    let crashes: Vec<_> = standard_crashes(f.len()).into_iter().step_by(6).collect();
    assert_crash_invariant(d.as_ref(), &f, &crashes).await;
}

#[tokio::test]
async fn a_new_key_cannot_be_taught_an_extreme_level() {
    let mut rng = Rng::new(7);
    let mut ev = Vec::new();
    for h in ["h11", "h12", "h14", "h15"] {
        ev.extend(host(&mut rng, h, 0, 3, 1.0));
    }
    let mut t = DAY + 3 * HOUR;
    while t < 3 * DAY {
        ev.push(flow("evil", t, 1.0e9 / 5.0, 9));
        t += 3 * MIN;
    }
    let f = finish(ev, 3 * DAY);
    for seasonal in [true, false] {
        let d = det(volume(seasonal));
        let out = whole(d.as_ref(), &f).await;
        let got = rises(&out.drafts, "evil");
        let closed = (3 * DAY - (DAY + 3 * HOUR)) / (15 * MIN) - 1;
        assert_eq!(got.len() as i64, closed, "seasonal={seasonal}");
        assert!(
            got.iter().any(|(d, m)| *d == 2 && *m > 3 * 60),
            "still reported after learning"
        );
        let first = for_host(&out.drafts, "evil")[0];
        assert_eq!(first.attributes["coverage"]["status"], "learning");
        assert!(first.attributes["population"]["floor"].as_f64().unwrap() > 0.0);
    }
}

#[tokio::test]
async fn learning_can_be_disabled_and_changes_the_version_deliberately() {
    let v = |c: serde_json::Value| det(c).descriptor().version.clone();
    let mut off = volume(false);
    off["baseline"]["learning"] = json!({"enabled": false});
    let mut explicit = volume(false);
    explicit["baseline"]["learning"] =
        json!({"enabled": true, "period": "24h", "population_factor": 100.0});
    assert_eq!(
        v(volume(false)),
        v(explicit),
        "explicit defaults equal omitted"
    );
    assert_ne!(v(volume(false)), v(off.clone()));
    let f = finish(diurnal(), 4 * DAY);
    let out = whole(det(off).as_ref(), &f).await;
    assert!(rises(&out.drafts, "h13").len() > 100);
}
