//! Pure matching over a bounded candidate set: ordered sequences (dynamic programming) and N-of-M
//! co-occurrence (bipartite matching).

use chrono::{DateTime, Duration, Utc};

use crate::definition::CStep;

/// One observation able to fill one step, for one subject.
#[derive(Debug, Clone)]
pub(crate) struct Cand {
    pub obs: usize,
    pub step: usize,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub strength: f64,
    pub key: String,
}

impl Cand {
    fn strength_micros(&self) -> u64 {
        (self.strength * 1_000_000.0).round() as u64
    }
}

/// Lexicographic match value: (required matched, matched, strength sum in micro-units).
pub(crate) type Value = (usize, usize, u64);

#[derive(Debug, Clone)]
pub(crate) struct Match {
    pub members: Vec<usize>,
    pub value: Value,
}

impl Match {
    pub fn required_matched(&self) -> usize {
        self.value.0
    }
    pub fn matched(&self) -> usize {
        self.value.1
    }
}

fn anchors(cands: &[Cand]) -> Vec<DateTime<Utc>> {
    let mut a: Vec<DateTime<Utc>> = cands.iter().map(|c| c.start).collect();
    a.sort();
    a.dedup();
    a.reverse();
    a
}

/// Best ordered match.
pub(crate) fn best_sequence(
    steps: &[CStep],
    cands: &[Cand],
    within: Duration,
    allow_skip_required: bool,
) -> Option<Match> {
    let k = steps.len();
    let skippable: Vec<bool> = steps
        .iter()
        .map(|s| !s.required || allow_skip_required)
        .collect();
    let mut by_step: Vec<Vec<usize>> = vec![Vec::new(); k];
    let mut order: Vec<usize> = (0..cands.len()).collect();
    order.sort_by_key(|&i| (cands[i].obs, cands[i].step));
    for i in order {
        by_step[cands[i].step].push(i);
    }
    let all_skippable = |a: usize, b: usize| (a..b).all(|m| skippable[m]);
    let budget = |i: usize, j: usize| -> Option<Duration> {
        let mut total = Duration::zero();
        for s in &steps[i + 1..=j] {
            total += s.max_gap?;
        }
        Some(total)
    };

    let mut best: Option<Match> = None;
    for anchor in anchors(cands) {
        let deadline = anchor + within;
        let eligible = |c: &Cand| c.start >= anchor && c.end <= deadline;
        let mut dp: Vec<Option<(Value, Option<usize>)>> = vec![None; cands.len()];
        for j in 0..k {
            for &di in &by_step[j] {
                let d = &cands[di];
                if !eligible(d) {
                    continue;
                }
                let own: Value = (usize::from(steps[j].required), 1, d.strength_micros());
                let mut cur: Option<(Value, Option<usize>)> = None;
                if all_skippable(0, j) {
                    cur = Some((own, None));
                }
                for (i, prev) in by_step.iter().enumerate().take(j) {
                    if !all_skippable(i + 1, j) {
                        continue;
                    }
                    let b = budget(i, j);
                    for &ci in prev {
                        let Some((pv, _)) = dp[ci] else { continue };
                        let c = &cands[ci];
                        if d.start < c.start {
                            continue;
                        }
                        if let Some(b) = b
                            && d.start - c.end > b
                        {
                            continue;
                        }
                        let v = (pv.0 + own.0, pv.1 + own.1, pv.2 + own.2);
                        if cur.is_none_or(|(cv, _)| v > cv) {
                            cur = Some((v, Some(ci)));
                        }
                    }
                }
                dp[di] = cur;
            }
        }
        // Finals: the last matched step must be followed only by skippable steps.
        let mut local: Option<(Value, usize)> = None;
        for (j, list) in by_step.iter().enumerate() {
            if !all_skippable(j + 1, k) {
                continue;
            }
            for &ci in list {
                if let Some((v, _)) = dp[ci]
                    && local.is_none_or(|(lv, _)| v > lv)
                {
                    local = Some((v, ci));
                }
            }
        }
        if let Some((v, last)) = local
            && best.as_ref().is_none_or(|b| v > b.value)
        {
            let mut members = vec![last];
            let mut p = dp[last].and_then(|(_, p)| p);
            while let Some(ci) = p {
                members.push(ci);
                p = dp[ci].and_then(|(_, p)| p);
            }
            members.reverse();
            best = Some(Match { members, value: v });
        }
    }
    best
}

pub(crate) fn best_co_occurrence(
    steps: &[CStep],
    cands: &[Cand],
    within: Duration,
) -> Option<Match> {
    let m = steps.len();
    // Kuhn's algorithm never unmatches a matched left vertex, so this maximises the required slots
    // matched.
    let mut slot_order: Vec<usize> = (0..m).collect();
    slot_order.sort_by_key(|&j| (!steps[j].required, j));
    let mut keys: Vec<&str> = cands.iter().map(|c| c.key.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    let key_index = |k: &str| keys.binary_search(&k).expect("key interned");

    let mut best: Option<Match> = None;
    for anchor in anchors(cands) {
        let deadline = anchor + within;
        let mut pick: Vec<Vec<Option<usize>>> = vec![vec![None; keys.len()]; m];
        for (ci, c) in cands.iter().enumerate() {
            if c.start < anchor || c.end > deadline {
                continue;
            }
            let ki = key_index(&c.key);
            let slot = &mut pick[c.step][ki];
            let better = match *slot {
                None => true,
                Some(prev) => {
                    let p = &cands[prev];
                    (c.strength_micros(), c.obs) > (p.strength_micros(), p.obs)
                }
            };
            if better {
                *slot = Some(ci);
            }
        }
        let mut right: Vec<Option<usize>> = vec![None; keys.len()];
        for &j in &slot_order {
            let mut seen = vec![false; keys.len()];
            augment(j, &pick, &mut right, &mut seen);
        }
        let mut members: Vec<(usize, usize)> = Vec::new();
        for (ki, slot) in right.iter().enumerate() {
            if let Some(j) = *slot {
                members.push((j, pick[j][ki].expect("matched edge exists")));
            }
        }
        if members.is_empty() {
            continue;
        }
        members.sort_by_key(|&(j, _)| j);
        let value: Value = members.iter().fold((0, 0, 0), |acc, &(j, ci)| {
            (
                acc.0 + usize::from(steps[j].required),
                acc.1 + 1,
                acc.2 + cands[ci].strength_micros(),
            )
        });
        if best.as_ref().is_none_or(|b| value > b.value) {
            best = Some(Match {
                members: members.into_iter().map(|(_, ci)| ci).collect(),
                value,
            });
        }
    }
    best
}

fn augment(
    slot: usize,
    pick: &[Vec<Option<usize>>],
    right: &mut [Option<usize>],
    seen: &mut [bool],
) -> bool {
    for ki in 0..right.len() {
        if pick[slot][ki].is_none() || seen[ki] {
            continue;
        }
        seen[ki] = true;
        let free = match right[ki] {
            None => true,
            Some(other) => augment(other, pick, right, seen),
        };
        if free {
            right[ki] = Some(slot);
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn step(name: &str, required: bool, gap_min: Option<i64>) -> CStep {
        CStep {
            name: name.into(),
            signals: BTreeSet::new(),
            entity_types: BTreeSet::new(),
            required,
            max_gap: gap_min.map(Duration::minutes),
            weight: 1.0,
            min_score: None,
        }
    }

    fn t(min: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + min * 60, 0).unwrap()
    }

    fn cands(spec: &[(usize, i64, i64)]) -> Vec<Cand> {
        let mut v: Vec<Cand> = spec
            .iter()
            .map(|&(s, a, b)| Cand {
                obs: 0,
                step: s,
                start: t(a),
                end: t(b),
                strength: 1.0,
                key: String::new(),
            })
            .collect();
        v.sort_by_key(|c| c.start);
        for (i, c) in v.iter_mut().enumerate() {
            c.obs = i;
            c.key = format!("k{i}");
        }
        v
    }

    #[test]
    fn sequence_respects_order_gaps_and_optional() {
        let steps = vec![
            step("a", true, None),
            step("b", false, Some(10)),
            step("c", true, Some(10)),
        ];
        let c = cands(&[(0, 0, 0), (2, 15, 15)]);
        let m = best_sequence(&steps, &c, Duration::minutes(30), false).unwrap();
        assert_eq!(m.matched(), 2);
        let c = cands(&[(2, 0, 0), (0, 5, 5)]);
        assert!(best_sequence(&steps, &c, Duration::minutes(30), false).is_none());
        let c = cands(&[(0, 0, 0), (1, 10, 10), (2, 20, 20)]);
        assert_eq!(
            best_sequence(&steps, &c, Duration::minutes(30), false)
                .unwrap()
                .matched(),
            3
        );
        let c = cands(&[(0, 0, 0), (1, 11, 11), (2, 20, 20)]);
        assert_eq!(
            best_sequence(&steps, &c, Duration::minutes(30), false)
                .unwrap()
                .matched(),
            2
        );
        let c = cands(&[(0, 0, 0), (1, 10, 10), (2, 20, 31)]);
        assert!(best_sequence(&steps, &c, Duration::minutes(30), false).is_none());
    }

    #[test]
    fn co_occurrence_needs_distinct_keys() {
        let steps = vec![step("a", false, None), step("b", false, None)];
        let mut c = cands(&[(0, 0, 0), (1, 5, 5)]);
        c[0].key = "same".into();
        c[1].key = "same".into();
        let m = best_co_occurrence(&steps, &c, Duration::minutes(30)).unwrap();
        assert_eq!(m.matched(), 1);
        c[1].key = "other".into();
        let m = best_co_occurrence(&steps, &c, Duration::minutes(30)).unwrap();
        assert_eq!(m.matched(), 2);
    }
}
