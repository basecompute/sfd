//! Cycle safety for chained correlators: correlators may consume other correlators' output signals,
//! so the host needs an evaluation order and must reject cycles.

use std::collections::{BTreeMap, BTreeSet};

use sfd_contracts::DetectorId;
use sfd_plugins::CorrelatorDescriptor;

use crate::error::CorrelationError;

pub fn evaluation_order(
    correlators: &[CorrelatorDescriptor],
) -> Result<Vec<DetectorId>, CorrelationError> {
    let mut by_id: BTreeMap<&DetectorId, &CorrelatorDescriptor> = BTreeMap::new();
    for c in correlators {
        if by_id.insert(&c.id, c).is_some() {
            return Err(CorrelationError::DuplicateId(c.id.to_string()));
        }
    }
    let mut succ: BTreeMap<&DetectorId, BTreeSet<&DetectorId>> = BTreeMap::new();
    let mut indeg: BTreeMap<&DetectorId, usize> = by_id.keys().map(|k| (*k, 0)).collect();
    for (a, da) in &by_id {
        let outs: BTreeSet<_> = da.output_signals.iter().collect();
        for (b, db) in &by_id {
            if db.input_signals.iter().any(|s| outs.contains(s)) {
                if a == b {
                    return Err(CorrelationError::Cycle {
                        cycle: vec![a.to_string(), a.to_string()],
                    });
                }
                if succ.entry(*a).or_default().insert(*b) {
                    *indeg.get_mut(*b).expect("node") += 1;
                }
            }
        }
    }
    let mut ready: BTreeSet<&DetectorId> = indeg
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(k, _)| *k)
        .collect();
    let mut order = Vec::with_capacity(by_id.len());
    while let Some(n) = ready.pop_first() {
        order.push(n.clone());
        if let Some(next) = succ.get(n) {
            for m in next {
                let d = indeg.get_mut(*m).expect("node");
                *d -= 1;
                if *d == 0 {
                    ready.insert(*m);
                }
            }
        }
    }
    if order.len() == by_id.len() {
        return Ok(order);
    }
    // Each has a remaining predecessor (its in-degree is still positive), so walking predecessors
    // from any of them must revisit a node: that closes a cycle.
    let remaining: BTreeSet<&DetectorId> = indeg
        .iter()
        .filter(|(_, d)| **d > 0)
        .map(|(k, _)| *k)
        .collect();
    let start = *remaining.first().expect("non-empty");
    Err(CorrelationError::Cycle {
        cycle: predecessor_cycle(start, &succ, &remaining),
    })
}

fn predecessor_cycle(
    from: &DetectorId,
    succ: &BTreeMap<&DetectorId, BTreeSet<&DetectorId>>,
    remaining: &BTreeSet<&DetectorId>,
) -> Vec<String> {
    let pred = |n: &DetectorId| -> Option<&DetectorId> {
        succ.iter()
            .filter(|(p, s)| remaining.contains(**p) && s.contains(n))
            .map(|(p, _)| *p)
            .next()
    };
    let mut path: Vec<&DetectorId> = vec![from];
    let mut cur = from;
    while let Some(p) = pred(cur) {
        if let Some(at) = path.iter().position(|x| *x == p) {
            let mut cycle = vec![p.to_string()];
            cycle.extend(path[at + 1..].iter().rev().map(|d| d.to_string()));
            cycle.push(p.to_string());
            return cycle;
        }
        path.push(p);
        cur = p;
    }
    // Unreachable for a remaining node; report the walk rather than panic.
    path.iter().map(|d| d.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sfd_contracts::SignalType;

    fn desc(id: &str, ins: &[&str], outs: &[&str]) -> CorrelatorDescriptor {
        CorrelatorDescriptor {
            id: DetectorId::new(id).unwrap(),
            version: "1".into(),
            input_signals: ins.iter().map(|s| SignalType::new(*s).unwrap()).collect(),
            output_signals: outs.iter().map(|s| SignalType::new(*s).unwrap()).collect(),
            max_lookback: chrono::Duration::hours(1),
        }
    }

    #[test]
    fn orders_chains_and_rejects_cycles() {
        let a = desc("a", &["x.raw"], &["x.a"]);
        let b = desc("b", &["x.a", "x.raw"], &["x.b"]);
        let c = desc("c", &["x.b"], &["x.c"]);
        let order = evaluation_order(&[c.clone(), b.clone(), a.clone()]).unwrap();
        let ids: Vec<&str> = order.iter().map(|d| d.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);

        let a2 = desc("a", &["x.c"], &["x.a"]);
        match evaluation_order(&[a2, b, c]) {
            Err(CorrelationError::Cycle { cycle }) => {
                assert_eq!(cycle.first(), cycle.last());
                assert_eq!(cycle.len(), 4, "{cycle:?}");
            }
            other => panic!("expected a cycle, got {other:?}"),
        }
        let selfie = desc("s", &["x.s"], &["x.s"]);
        assert!(matches!(
            evaluation_order(&[selfie]),
            Err(CorrelationError::Cycle { .. })
        ));
        assert!(matches!(
            evaluation_order(&[a.clone(), a]),
            Err(CorrelationError::DuplicateId(_))
        ));
    }
}
