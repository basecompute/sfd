//! Registration checks and the correlator evaluation order.

use std::collections::{BTreeMap, BTreeSet};

use sfd_contracts::DetectorId;
use sfd_plugins::{CorrelatorDescriptor, DetectorDescriptor};

use crate::error::RegistrationError;

/// Checks ids and versions of every detector and correlator (ids unique across both).
pub(crate) fn check_descriptors(
    detectors: &[&DetectorDescriptor],
    correlators: &[&CorrelatorDescriptor],
) -> Result<(), RegistrationError> {
    let mut seen = BTreeSet::new();
    let ids = detectors
        .iter()
        .map(|d| (&d.id, &d.version))
        .chain(correlators.iter().map(|c| (&c.id, &c.version)));
    for (id, version) in ids {
        if !seen.insert(id.clone()) {
            return Err(RegistrationError::DuplicateId(id.clone()));
        }
        if version.trim().is_empty() {
            return Err(RegistrationError::EmptyVersion(id.clone()));
        }
    }
    for c in correlators {
        if c.input_signals.is_empty() {
            return Err(RegistrationError::NoInputSignals(c.id.clone()));
        }
        if c.output_signals.is_empty() {
            return Err(RegistrationError::NoOutputSignals(c.id.clone()));
        }
        if c.max_lookback < chrono::Duration::zero() {
            return Err(RegistrationError::NegativeLookback(c.id.clone()));
        }
        if let Some(s) = c
            .output_signals
            .iter()
            .find(|s| c.input_signals.contains(s))
        {
            return Err(RegistrationError::SelfLoop {
                id: c.id.clone(),
                signal: s.clone(),
            });
        }
    }
    Ok(())
}

pub(crate) fn correlator_order(
    correlators: &[&CorrelatorDescriptor],
) -> Result<Vec<usize>, RegistrationError> {
    let n = correlators.len();
    let mut preds: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut succs: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (i, a) in correlators.iter().enumerate() {
        for (j, b) in correlators.iter().enumerate() {
            if i != j && a.output_signals.iter().any(|s| b.input_signals.contains(s)) {
                preds[j].insert(i);
                succs[i].insert(j);
            }
        }
    }
    let id = |i: usize| &correlators[i].id;
    let mut indegree: Vec<usize> = preds.iter().map(BTreeSet::len).collect();
    let mut ready: BTreeMap<&DetectorId, usize> = (0..n)
        .filter(|&i| indegree[i] == 0)
        .map(|i| (id(i), i))
        .collect();
    let mut order = Vec::with_capacity(n);
    while let Some((_, i)) = ready.pop_first() {
        order.push(i);
        for &j in &succs[i] {
            indegree[j] -= 1;
            if indegree[j] == 0 {
                ready.insert(id(j), j);
            }
        }
    }
    if order.len() == n {
        return Ok(order);
    }

    // Every remaining correlator has a remaining predecessor, so walking predecessors from any of
    // them must revisit a node: that loop is a cycle.
    let remaining: BTreeSet<usize> = (0..n).filter(|i| !order.contains(i)).collect();
    let start = remaining
        .iter()
        .copied()
        .min_by(|a, b| id(*a).cmp(id(*b)))
        .unwrap_or(0);
    let mut path = vec![start];
    let mut current = start;
    loop {
        let next = preds[current]
            .iter()
            .copied()
            .filter(|p| remaining.contains(p))
            .min_by(|a, b| id(*a).cmp(id(*b)))
            .unwrap_or(start);
        if let Some(pos) = path.iter().position(|&p| p == next) {
            let mut cycle: Vec<DetectorId> =
                path[pos..].iter().rev().map(|&i| id(i).clone()).collect();
            cycle.push(id(*path[pos..].last().unwrap_or(&next)).clone());
            let body = &cycle[..cycle.len() - 1];
            let min_pos = body
                .iter()
                .enumerate()
                .min_by(|a, b| a.1.cmp(b.1))
                .map_or(0, |(p, _)| p);
            let mut rotated: Vec<DetectorId> = body[min_pos..]
                .iter()
                .chain(&body[..min_pos])
                .cloned()
                .collect();
            rotated.push(rotated[0].clone());
            return Err(RegistrationError::CorrelatorCycle { cycle: rotated });
        }
        path.push(next);
        current = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sfd_contracts::SignalType;

    fn c(id: &str, inputs: &[&str], outputs: &[&str]) -> CorrelatorDescriptor {
        CorrelatorDescriptor {
            id: DetectorId::new(id).unwrap(),
            version: "1".into(),
            input_signals: inputs
                .iter()
                .map(|s| SignalType::new(*s).unwrap())
                .collect(),
            output_signals: outputs
                .iter()
                .map(|s| SignalType::new(*s).unwrap())
                .collect(),
            max_lookback: chrono::Duration::minutes(5),
        }
    }

    fn ids(all: &[CorrelatorDescriptor], order: &[usize]) -> Vec<String> {
        order.iter().map(|&i| all[i].id.to_string()).collect()
    }

    #[test]
    fn orders_by_dependency_then_id() {
        let all = vec![
            c("z", &["b"], &["c"]),
            c("y", &["a"], &["b"]),
            c("x", &["c", "a"], &["d"]),
            c("w", &["q"], &["r"]),
        ];
        let refs: Vec<&CorrelatorDescriptor> = all.iter().collect();
        let order = correlator_order(&refs).unwrap();
        assert_eq!(ids(&all, &order), ["w", "y", "z", "x"]);
    }

    #[test]
    fn names_the_cycle() {
        let all = [
            c("a", &["s1"], &["s2"]),
            c("b", &["s2"], &["s3"]),
            c("c", &["s3"], &["s1"]),
            c("d", &["s3"], &["s9"]),
        ];
        let refs: Vec<&CorrelatorDescriptor> = all.iter().collect();
        let err = correlator_order(&refs).unwrap_err();
        assert_eq!(
            err.to_string(),
            "correlator graph has a cycle: a -> b -> c -> a"
        );
    }
}
