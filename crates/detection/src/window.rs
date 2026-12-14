//! Event-time window geometry and the numeric window accumulator.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::codec::{Codec, DecodeError, Reader, Writer};
use crate::config::{ConfigError, DurationSpec};
use crate::sketch::{DistinctSketch, FixedSum};

/// Window size and hop, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSpec {
    pub size_ms: i64,
    pub hop_ms: i64,
}

impl WindowSpec {
    /// Largest number of windows one event may belong to.
    pub const MAX_OVERLAP: i64 = 64;

    pub fn tumbling(size: DurationSpec) -> Self {
        Self {
            size_ms: size.as_millis(),
            hop_ms: size.as_millis(),
        }
    }

    pub fn new(
        size: DurationSpec,
        hop: Option<DurationSpec>,
        field: &str,
    ) -> Result<Self, ConfigError> {
        let size_ms = size.as_millis();
        let hop_ms = hop.map_or(size_ms, |h| h.as_millis());
        if size_ms < 1000 {
            return Err(ConfigError::new(field, "window must be at least 1s"));
        }
        if hop_ms <= 0 || hop_ms > size_ms {
            return Err(ConfigError::new(
                "hop",
                "must be positive and at most the window size",
            ));
        }
        if size_ms % hop_ms != 0 {
            return Err(ConfigError::new(
                "hop",
                "the window size must be a multiple of the hop",
            ));
        }
        if size_ms / hop_ms > Self::MAX_OVERLAP {
            return Err(ConfigError::new(
                "hop",
                format!(
                    "at most {} overlapping windows per event",
                    Self::MAX_OVERLAP
                ),
            ));
        }
        Ok(Self { size_ms, hop_ms })
    }

    pub fn is_tumbling(&self) -> bool {
        self.size_ms == self.hop_ms
    }

    /// Starts of the windows containing `t`, ascending.
    pub fn starts_for(&self, t: i64) -> impl Iterator<Item = i64> + use<> {
        let last = t.div_euclid(self.hop_ms) * self.hop_ms;
        let n = self.size_ms / self.hop_ms;
        let hop = self.hop_ms;
        (0..n).rev().map(move |i| last - i * hop)
    }
}

/// Aggregation over a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    /// Number of matching events.
    Count,
    /// Sum of `field`.
    Sum,
    /// Mean of `field`.
    Mean,
    Min,
    Max,
    /// Distinct values of `field` (exact up to 256, then KMV estimate, ~6% error).
    Distinct,
}

impl Aggregate {
    pub fn needs_field(self) -> bool {
        !matches!(self, Aggregate::Count)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Aggregate::Count => "count",
            Aggregate::Sum => "sum",
            Aggregate::Mean => "mean",
            Aggregate::Min => "min",
            Aggregate::Max => "max",
            Aggregate::Distinct => "distinct",
        }
    }

    pub fn subset_bound(self) -> Option<bool> {
        match self {
            Aggregate::Count | Aggregate::Distinct | Aggregate::Max => Some(true),
            Aggregate::Min => Some(false),
            Aggregate::Sum | Aggregate::Mean => None,
        }
    }
}

/// One numeric contribution to a window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NumericItem {
    Unit,
    Value(f64),
    Hash(u64),
}

/// Order-independent accumulator for [`Aggregate`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NumericAcc {
    pub count: u64,
    pub sum: FixedSum,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub distinct: Option<DistinctSketch>,
}

impl NumericAcc {
    pub fn add(&mut self, item: NumericItem) {
        self.count += 1;
        match item {
            NumericItem::Unit => {}
            NumericItem::Value(v) => {
                self.sum.add(v);
                self.min = Some(self.min.map_or(v, |m| m.min(v)));
                self.max = Some(self.max.map_or(v, |m| m.max(v)));
            }
            NumericItem::Hash(h) => self
                .distinct
                .get_or_insert_with(|| DistinctSketch::new(DistinctSketch::DEFAULT_CAPACITY))
                .insert_hash(h),
        }
    }

    /// The window value.
    pub fn value(&self, agg: Aggregate) -> Option<f64> {
        match agg {
            Aggregate::Count => Some(self.count as f64),
            Aggregate::Sum => Some(self.sum.value()),
            Aggregate::Mean => (self.count > 0).then(|| self.sum.value() / self.count as f64),
            Aggregate::Min => self.min,
            Aggregate::Max => self.max,
            Aggregate::Distinct => {
                Some(self.distinct.as_ref().map_or(0.0, DistinctSketch::estimate))
            }
        }
    }
}

impl Codec for NumericAcc {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.count);
        self.sum.encode(w);
        w.opt_f64(self.min);
        w.opt_f64(self.max);
        match &self.distinct {
            None => w.u8(0),
            Some(d) => {
                w.u8(1);
                d.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            count: r.u64()?,
            sum: FixedSum::decode(r)?,
            min: r.opt_f64()?,
            max: r.opt_f64()?,
            distinct: match r.u8()? {
                0 => None,
                1 => Some(DistinctSketch::decode(r)?),
                t => return Err(DecodeError::new(format!("distinct tag {t}"))),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_assignment() {
        let w = WindowSpec::new(
            DurationSpec::mins(15),
            Some(DurationSpec::mins(5)),
            "window",
        )
        .unwrap();
        let starts: Vec<i64> = w.starts_for(16 * 60_000).collect();
        assert_eq!(starts, vec![5 * 60_000, 10 * 60_000, 15 * 60_000]);
        let t = WindowSpec::tumbling(DurationSpec::mins(1));
        assert_eq!(t.starts_for(-1).collect::<Vec<_>>(), vec![-60_000]);
    }

    #[test]
    fn hop_must_divide() {
        assert!(
            WindowSpec::new(
                DurationSpec::mins(15),
                Some(DurationSpec::mins(4)),
                "window"
            )
            .is_err()
        );
    }
}
