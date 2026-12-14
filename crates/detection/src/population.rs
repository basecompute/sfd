//! The detector-wide population sample: recent normal window values across all keys, the reference
//! a key is judged against while it is learning (see [`crate::baseline`], "Learning").

use std::collections::VecDeque;

use crate::codec::{Codec, DecodeError, Reader, Writer};

/// Recent normal window values of one detector, across keys.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Population {
    values: VecDeque<f64>,
    pub learning_windows: u64,
    pub learning_reports: u64,
    dirty: bool,
}

impl Population {
    pub const CAPACITY: usize = 1024;
    const FORMAT: u8 = 1;

    /// Adds a normal window value (non-positive and non-finite values are ignored).
    pub fn push(&mut self, v: f64) {
        if !(v.is_finite() && v > 0.0) {
            return;
        }
        self.values.push_back(v);
        while self.values.len() > Self::CAPACITY {
            self.values.pop_front();
        }
        self.dirty = true;
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    pub fn median(&self) -> Option<f64> {
        let (a, b) = self.values.as_slices();
        let v: Vec<f64> = a.iter().chain(b).copied().collect();
        crate::baseline::median(&v)
    }

    /// `(median, factor x median)` once at least `min` values are known.
    pub fn floor(&self, factor: f64, min: u32) -> Option<(f64, f64)> {
        if self.values.len() < min as usize {
            return None;
        }
        self.median().map(|m| (m, m * factor))
    }

    pub fn note_learning(&mut self, reported: bool) {
        self.learning_windows += 1;
        if reported {
            self.learning_reports += 1;
        }
        self.dirty = true;
    }

    pub(crate) fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }
}

impl Codec for Population {
    fn encode(&self, w: &mut Writer) {
        w.u8(Self::FORMAT);
        w.usize(self.values.len());
        for v in &self.values {
            w.f64(*v);
        }
        w.u64(self.learning_windows);
        w.u64(self.learning_reports);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let f = r.u8()?;
        if f != Self::FORMAT {
            return Err(DecodeError::new(format!(
                "unsupported population format {f}"
            )));
        }
        let n = r.len()?;
        let mut values = VecDeque::with_capacity(n);
        for _ in 0..n {
            values.push_back(r.f64()?);
        }
        Ok(Self {
            values,
            learning_windows: r.u64()?,
            learning_reports: r.u64()?,
            dirty: false,
        })
    }
}
