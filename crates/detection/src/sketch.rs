//! Order-independent, bounded aggregation primitives.

use crate::codec::{Codec, DecodeError, Reader, Writer};

/// Stable 64-bit hash of a byte string.
pub fn stable_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    fmix64(h)
}

fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^= k >> 33;
    k
}

const FRAC_BITS: i32 = 32;
const SCALE: f64 = (1u64 << FRAC_BITS) as f64;
/// Largest magnitude accepted without saturating: 2^62.
pub const FIXED_SUM_LIMIT: f64 = 4_611_686_018_427_387_904.0;

/// Exact, commutative sum in 128-bit fixed point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FixedSum {
    raw: i128,
    saturated: bool,
}

impl FixedSum {
    pub fn add(&mut self, v: f64) {
        if !v.is_finite() {
            return;
        }
        let clamped = v.clamp(-FIXED_SUM_LIMIT, FIXED_SUM_LIMIT);
        if clamped != v {
            self.saturated = true;
        }
        let raw = (clamped * SCALE).round() as i128;
        match self.raw.checked_add(raw) {
            Some(r) => self.raw = r,
            None => {
                self.saturated = true;
                self.raw = if raw > 0 { i128::MAX } else { i128::MIN };
            }
        }
    }

    pub fn merge(&mut self, other: &FixedSum) {
        self.saturated |= other.saturated;
        match self.raw.checked_add(other.raw) {
            Some(r) => self.raw = r,
            None => {
                self.saturated = true;
                self.raw = if other.raw > 0 { i128::MAX } else { i128::MIN };
            }
        }
    }

    pub fn value(&self) -> f64 {
        self.raw as f64 / SCALE
    }

    /// True if any input exceeded the representable range; the sum is then a bound.
    pub fn saturated(&self) -> bool {
        self.saturated
    }
}

impl Codec for FixedSum {
    fn encode(&self, w: &mut Writer) {
        w.i128(self.raw);
        w.bool(self.saturated);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            raw: r.i128()?,
            saturated: r.bool()?,
        })
    }
}

/// Bounded distinct counter: exact below capacity, KMV estimate above.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinctSketch {
    capacity: u32,
    hashes: Vec<u64>,
    saturated: bool,
}

impl DistinctSketch {
    pub const DEFAULT_CAPACITY: u32 = 256;

    pub fn new(capacity: u32) -> Self {
        Self {
            capacity: capacity.max(8),
            hashes: Vec::new(),
            saturated: false,
        }
    }

    pub fn insert_hash(&mut self, h: u64) {
        match self.hashes.binary_search(&h) {
            Ok(_) => {}
            Err(pos) => {
                if self.hashes.len() < self.capacity as usize {
                    self.hashes.insert(pos, h);
                } else if pos < self.hashes.len() {
                    self.hashes.insert(pos, h);
                    self.hashes.pop();
                    self.saturated = true;
                } else {
                    self.saturated = true;
                }
            }
        }
    }

    pub fn insert(&mut self, value: &[u8]) {
        self.insert_hash(stable_hash(value));
    }

    pub fn is_exact(&self) -> bool {
        !self.saturated
    }

    pub fn estimate(&self) -> f64 {
        if !self.saturated {
            return self.hashes.len() as f64;
        }
        let k = self.hashes.len() as f64;
        let hk = *self.hashes.last().unwrap_or(&u64::MAX) as f64 / 18_446_744_073_709_551_616.0;
        if hk <= 0.0 {
            return k;
        }
        ((k - 1.0) / hk).max(k)
    }

    /// Folds `other` in.
    pub fn merge(&mut self, other: &DistinctSketch) {
        for h in &other.hashes {
            self.insert_hash(*h);
        }
        self.saturated |= other.saturated;
    }

    /// The retained hashes (ascending).
    pub fn hashes(&self) -> &[u64] {
        &self.hashes
    }

    pub fn contains_hash(&self, h: u64) -> bool {
        self.hashes.binary_search(&h).is_ok()
    }
}

impl Codec for DistinctSketch {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.capacity);
        w.bool(self.saturated);
        w.usize(self.hashes.len());
        let mut prev = 0u64;
        for h in &self.hashes {
            w.u64(h - prev);
            prev = *h;
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let capacity = r.u32()?;
        let saturated = r.bool()?;
        let n = r.len()?;
        let mut hashes = Vec::with_capacity(n);
        let mut prev = 0u64;
        for _ in 0..n {
            prev = prev
                .checked_add(r.u64()?)
                .ok_or_else(|| DecodeError::new("hash delta overflow"))?;
            hashes.push(prev);
        }
        Ok(Self {
            capacity,
            hashes,
            saturated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_sum_is_order_independent() {
        let values = [0.1, 0.2, 0.3, 1e9, -1e9, 1e-7, 123.456];
        let mut a = FixedSum::default();
        let mut b = FixedSum::default();
        for v in values {
            a.add(v);
        }
        for v in values.iter().rev() {
            b.add(*v);
        }
        assert_eq!(a, b);
        assert!((a.value() - 124.056_000_1).abs() < 1e-6);
    }

    #[test]
    fn distinct_sketch_exact_then_estimates() {
        let mut s = DistinctSketch::new(256);
        for i in 0..200u32 {
            s.insert(&i.to_le_bytes());
            s.insert(&i.to_le_bytes());
        }
        assert!(s.is_exact());
        assert_eq!(s.estimate(), 200.0);
        let mut big = DistinctSketch::new(256);
        let mut rev = DistinctSketch::new(256);
        for i in 0..20_000u32 {
            big.insert(&i.to_le_bytes());
        }
        for i in (0..20_000u32).rev() {
            rev.insert(&i.to_le_bytes());
        }
        assert_eq!(big, rev, "set function, independent of order");
        let est = big.estimate();
        assert!((est - 20_000.0).abs() / 20_000.0 < 0.25, "estimate {est}");
    }

    #[test]
    fn merged_sketches_equal_the_sketch_of_the_union() {
        let mut all = DistinctSketch::new(64);
        let mut a = DistinctSketch::new(64);
        let mut b = DistinctSketch::new(64);
        for i in 0..5_000u32 {
            all.insert(&i.to_le_bytes());
            if i % 3 == 0 {
                a.insert(&i.to_le_bytes());
            } else {
                b.insert(&i.to_le_bytes());
            }
        }
        a.merge(&b);
        assert_eq!(a, all);
    }
}
