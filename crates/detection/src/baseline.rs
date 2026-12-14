//! Per-key baselines: rolling, robust, exponentially weighted and seasonal statistics
//! over closed window values, with warm-up tracking and poisoning resistance.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sfd_contracts::Classification;
use std::collections::VecDeque;

use crate::codec::{
    Codec, DecodeError, Reader, Writer, decode_opt_class, encode_opt_class, join_opt,
};
use crate::config::{ConfigError, DurationSpec};

/// Welford's online mean and variance.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Welford {
    pub n: u64,
    pub mean: f64,
    m2: f64,
}

impl Welford {
    pub fn push(&mut self, x: f64) {
        self.n += 1;
        let d = x - self.mean;
        self.mean += d / self.n as f64;
        self.m2 += d * (x - self.mean);
    }

    /// Chan et al. parallel combination.
    pub fn merge(&mut self, o: &Welford) {
        if o.n == 0 {
            return;
        }
        if self.n == 0 {
            *self = *o;
            return;
        }
        let n = self.n + o.n;
        let d = o.mean - self.mean;
        self.mean += d * o.n as f64 / n as f64;
        self.m2 += o.m2 + d * d * self.n as f64 * o.n as f64 / n as f64;
        self.n = n;
    }

    /// Sample variance (`n - 1` denominator); 0 below two samples.
    pub fn variance(&self) -> f64 {
        if self.n < 2 {
            0.0
        } else {
            (self.m2 / (self.n - 1) as f64).max(0.0)
        }
    }

    pub fn std(&self) -> f64 {
        self.variance().sqrt()
    }
}

impl Codec for Welford {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.n);
        w.f64(self.mean);
        w.f64(self.m2);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            n: r.u64()?,
            mean: r.f64()?,
            m2: r.f64()?,
        })
    }
}

/// Exponentially weighted mean and variance (Finch 2009 incremental form).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Ewma {
    pub n: u64,
    pub mean: f64,
    pub var: f64,
}

impl Ewma {
    pub fn push(&mut self, x: f64, alpha: f64) {
        if self.n == 0 {
            self.mean = x;
            self.var = 0.0;
        } else {
            let d = x - self.mean;
            let inc = alpha * d;
            self.mean += inc;
            self.var = ((1.0 - alpha) * (self.var + d * inc)).max(0.0);
        }
        self.n += 1;
    }

    pub fn std(&self) -> f64 {
        self.var.sqrt()
    }
}

/// Median of a slice (copied and sorted with a total order).
pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        v[n / 2 - 1] / 2.0 + v[n / 2] / 2.0
    })
}

/// Median absolute deviation around `center`.
pub fn mad(values: &[f64], center: f64) -> Option<f64> {
    let dev: Vec<f64> = values.iter().map(|v| (v - center).abs()).collect();
    median(&dev)
}

/// Scale factor turning a MAD into a standard-deviation estimate for normal data.
pub const MAD_SCALE: f64 = 1.4826;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BaselineMethod {
    /// Median / MAD over the last `history` windows.
    #[default]
    Robust,
    /// Mean / standard deviation over the last `history` windows.
    Mean,
    /// Exponentially weighted mean / variance.
    Ewma,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Seasonality {
    #[default]
    None,
    /// 24 buckets.
    HourOfDay,
    /// 7 buckets, Monday first.
    DayOfWeek,
    /// 168 buckets.
    HourOfWeek,
}

impl Seasonality {
    pub fn buckets(self) -> usize {
        match self {
            Seasonality::None => 0,
            Seasonality::HourOfDay => 24,
            Seasonality::DayOfWeek => 7,
            Seasonality::HourOfWeek => 168,
        }
    }

    /// Bucket of an instant (ms since epoch) shifted by a fixed UTC offset.
    pub fn bucket(self, t_ms: i64, utc_offset_minutes: i32) -> Option<usize> {
        let local = t_ms + i64::from(utc_offset_minutes) * 60_000;
        let hour = local.div_euclid(3_600_000).rem_euclid(24) as usize;
        let dow = (local.div_euclid(86_400_000) + 3).rem_euclid(7) as usize;
        match self {
            Seasonality::None => None,
            Seasonality::HourOfDay => Some(hour),
            Seasonality::DayOfWeek => Some(dow),
            Seasonality::HourOfWeek => Some(dow * 24 + hour),
        }
    }
}

fn d_history() -> u32 {
    64
}
fn d_bucket_history() -> u32 {
    8
}

/// Baseline configuration (all fields optional).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BaselineConfig {
    #[serde(default)]
    pub method: BaselineMethod,
    /// Number of window values kept per series (robust / mean), 4..=1024. Default 64.
    #[serde(default = "d_history")]
    pub history: u32,
    /// EWMA smoothing factor in (0, 1]. Default `2 / (history + 1)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpha: Option<f64>,
    #[serde(default)]
    pub seasonality: Seasonality,
    /// Fixed offset from UTC used for seasonal buckets, in minutes (-840..=840). No DST.
    #[serde(default)]
    pub utc_offset_minutes: i32,
    /// Window values kept per seasonal bucket, 2..=256. Default 8.
    #[serde(default = "d_bucket_history")]
    pub bucket_history: u32,
    #[serde(default)]
    pub warmup: WarmupConfig,
    #[serde(default)]
    pub poisoning: PoisoningConfig,
    /// Initial learning phase (see the module docs, "Learning"). Absent: the detector's
    /// default (on for `baseline-deviation` and baseline `rate`, off elsewhere).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning: Option<LearningConfig>,
}

fn d_true() -> bool {
    true
}
fn d_population_factor() -> Option<f64> {
    Some(100.0)
}
fn d_min_population() -> u32 {
    32
}

/// The initial learning phase of a key (see the module docs, "Learning").
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LearningConfig {
    /// Default true.
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Event time from the key's first learned window. Default one full seasonal cycle, at
    /// least 24h (7d for `day_of_week` / `hour_of_week`); must cover a cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<DurationSpec>,
    /// While learning, a window above this many times the detector's population median is
    /// reported and not learned. Default 100; `null` disables the floor (nothing is judged
    /// while learning).
    #[serde(default = "d_population_factor")]
    pub population_factor: Option<f64>,
    /// Population samples needed before the floor applies. Default 32.
    #[serde(default = "d_min_population")]
    pub min_population: u32,
}

impl LearningConfig {
    pub fn enabled_default() -> Self {
        Self {
            enabled: true,
            period: None,
            population_factor: d_population_factor(),
            min_population: d_min_population(),
        }
    }
}

impl Seasonality {
    /// Length of one seasonal cycle (24h without seasonality).
    pub fn cycle_ms(self) -> i64 {
        match self {
            Seasonality::None | Seasonality::HourOfDay => 86_400_000,
            Seasonality::DayOfWeek | Seasonality::HourOfWeek => 7 * 86_400_000,
        }
    }
}

impl Default for BaselineConfig {
    fn default() -> Self {
        Self {
            method: BaselineMethod::Robust,
            history: d_history(),
            alpha: None,
            seasonality: Seasonality::None,
            utc_offset_minutes: 0,
            bucket_history: d_bucket_history(),
            warmup: WarmupConfig::default(),
            poisoning: PoisoningConfig::default(),
            learning: None,
        }
    }
}

fn d_min_windows() -> u32 {
    12
}
fn d_min_bucket_windows() -> u32 {
    2
}

/// Minimum history before a detector may fire.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WarmupConfig {
    /// Closed complete windows folded before the baseline is usable. Default 12.
    #[serde(default = "d_min_windows")]
    pub min_windows: u32,
    /// Minimum span of the training window. Default none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_history: Option<DurationSpec>,
    /// Seasonal baselines: samples required in the window's own bucket. Default 2.
    #[serde(default = "d_min_bucket_windows")]
    pub min_bucket_windows: u32,
}

impl Default for WarmupConfig {
    fn default() -> Self {
        Self {
            min_windows: d_min_windows(),
            min_history: None,
            min_bucket_windows: d_min_bucket_windows(),
        }
    }
}

fn d_winsorize() -> f64 {
    3.0
}
fn d_quarantine() -> u32 {
    6
}
fn d_max_drift() -> Option<f64> {
    Some(0.25)
}
fn d_drift_period() -> DurationSpec {
    DurationSpec::days(1)
}
fn d_alarm_period() -> DurationSpec {
    DurationSpec::days(7)
}

/// Poisoning resistance knobs (see the module docs for the rule and its trade-off).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PoisoningConfig {
    /// Normal windows are clamped to `centre ± winsorize_k × spread` before folding. Default 3.
    #[serde(default = "d_winsorize")]
    pub winsorize_k: f64,
    /// Consecutive anomalous windows kept out of the baseline before a persistent change is
    /// admitted through the rate cap. Default 6.
    #[serde(default = "d_quarantine")]
    pub quarantine_limit: u32,
    /// Maximum relative movement of the centre per `drift_period`. Default 0.25; `null`
    /// disables the cap.
    #[serde(default = "d_max_drift")]
    pub max_drift: Option<f64>,
    /// Default 1d.
    #[serde(default = "d_drift_period")]
    pub drift_period: DurationSpec,
    /// Report a cumulative centre movement above this relative amount per
    /// `drift_alarm_period`. Default off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_alarm: Option<f64>,
    /// Default 7d.
    #[serde(default = "d_alarm_period")]
    pub drift_alarm_period: DurationSpec,
}

impl Default for PoisoningConfig {
    fn default() -> Self {
        Self {
            winsorize_k: d_winsorize(),
            quarantine_limit: d_quarantine(),
            max_drift: d_max_drift(),
            drift_period: d_drift_period(),
            drift_alarm: None,
            drift_alarm_period: d_alarm_period(),
        }
    }
}

impl BaselineConfig {
    pub fn validate(&self, field: &str) -> Result<(), ConfigError> {
        let f = |s: &str| format!("{field}.{s}");
        if let Some(l) = self.learning() {
            if let Some(p) = l.period
                && p.as_millis() < self.seasonality.cycle_ms()
            {
                return Err(ConfigError::new(
                    f("learning.period"),
                    format!(
                        "must cover one seasonal cycle ({})",
                        DurationSpec::millis(self.seasonality.cycle_ms())
                    ),
                ));
            }
            if let Some(x) = l.population_factor
                && !(x.is_finite() && x > 1.0)
            {
                return Err(ConfigError::new(
                    f("learning.population_factor"),
                    "must be above 1",
                ));
            }
            if l.min_population == 0 {
                return Err(ConfigError::new(
                    f("learning.min_population"),
                    "must be at least 1",
                ));
            }
        }
        if !(4..=1024).contains(&self.history) {
            return Err(ConfigError::new(f("history"), "must be within 4..=1024"));
        }
        if let Some(a) = self.alpha
            && !(a > 0.0 && a <= 1.0)
        {
            return Err(ConfigError::new(f("alpha"), "must be within (0, 1]"));
        }
        if !(-840..=840).contains(&self.utc_offset_minutes) {
            return Err(ConfigError::new(
                f("utc_offset_minutes"),
                "must be within -840..=840",
            ));
        }
        if !(2..=256).contains(&self.bucket_history) {
            return Err(ConfigError::new(
                f("bucket_history"),
                "must be within 2..=256",
            ));
        }
        if self.warmup.min_windows == 0 {
            return Err(ConfigError::new(
                f("warmup.min_windows"),
                "must be at least 1",
            ));
        }
        if self.warmup.min_bucket_windows == 0
            || self.warmup.min_bucket_windows > self.bucket_history
        {
            return Err(ConfigError::new(
                f("warmup.min_bucket_windows"),
                "must be within 1..=bucket_history",
            ));
        }
        if let Some(h) = self.warmup.min_history
            && h.as_millis() < 0
        {
            return Err(ConfigError::new(
                f("warmup.min_history"),
                "must not be negative",
            ));
        }
        let p = &self.poisoning;
        if !(p.winsorize_k.is_finite() && p.winsorize_k > 0.0) {
            return Err(ConfigError::new(
                f("poisoning.winsorize_k"),
                "must be positive",
            ));
        }
        if let Some(d) = p.max_drift
            && !(d.is_finite() && d > 0.0)
        {
            return Err(ConfigError::new(
                f("poisoning.max_drift"),
                "must be positive",
            ));
        }
        if p.drift_period.as_millis() <= 0 {
            return Err(ConfigError::new(
                f("poisoning.drift_period"),
                "must be positive",
            ));
        }
        if let Some(d) = p.drift_alarm
            && !(d.is_finite() && d > 0.0)
        {
            return Err(ConfigError::new(
                f("poisoning.drift_alarm"),
                "must be positive",
            ));
        }
        if p.drift_alarm_period.as_millis() <= 0 {
            return Err(ConfigError::new(
                f("poisoning.drift_alarm_period"),
                "must be positive",
            ));
        }
        Ok(())
    }

    /// The learning phase in effect, if any.
    pub fn learning(&self) -> Option<&LearningConfig> {
        self.learning.as_ref().filter(|l| l.enabled)
    }

    /// Learning period in ms (when learning is on).
    pub fn learning_period_ms(&self) -> Option<i64> {
        self.learning().map(|l| {
            l.period
                .map_or(self.seasonality.cycle_ms(), |d| d.as_millis())
        })
    }

    /// Every defaulted field written out (see [`crate::version`]).
    pub fn normalized(&self) -> Self {
        let mut n = self.clone();
        if let Some(l) = n.learning.as_mut()
            && l.enabled
        {
            l.period = Some(DurationSpec::millis(
                l.period
                    .map_or(self.seasonality.cycle_ms(), |d| d.as_millis()),
            ));
        }
        n.alpha = Some(self.alpha());
        n.warmup.min_history = Some(self.warmup.min_history.unwrap_or(DurationSpec::millis(0)));
        n
    }

    fn alpha(&self) -> f64 {
        self.alpha.unwrap_or(2.0 / (f64::from(self.history) + 1.0))
    }

    pub fn max_encoded_bytes(&self) -> usize {
        let per = |n: u32| 64 + 9 * n as usize;
        per(self.history) + self.seasonality.buckets() * per(self.bucket_history) + 128
    }
}

#[derive(Debug, Clone, PartialEq)]
enum SeriesData {
    Ring(VecDeque<f64>),
    Ewma(Ewma),
}

#[derive(Debug, Clone, PartialEq)]
struct Series {
    data: SeriesData,
    samples: u64,
    anchor: Option<(i64, f64)>,
}

impl Series {
    fn new(method: BaselineMethod) -> Self {
        Self {
            data: match method {
                BaselineMethod::Ewma => SeriesData::Ewma(Ewma::default()),
                _ => SeriesData::Ring(VecDeque::new()),
            },
            samples: 0,
            anchor: None,
        }
    }

    fn center_spread(&self, method: BaselineMethod) -> Option<(f64, f64)> {
        match &self.data {
            SeriesData::Ewma(e) => (e.n > 0).then(|| (e.mean, e.std())),
            SeriesData::Ring(r) => {
                if r.is_empty() {
                    return None;
                }
                let (a, b) = r.as_slices();
                let v: Vec<f64> = a.iter().chain(b.iter()).copied().collect();
                match method {
                    BaselineMethod::Mean | BaselineMethod::Ewma => {
                        let mut w = Welford::default();
                        for x in &v {
                            w.push(*x);
                        }
                        Some((w.mean, w.std()))
                    }
                    BaselineMethod::Robust => {
                        let c = median(&v)?;
                        let m = mad(&v, c)? * MAD_SCALE;
                        let spread = if m > 0.0 {
                            m
                        } else {
                            v.iter().map(|x| (x - c).abs()).sum::<f64>() / v.len() as f64 * 1.2533
                        };
                        Some((c, spread))
                    }
                }
            }
        }
    }

    fn push(&mut self, x: f64, cap: usize, alpha: f64) {
        match &mut self.data {
            SeriesData::Ewma(e) => e.push(x, alpha),
            SeriesData::Ring(r) => {
                r.push_back(x);
                while r.len() > cap {
                    r.pop_front();
                }
            }
        }
        self.samples += 1;
    }

    fn values_len(&self) -> usize {
        match &self.data {
            SeriesData::Ring(r) => r.len(),
            SeriesData::Ewma(_) => 1,
        }
    }
}

impl Codec for Series {
    fn encode(&self, w: &mut Writer) {
        match &self.data {
            SeriesData::Ring(r) => {
                w.u8(0);
                w.usize(r.len());
                for x in r {
                    w.f64(*x);
                }
            }
            SeriesData::Ewma(e) => {
                w.u8(1);
                w.u64(e.n);
                w.f64(e.mean);
                w.f64(e.var);
            }
        }
        w.u64(self.samples);
        match self.anchor {
            None => w.u8(0),
            Some((p, c)) => {
                w.u8(1);
                w.i64(p);
                w.f64(c);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let data = match r.u8()? {
            0 => {
                let n = r.len()?;
                let mut v = VecDeque::with_capacity(n);
                for _ in 0..n {
                    v.push_back(r.f64()?);
                }
                SeriesData::Ring(v)
            }
            1 => SeriesData::Ewma(Ewma {
                n: r.u64()?,
                mean: r.f64()?,
                var: r.f64()?,
            }),
            t => return Err(DecodeError::new(format!("series tag {t}"))),
        };
        let samples = r.u64()?;
        let anchor = match r.u8()? {
            0 => None,
            1 => Some((r.i64()?, r.f64()?)),
            t => return Err(DecodeError::new(format!("anchor tag {t}"))),
        };
        Ok(Self {
            data,
            samples,
            anchor,
        })
    }
}

/// The expected value of a window, from a warm baseline.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Expectation {
    pub center: f64,
    pub spread: f64,
    pub samples: u64,
    pub bucket: Option<usize>,
    pub fallback_bucket: Option<usize>,
}

/// Whether a detector has enough history and data to judge a window.
#[derive(Debug, Clone, PartialEq)]
pub enum Coverage {
    Sufficient,
    InsufficientHistory {
        samples: u64,
        required_samples: u64,
        history_ms: i64,
        required_history_ms: i64,
    },
    IncompleteWindow {
        reason: String,
    },
    Learning {
        until_ms: i64,
    },
}

impl Coverage {
    pub fn is_sufficient(&self) -> bool {
        matches!(self, Coverage::Sufficient)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Coverage::Sufficient => "sufficient",
            Coverage::InsufficientHistory { .. } => "insufficient_history",
            Coverage::IncompleteWindow { .. } => "incomplete_window",
            Coverage::Learning { .. } => "learning",
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Coverage::Sufficient => serde_json::json!({"status": "sufficient"}),
            Coverage::InsufficientHistory {
                samples,
                required_samples,
                history_ms,
                required_history_ms,
            } => serde_json::json!({
                "status": "insufficient_history",
                "samples": samples,
                "required_samples": required_samples,
                "history_ms": history_ms,
                "required_history_ms": required_history_ms,
            }),
            Coverage::IncompleteWindow { reason } => {
                serde_json::json!({"status": "incomplete_window", "reason": reason})
            }
            Coverage::Learning { until_ms } => {
                serde_json::json!({"status": "learning", "until_ms": until_ms})
            }
        }
    }
}

/// What [`Baseline::fold`] did.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FoldOutcome {
    pub quarantined: bool,
    pub clamped: bool,
    pub folded: Option<f64>,
    pub drift: Option<(f64, f64)>,
}

/// Rolling per-key baseline state.
#[derive(Debug, Clone, PartialEq)]
pub struct Baseline {
    pub version: u64,
    pub samples: u64,
    pub first_start: Option<i64>,
    pub last_end: Option<i64>,
    pub quarantine_run: u32,
    pub quarantined_total: u64,
    pub clamped_total: u64,
    pub incomplete_skipped: u64,
    pub classification: Option<Classification>,
    global: Series,
    buckets: Vec<Series>,
    drift_ref: Option<(i64, f64)>,
}

impl Baseline {
    pub fn new(cfg: &BaselineConfig) -> Self {
        Self {
            version: 0,
            samples: 0,
            first_start: None,
            last_end: None,
            quarantine_run: 0,
            quarantined_total: 0,
            clamped_total: 0,
            incomplete_skipped: 0,
            classification: None,
            global: Series::new(cfg.method),
            buckets: (0..cfg.seasonality.buckets())
                .map(|_| Series::new(cfg.method))
                .collect(),
            drift_ref: None,
        }
    }

    pub fn history_ms(&self) -> i64 {
        match (self.first_start, self.last_end) {
            (Some(a), Some(b)) => b - a,
            _ => 0,
        }
    }

    pub fn learning_until(&self, cfg: &BaselineConfig, window_start: i64) -> Option<i64> {
        let period = cfg.learning_period_ms()?;
        let until = self
            .first_start
            .unwrap_or(window_start)
            .saturating_add(period);
        (window_start < until).then_some(until)
    }

    fn global_warm(&self, cfg: &BaselineConfig) -> bool {
        self.samples >= u64::from(cfg.warmup.min_windows)
            && self.history_ms() >= cfg.warmup.min_history.map_or(0, |d| d.as_millis())
    }

    fn insufficient(&self, cfg: &BaselineConfig, samples: u64, required: u64) -> Coverage {
        Coverage::InsufficientHistory {
            samples,
            required_samples: required,
            history_ms: self.history_ms(),
            required_history_ms: cfg.warmup.min_history.map_or(0, |d| d.as_millis()),
        }
    }

    fn series_for(&self, cfg: &BaselineConfig, window_start: i64) -> (&Series, Option<usize>) {
        match cfg.seasonality.bucket(window_start, cfg.utc_offset_minutes) {
            Some(b) if b < self.buckets.len() => (&self.buckets[b], Some(b)),
            _ => (&self.global, None),
        }
    }

    /// The expectation for a window starting at `window_start`, or why there is none.
    pub fn expect(&self, cfg: &BaselineConfig, window_start: i64) -> Result<Expectation, Coverage> {
        if let Some(until_ms) = self.learning_until(cfg, window_start) {
            return Err(Coverage::Learning { until_ms });
        }
        if !self.global_warm(cfg) {
            return Err(self.insufficient(cfg, self.samples, u64::from(cfg.warmup.min_windows)));
        }
        let (series, bucket) = self.series_for(cfg, window_start);
        let (series, bucket, fallback_bucket) = match bucket {
            // A cold bucket: judge against the global baseline rather than not at all.
            Some(b) if series.samples < u64::from(cfg.warmup.min_bucket_windows) => {
                (&self.global, None, Some(b))
            }
            _ => (series, bucket, None),
        };
        let (center, spread) = series
            .center_spread(cfg.method)
            .ok_or_else(|| self.insufficient(cfg, 0, 1))?;
        Ok(Expectation {
            center,
            spread,
            samples: series.samples,
            bucket,
            fallback_bucket,
        })
    }

    /// Records that a window was skipped because it was incomplete.
    pub fn skip_incomplete(&mut self) {
        self.incomplete_skipped += 1;
        self.version += 1;
    }

    /// Folds one closed, complete window value.
    pub fn fold(
        &mut self,
        cfg: &BaselineConfig,
        value: f64,
        window_start: i64,
        window_end: i64,
        anomalous: bool,
        classification: Option<Classification>,
    ) -> FoldOutcome {
        let mut out = FoldOutcome::default();
        if !value.is_finite() {
            return out;
        }
        self.version += 1;
        let p = &cfg.poisoning;
        if self.learning_until(cfg, window_start).is_some() {
            // Learning: everything not flagged against the population floor is learned as it is
            // (the robust statistics absorb outliers); flagged windows never are.
            if anomalous {
                self.quarantined_total += 1;
                out.quarantined = true;
                return out;
            }
            let bucket = cfg
                .seasonality
                .bucket(window_start, cfg.utc_offset_minutes)
                .filter(|b| *b < self.buckets.len());
            if let Some(b) = bucket {
                self.buckets[b].push(value, cfg.bucket_history as usize, cfg.alpha());
            }
            self.global.push(value, cfg.history as usize, cfg.alpha());
            out.folded = Some(value);
            self.samples += 1;
            self.first_start = Some(
                self.first_start
                    .map_or(window_start, |s| s.min(window_start)),
            );
            self.last_end = Some(self.last_end.map_or(window_end, |e| e.max(window_end)));
            if let Some(c) = classification {
                self.classification = join_opt(self.classification, c);
            }
            return out;
        }
        let admitted_shift = if anomalous {
            self.quarantine_run = self.quarantine_run.saturating_add(1);
            if self.quarantine_run <= p.quarantine_limit {
                self.quarantined_total += 1;
                out.quarantined = true;
                return out;
            }
            true
        } else {
            self.quarantine_run = 0;
            false
        };

        let warm = self.global_warm(cfg);
        let min_windows = u64::from(cfg.warmup.min_windows);
        let bucket = cfg
            .seasonality
            .bucket(window_start, cfg.utc_offset_minutes)
            .filter(|b| *b < self.buckets.len());
        let mut v = value;
        // A cold bucket never learns a window that was anomalous against the global baseline (not
        // even one admitted as a persistent shift): only the global series may.
        let cold_bucket = warm
            && bucket.is_some_and(|b| {
                self.buckets[b].samples < u64::from(cfg.warmup.min_bucket_windows)
            });
        let skip_bucket = bucket.is_some() && (!warm || (cold_bucket && admitted_shift));
        if !skip_bucket {
            let series = match bucket {
                Some(b) => &mut self.buckets[b],
                None => &mut self.global,
            };
            let series_warm = warm
                && (bucket.is_none() || series.samples >= u64::from(cfg.warmup.min_bucket_windows));
            if series_warm && let Some((c, s)) = series.center_spread(cfg.method) {
                if !admitted_shift {
                    let half = p.winsorize_k * s;
                    let clamped = v.clamp(c - half, c + half);
                    if clamped != v {
                        out.clamped = true;
                        v = clamped;
                    }
                }
                if let Some(d) = p.max_drift {
                    let period = window_start.div_euclid(p.drift_period.as_millis());
                    let anchor = match series.anchor {
                        Some((ap, ac)) if ap >= period => ac,
                        _ => {
                            series.anchor = Some((period, c));
                            c
                        }
                    };
                    let half = d * anchor.abs().max(s).max(f64::MIN_POSITIVE);
                    let clamped = v.clamp(anchor - half, anchor + half);
                    if clamped != v {
                        out.clamped = true;
                        v = clamped;
                    }
                }
            }
            let cap = if bucket.is_some() {
                cfg.bucket_history
            } else {
                cfg.history
            } as usize;
            series.push(v, cap, cfg.alpha());
        }
        if bucket.is_some() {
            let g_warm = warm;
            let mut gv = v;
            if g_warm
                && let Some(d) = p.max_drift
                && let Some((c, s)) = self.global.center_spread(cfg.method)
            {
                let period = window_start.div_euclid(p.drift_period.as_millis());
                let anchor = match self.global.anchor {
                    Some((ap, ac)) if ap >= period => ac,
                    _ => {
                        self.global.anchor = Some((period, c));
                        c
                    }
                };
                let half = d * anchor.abs().max(s).max(f64::MIN_POSITIVE);
                gv = gv.clamp(anchor - half, anchor + half);
            }
            self.global.push(gv, cfg.history as usize, cfg.alpha());
        }
        if out.clamped {
            self.clamped_total += 1;
        }
        out.folded = Some(v);
        self.samples += 1;
        self.first_start = Some(
            self.first_start
                .map_or(window_start, |s| s.min(window_start)),
        );
        self.last_end = Some(self.last_end.map_or(window_end, |e| e.max(window_end)));
        if let Some(c) = classification {
            self.classification = join_opt(self.classification, c);
        }

        if let Some(alarm) = p.drift_alarm
            && self.samples >= min_windows
            && let Some((c, s)) = self.global.center_spread(cfg.method)
        {
            let period = window_start.div_euclid(p.drift_alarm_period.as_millis());
            match self.drift_ref {
                None => self.drift_ref = Some((period, c)),
                Some((rp, rc)) if period > rp => {
                    let scale = if rc != 0.0 {
                        rc.abs()
                    } else {
                        s.max(f64::MIN_POSITIVE)
                    };
                    if (c - rc).abs() / scale > alarm {
                        out.drift = Some((rc, c));
                    }
                    self.drift_ref = Some((period, c));
                }
                Some(_) => {}
            }
        }
        out
    }

    /// Resets learning (used by change-point detectors after a confirmed shift).
    pub fn reset(&mut self, cfg: &BaselineConfig) {
        let version = self.version + 1;
        let classification = self.classification;
        *self = Baseline::new(cfg);
        self.version = version;
        self.classification = classification;
    }

    /// A JSON summary for observation attributes: method, training window, samples, version.
    pub fn summary(&self, cfg: &BaselineConfig) -> serde_json::Value {
        serde_json::json!({
            "method": cfg.method,
            "seasonality": cfg.seasonality,
            "samples": self.samples,
            "training_window_start_ms": self.first_start,
            "training_window_end_ms": self.last_end,
            "state_version": self.version,
            "quarantined_total": self.quarantined_total,
            "clamped_total": self.clamped_total,
            "incomplete_windows_skipped": self.incomplete_skipped,
        })
    }

    /// Number of retained values across all series (for bound checks).
    pub fn retained_values(&self) -> usize {
        self.global.values_len() + self.buckets.iter().map(Series::values_len).sum::<usize>()
    }
}

impl Codec for Baseline {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.version);
        w.u64(self.samples);
        w.opt_i64(self.first_start);
        w.opt_i64(self.last_end);
        w.u32(self.quarantine_run);
        w.u64(self.quarantined_total);
        w.u64(self.clamped_total);
        w.u64(self.incomplete_skipped);
        encode_opt_class(w, self.classification);
        self.global.encode(w);
        w.usize(self.buckets.len());
        for b in &self.buckets {
            b.encode(w);
        }
        match self.drift_ref {
            None => w.u8(0),
            Some((p, c)) => {
                w.u8(1);
                w.i64(p);
                w.f64(c);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u64()?;
        let samples = r.u64()?;
        let first_start = r.opt_i64()?;
        let last_end = r.opt_i64()?;
        let quarantine_run = r.u32()?;
        let quarantined_total = r.u64()?;
        let clamped_total = r.u64()?;
        let incomplete_skipped = r.u64()?;
        let classification = decode_opt_class(r)?;
        let global = Series::decode(r)?;
        let n = r.len()?;
        let mut buckets = Vec::with_capacity(n);
        for _ in 0..n {
            buckets.push(Series::decode(r)?);
        }
        let drift_ref = match r.u8()? {
            0 => None,
            1 => Some((r.i64()?, r.f64()?)),
            t => return Err(DecodeError::new(format!("drift ref tag {t}"))),
        };
        Ok(Self {
            version,
            samples,
            first_start,
            last_end,
            quarantine_run,
            quarantined_total,
            clamped_total,
            incomplete_skipped,
            classification,
            global,
            buckets,
            drift_ref,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: i64 = 60_000;

    fn cfg() -> BaselineConfig {
        BaselineConfig {
            warmup: WarmupConfig {
                min_windows: 5,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn welford_is_stable_at_large_magnitudes() {
        let mut w = Welford::default();
        let mut naive_sum = 0.0f64;
        let mut naive_sq = 0.0f64;
        let n = 1_000_000u64;
        for i in 0..n {
            let x = 1e12 + (i % 2) as f64;
            w.push(x);
            naive_sum += x;
            naive_sq += x * x;
        }
        let nf = n as f64;
        let naive_var = (naive_sq - naive_sum * naive_sum / nf) / (nf - 1.0);
        assert!(
            (w.variance() - 0.25).abs() < 1e-6,
            "welford {}",
            w.variance()
        );
        assert!((w.mean - (1e12 + 0.5)).abs() < 1e-3);
        assert!((naive_var - 0.25).abs() > 1.0);
    }

    #[test]
    fn welford_merge_matches_sequential() {
        let mut a = Welford::default();
        let mut b = Welford::default();
        let mut all = Welford::default();
        for i in 0..1000 {
            let x = (i as f64).sin() * 1e6;
            if i < 400 {
                a.push(x)
            } else {
                b.push(x)
            }
            all.push(x);
        }
        a.merge(&b);
        assert!((a.mean - all.mean).abs() < 1e-6);
        assert!((a.variance() - all.variance()).abs() / all.variance() < 1e-9);
    }

    #[test]
    fn ewma_long_series_stays_finite_and_accurate() {
        let mut e = Ewma::default();
        for i in 0..2_000_000u64 {
            e.push(5e11 + ((i % 10) as f64), 0.01);
        }
        assert!(e.mean.is_finite() && e.var.is_finite());
        assert!((e.mean - (5e11 + 4.5)).abs() < 5.0);
        assert!(e.std() > 1.0 && e.std() < 5.0);
    }

    #[test]
    fn warmup_reports_insufficient_history() {
        let c = cfg();
        let mut b = Baseline::new(&c);
        for i in 0..4 {
            b.fold(
                &c,
                10.0,
                i * MIN,
                (i + 1) * MIN,
                false,
                Some(Classification::Internal),
            );
        }
        assert!(matches!(
            b.expect(&c, 5 * MIN),
            Err(Coverage::InsufficientHistory {
                samples: 4,
                required_samples: 5,
                ..
            })
        ));
        b.fold(
            &c,
            10.0,
            4 * MIN,
            5 * MIN,
            false,
            Some(Classification::Internal),
        );
        assert!(b.expect(&c, 5 * MIN).is_ok());
    }

    #[test]
    fn burst_is_quarantined_and_does_not_move_baseline() {
        let c = cfg();
        let mut b = Baseline::new(&c);
        for i in 0..20 {
            b.fold(
                &c,
                100.0 + (i % 3) as f64,
                i * MIN,
                (i + 1) * MIN,
                false,
                Some(Classification::Public),
            );
        }
        let before = b.expect(&c, 0).unwrap();
        for i in 20..23 {
            let o = b.fold(
                &c,
                10_000.0,
                i * MIN,
                (i + 1) * MIN,
                true,
                Some(Classification::Public),
            );
            assert!(o.quarantined);
        }
        let after = b.expect(&c, 0).unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn rate_cap_bounds_movement_per_period() {
        let c = cfg();
        let mut b = Baseline::new(&c);
        let day = 86_400_000;
        let mut t = 0;
        for _ in 0..30 {
            b.fold(
                &c,
                100.0,
                t,
                t + 3_600_000,
                false,
                Some(Classification::Public),
            );
            t += 3_600_000;
        }
        let mut day_centers = Vec::new();
        for _ in 0..(24 * 4) {
            b.fold(
                &c,
                1000.0,
                t,
                t + 3_600_000,
                true,
                Some(Classification::Public),
            );
            t += 3_600_000;
            if t % day == 0 {
                day_centers.push(b.expect(&c, t).unwrap().center);
            }
        }
        let mut prev = 100.0;
        for c in day_centers {
            assert!(
                c <= prev * 1.25 + 1e-9,
                "center {c} moved more than 25% from {prev}"
            );
            prev = c;
        }
        assert!(prev > 100.0, "the shift is eventually learned");
    }

    #[test]
    fn seasonal_buckets() {
        assert_eq!(Seasonality::DayOfWeek.bucket(0, 0), Some(3));
        assert_eq!(Seasonality::HourOfDay.bucket(3_600_000 * 5, 0), Some(5));
        assert_eq!(Seasonality::HourOfDay.bucket(0, -60), Some(23));
        assert_eq!(Seasonality::HourOfWeek.bucket(4 * 86_400_000, 0), Some(0));
    }

    #[test]
    fn codec_round_trip() {
        let c = BaselineConfig {
            seasonality: Seasonality::HourOfDay,
            ..cfg()
        };
        let mut b = Baseline::new(&c);
        for i in 0..50 {
            b.fold(
                &c,
                i as f64,
                i * 3_600_000,
                (i + 1) * 3_600_000,
                false,
                Some(Classification::Internal),
            );
        }
        let bytes = b.to_bytes();
        assert_eq!(Baseline::from_bytes(&bytes).unwrap(), b);
        assert!(bytes.len() <= c.max_encoded_bytes());
    }
}
