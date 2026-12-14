//! `stability`: a **condition** detector.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sfd_contracts::{Classification, DetectorId};
use sfd_plugins::ObservationDraft;

use super::common::{NumericInput, effective_aggregate, finite, signal, windowed_config};
use crate::baseline::{Baseline, BaselineConfig, Coverage};
use crate::codec::{Codec, DecodeError, Reader, Writer, decode_opt_class, encode_opt_class};
use crate::config::{ConfigError, FieldPath};
use crate::engine::{CloseContext, WindowLogic, WindowedDetector};
use crate::window::{Aggregate, NumericAcc, NumericItem};

pub const TYPE_NAME: &str = "stability";
pub const VERSION: &str = "2";
pub const DEFAULT_SIGNAL: &str = "condition.stable";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Reference {
    #[default]
    Baseline,
    PreviousWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EmitMode {
    #[default]
    EveryWindow,
    OnChange,
}

windowed_config! {
    /// Configuration of `stability`.
    pub struct StabilityConfig {
        /// Default `mean` when `field` is set, else `count`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aggregate: Option<Aggregate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<FieldPath>,
        /// Maximum relative deviation from the reference that still counts as stable.
        pub tolerance: f64,
        #[serde(default)]
        pub reference: Reference,
        #[serde(default)]
        pub emit: EmitMode,
        #[serde(default)]
        pub baseline: BaselineConfig,
    }
}

/// The condition's state for one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionState {
    Holds,
    Violated,
    Unknown,
}

impl ConditionState {
    pub fn as_str(self) -> &'static str {
        match self {
            ConditionState::Holds => "holds",
            ConditionState::Violated => "violated",
            ConditionState::Unknown => "unknown",
        }
    }
    fn tag(self) -> u8 {
        match self {
            ConditionState::Holds => 1,
            ConditionState::Violated => 2,
            ConditionState::Unknown => 3,
        }
    }
}

pub struct StabilityLogic {
    input: NumericInput,
    tolerance: f64,
    reference: Reference,
    emit: EmitMode,
    baseline: BaselineConfig,
    signal: sfd_contracts::SignalType,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StabilityState {
    pub baseline: Option<Baseline>,
    pub previous: Option<f64>,
    pub previous_class: Option<Classification>,
    pub last_emitted: u8,
}

impl Codec for StabilityState {
    fn encode(&self, w: &mut Writer) {
        match &self.baseline {
            None => w.u8(0),
            Some(b) => {
                w.u8(1);
                b.encode(w);
            }
        }
        w.opt_f64(self.previous);
        encode_opt_class(w, self.previous_class);
        w.u8(self.last_emitted);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let baseline = match r.u8()? {
            0 => None,
            1 => Some(Baseline::decode(r)?),
            t => return Err(DecodeError::new(format!("baseline tag {t}"))),
        };
        Ok(Self {
            baseline,
            previous: r.opt_f64()?,
            previous_class: decode_opt_class(r)?,
            last_emitted: r.u8()?,
        })
    }
}

impl WindowLogic for StabilityLogic {
    type Item = NumericItem;
    type Acc = NumericAcc;
    type State = StabilityState;

    fn new_state(&self) -> StabilityState {
        StabilityState {
            baseline: (self.reference == Reference::Baseline)
                .then(|| Baseline::new(&self.baseline)),
            previous: None,
            previous_class: None,
            last_emitted: 0,
        }
    }

    fn extract(&self, event: &sfd_contracts::Event) -> Option<NumericItem> {
        self.input.extract(event)
    }

    fn excerpt(&self, item: &NumericItem) -> serde_json::Value {
        self.input.excerpt(item)
    }

    fn accumulate(&self, acc: &mut NumericAcc, item: &NumericItem, _t: i64) {
        acc.add(*item);
    }

    fn on_close(
        &self,
        cx: &CloseContext<'_>,
        st: &mut StabilityState,
        acc: NumericAcc,
    ) -> Vec<ObservationDraft> {
        let value = acc.value(self.input.aggregate);
        let class = cx.classification.unwrap_or(Classification::Unknown);
        let mut coverage = Coverage::Sufficient;
        let mut reference = None;
        let mut history_class = None;
        if let Some(reason) = &cx.incomplete {
            coverage = Coverage::IncompleteWindow {
                reason: reason.clone(),
            };
        } else {
            match self.reference {
                Reference::Baseline => {
                    if let Some(b) = &st.baseline {
                        match b.expect(&self.baseline, cx.start_ms) {
                            Ok(e) => {
                                reference = Some(e.center);
                                history_class = b.classification;
                            }
                            Err(c) => coverage = c,
                        }
                    }
                }
                Reference::PreviousWindow => {
                    reference = st.previous;
                    history_class = st.previous_class;
                    if reference.is_none() {
                        coverage = Coverage::InsufficientHistory {
                            samples: 0,
                            required_samples: 1,
                            history_ms: 0,
                            required_history_ms: 0,
                        };
                    }
                }
            }
        }
        let (state, deviation) = match (value, reference, coverage.is_sufficient()) {
            (Some(v), Some(r), true) => {
                let d = (v - r).abs() / r.abs().max(1e-12);
                (
                    if d <= self.tolerance {
                        ConditionState::Holds
                    } else {
                        ConditionState::Violated
                    },
                    Some(d),
                )
            }
            _ => (ConditionState::Unknown, None),
        };
        if cx.incomplete.is_none()
            && let Some(v) = value
        {
            match self.reference {
                Reference::Baseline => {
                    if let Some(b) = st.baseline.as_mut() {
                        b.fold(
                            &self.baseline,
                            v,
                            cx.start_ms,
                            cx.end_ms,
                            state == ConditionState::Violated,
                            cx.classification,
                        );
                    }
                }
                Reference::PreviousWindow => {
                    st.previous = Some(v);
                    st.previous_class = Some(class);
                }
            }
        } else if let Some(b) = st.baseline.as_mut()
            && cx.incomplete.is_some()
        {
            b.skip_incomplete();
        }
        let emit = match self.emit {
            EmitMode::EveryWindow => true,
            EmitMode::OnChange => st.last_emitted != state.tag(),
        };
        st.last_emitted = state.tag();
        if !emit {
            return Vec::new();
        }
        let draft_class = match history_class {
            Some(h) => class.join(h),
            None => class,
        };
        let mut attrs = cx.base_attributes();
        attrs.insert("kind".into(), "condition".into());
        attrs.insert("condition".into(), state.as_str().into());
        attrs.insert("coverage".into(), coverage.to_json());
        attrs.insert("aggregate".into(), self.input.aggregate.as_str().into());
        if let Some(v) = value {
            attrs.insert("value".into(), finite(v).into());
        }
        let excerpt = serde_json::json!({
            "key": cx.key,
            "value": value.map(finite),
            "reference": reference.map(finite),
            "condition": state.as_str(),
        });
        let mut evidence = cx.aggregate_evidence(None, excerpt, class);
        evidence.truncate(1);
        vec![ObservationDraft {
            window: cx.time_range(),
            entities: cx.entities.to_vec(),
            signal_type: self.signal.clone(),
            score: if state == ConditionState::Holds {
                1.0
            } else {
                0.0
            },
            score_calibrated: false,
            dedupe_key: cx.dedupe_key("condition"),
            expected_value: reference.map(|r| finite(r).into()),
            observed_value: deviation.map(|d| finite(d).into()),
            threshold: Some(serde_json::json!({"tolerance": self.tolerance})),
            severity: None,
            classification: draft_class,
            evidence,
            attributes: attrs,
        }]
    }
}

impl StabilityConfig {
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        let mut n = self.clone();
        n.normalize_common(None, None, DEFAULT_SIGNAL)?;
        n.aggregate = Some(effective_aggregate(self.aggregate, &self.field));
        n.baseline = self.baseline.normalized();
        Ok(n)
    }

    /// Builds the detector.
    pub fn build(&self, id: DetectorId) -> Result<WindowedDetector<StabilityLogic>, ConfigError> {
        let n = self.normalized()?;
        let version = crate::version::versioned(VERSION, &n);
        n.build_normalized(id, version)
    }

    fn build_normalized(
        &self,
        id: DetectorId,
        version: String,
    ) -> Result<WindowedDetector<StabilityLogic>, ConfigError> {
        let engine = self.engine_config(None, None)?;
        let aggregate = self.aggregate.unwrap_or(if self.field.is_some() {
            Aggregate::Mean
        } else {
            Aggregate::Count
        });
        let input = NumericInput::new(aggregate, self.field.clone())?;
        if !(self.tolerance.is_finite() && self.tolerance >= 0.0) {
            return Err(ConfigError::new(
                "tolerance",
                "must be a non-negative number",
            ));
        }
        if self.reference == Reference::Baseline {
            self.baseline.validate("baseline")?;
        }
        let sig = self
            .emit_signal
            .clone()
            .unwrap_or_else(|| signal(DEFAULT_SIGNAL));
        let logic = StabilityLogic {
            input,
            tolerance: self.tolerance,
            reference: self.reference,
            emit: self.emit,
            baseline: self.baseline.clone(),
            signal: sig.clone(),
        };
        WindowedDetector::new(id, version, vec![sig], engine, logic)
    }
}
