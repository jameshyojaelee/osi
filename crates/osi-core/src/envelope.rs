use crate::{
    ErrorCode, OsiError, Result,
    canonical::{canonical_json, uuid_v7},
    schema_gate::{ENVELOPE, validate_contract},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StudyState {
    #[default]
    Exploratory,
    Locked,
    Unblinded,
}
impl StudyState {
    pub fn transition(&mut self, next: Self) -> Result<()> {
        if *self != next
            && !matches!(
                (*self, next),
                (Self::Exploratory, Self::Locked) | (Self::Locked, Self::Unblinded)
            )
        {
            return Err(OsiError::invalid("Invalid study state transition"));
        }
        *self = next;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Measured,
    Bound,
    Refused,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Calibration {
    pub status: Status,
    pub um_per_px: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_reason: Option<String>,
}
fn refused() -> OsiError {
    OsiError::new(
        ErrorCode::CalibrationRefused,
        "Missing, invalid or conflicting spatial calibration",
    )
}
impl Calibration {
    pub fn from_units(um_per_px: Option<f64>, px_per_um: Option<f64>) -> Result<Self> {
        let converted = px_per_um.map(f64::recip);
        if [um_per_px, converted]
            .into_iter()
            .flatten()
            .any(|x| !x.is_finite() || x <= 0.0)
        {
            return Err(refused());
        }
        if let (Some(x), Some(y)) = (um_per_px, converted) {
            if (x - y).abs() > 1e-4 * x.max(y) {
                return Err(refused());
            }
        }
        let value = um_per_px.or(converted);
        Ok(match value {
            None => Self {
                status: Status::Refused,
                um_per_px: None,
                source: Some("missing".into()),
                original_unit: None,
                missing_reason: Some("Spatial scale unavailable".into()),
            },
            Some(x) => Self {
                status: Status::Measured,
                um_per_px: Some(x),
                source: um_per_px.is_none().then(|| "adapter_converted".into()),
                original_unit: Some(
                    if um_per_px.is_some() {
                        "um_per_px"
                    } else {
                        "px_per_um"
                    }
                    .into(),
                ),
                missing_reason: None,
            },
        })
    }
    pub fn require_measured(&self) -> Result<f64> {
        self.um_per_px
            .filter(|x| {
                self.status == Status::Measured
                    && self.source.as_deref() != Some("missing")
                    && x.is_finite()
                    && *x > 0.
            })
            .ok_or_else(refused)
    }
}
pub const OKABE_ITO: [&str; 8] = [
    "#E69F00", "#56B4E9", "#009E73", "#F0E442", "#0072B2", "#D55E00", "#CC79A7", "#000000",
];
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StyleContract {
    pub palette_id: String,
    pub palette_colors: Vec<String>,
    pub font_floor_pt: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal_preset: Option<String>,
}
impl Default for StyleContract {
    fn default() -> Self {
        Self {
            palette_id: "okabe-ito".into(),
            palette_colors: OKABE_ITO.map(str::to_owned).to_vec(),
            font_floor_pt: 7.,
            journal_preset: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Measurement {
    pub metric: String,
    pub value: Option<f64>,
    pub unit: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_op: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denominator: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<String>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OsiRunEnvelope {
    pub schema_version: String,
    pub run_id: String,
    pub app: String,
    pub tool: String,
    pub study_state: StudyState,
    pub attempt_index: u64,
    pub attempt_count: u64,
    pub calibration: Calibration,
    pub style_contract: StyleContract,
    pub measurements: Vec<Measurement>,
    pub data: Value,
    pub untrusted: Vec<Value>,
    pub artifacts: Vec<Value>,
    pub qc: Value,
}
impl OsiRunEnvelope {
    pub fn new(app: &str, tool: &str, calibration: Calibration) -> Self {
        Self {
            schema_version: "envelope.v1".into(),
            run_id: uuid_v7(),
            app: app.into(),
            tool: tool.into(),
            study_state: StudyState::default(),
            attempt_index: 1,
            attempt_count: 1,
            calibration,
            style_contract: StyleContract::default(),
            measurements: vec![],
            data: json!({}),
            untrusted: vec![],
            artifacts: vec![],
            qc: json!({"auto":"pass","findings":[]}),
        }
    }
    pub fn parse(value: &Value) -> Result<Self> {
        validate_contract(&ENVELOPE, value)?;
        let envelope: Self = serde_json::from_value(value.clone())?;
        if envelope.attempt_index > envelope.attempt_count {
            return Err(OsiError::new(
                ErrorCode::CountMismatch,
                "Attempt index exceeds count",
            ));
        }
        Ok(envelope)
    }
    pub fn validate(&self) -> Result<()> {
        Self::parse(&serde_json::from_str(&canonical_json(self)?)?).map(|_| ())
    }
}
