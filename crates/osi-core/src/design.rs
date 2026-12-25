use crate::{
    ErrorCode, OsiError, Result,
    schema_gate::{DESIGN, validate_contract},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnitVsCondition {
    Nested,
    Crossed,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    UserConfirmed,
    InferredFromFilename,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Design {
    pub schema_version: String,
    pub experimental_unit: String,
    pub unit_vs_condition: UnitVsCondition,
    pub source: Source,
    pub samples: Vec<Sample>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sample {
    pub sample_id: String,
    pub unit_id: String,
    pub condition: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timepoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub technical_rep_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusion_reason: Option<String>,
}
pub fn validate_design(input: &Value, inferential: bool) -> Result<Design> {
    validate_contract(&DESIGN, input)?;
    let d: Design = serde_json::from_value(input.clone())?;
    d.check(inferential)?;
    Ok(d)
}
impl Design {
    pub fn validate(&self, inferential: bool) -> Result<()> {
        validate_contract(&DESIGN, &serde_json::to_value(self)?)?;
        self.check(inferential)
    }
    fn check(&self, inferential: bool) -> Result<()> {
        if inferential && self.source != Source::UserConfirmed {
            return Err(OsiError::new(
                ErrorCode::DesignUnconfirmed,
                "Confirm the experimental design before inference",
            ));
        }
        let mut by_id = HashMap::new();
        let mut by_unit = HashMap::new();
        for row in &self.samples {
            if by_id.insert(&row.sample_id, row).is_some() {
                return Err(OsiError::invalid("Duplicate sample ID"));
            }
            if self.unit_vs_condition == UnitVsCondition::Nested
                && by_unit
                    .insert(&row.unit_id, &row.condition)
                    .is_some_and(|prev| prev != &row.condition)
            {
                return Err(OsiError::new(
                    ErrorCode::DesignCrossedConflict,
                    "Nested unit appears in multiple conditions",
                ));
            }
        }
        for row in &self.samples {
            if let Some(reason) = &row.exclusion_reason {
                if reason.trim().is_empty() {
                    return Err(OsiError::invalid("exclusionReason cannot be empty"));
                }
            }
            if let Some(id) = &row.technical_rep_of {
                let parent = by_id
                    .get(id)
                    .ok_or_else(|| OsiError::invalid("Unknown replicate parent"))?;
                if parent.technical_rep_of.is_some()
                    || parent.unit_id != row.unit_id
                    || parent.condition != row.condition
                    || parent.role != row.role
                    || parent.exclusion_reason.is_some()
                {
                    return Err(OsiError::invalid(
                        "Technical replicate must reference an active primary sample of the same unit, role, and condition",
                    ));
                }
            }
        }
        if inferential {
            let mut cond_units: HashMap<&str, HashSet<&str>> = HashMap::new();
            let mut unit_conds: HashMap<&str, HashSet<&str>> = HashMap::new();
            for s in &self.samples {
                if matches!(
                    s.role.as_str(),
                    "test" | "control_baseline" | "control_treatment"
                ) && s.technical_rep_of.is_none()
                    && s.exclusion_reason.is_none()
                {
                    cond_units.entry(&s.condition).or_default().insert(&s.unit_id);
                    unit_conds.entry(&s.unit_id).or_default().insert(&s.condition);
                }
            }
            if cond_units.len() < 2 {
                return Err(OsiError::invalid(
                    "Inferential design requires at least 2 active conditions",
                ));
            }
            if cond_units.values().any(|units| units.len() < 2) {
                return Err(OsiError::invalid(
                    "Inferential design requires at least 2 independent biological units per condition (no N=1 pseudoreplication)",
                ));
            }
            if self.unit_vs_condition == UnitVsCondition::Crossed
                && !unit_conds.values().any(|conds| conds.len() >= 2)
            {
                return Err(OsiError::invalid(
                    "Crossed design requires at least one unit observed across multiple conditions",
                ));
            }
        }
        Ok(())
    }
    /// Count independent primary units. A crossed unit contributes once to a pooled count.
    pub fn biological_n(&self, condition: Option<&str>) -> Result<usize> {
        self.validate(false)?;
        Ok(self
            .samples
            .iter()
            .filter(|s| {
                matches!(
                    s.role.as_str(),
                    "test" | "control_baseline" | "control_treatment"
                ) && s.technical_rep_of.is_none()
                    && s.exclusion_reason.is_none()
                    && condition.is_none_or(|c| c == s.condition)
            })
            .map(|s| &s.unit_id)
            .collect::<HashSet<_>>()
            .len())
    }
}
