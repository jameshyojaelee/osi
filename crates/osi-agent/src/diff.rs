//! Dual Diff Engine:
//! 1. Git unified code/script diffs (`CodeDiffBundle`) for worktree bioinformatics threads.
//! 2. Structured scientific artifact diffs (`ScienceDiffBundle`) comparing two `OsiRunEnvelope`
//!    or studio runs: measurement deltas/fold-changes, calibration guard drift, assay parameter
//!    diffs (4PL/5PL curves, flow gates, histology tiers), and figure/table SHA-256 changes.

use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

const MAX_DIFF_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeDiffFile {
    pub path: String,
    pub status: String,
    pub additions: usize,
    pub deletions: usize,
    pub patch: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeDiffBundle {
    pub base_ref: String,
    pub total_additions: usize,
    pub total_deletions: usize,
    pub truncated: bool,
    pub files: Vec<CodeDiffFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasurementDelta {
    pub key: String,
    pub label: String,
    pub unit: String,
    pub baseline: Option<f64>,
    pub candidate: Option<f64>,
    pub delta: Option<f64>,
    pub fold_change: Option<f64>,
    pub status_before: Option<String>,
    pub status_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalibrationDiff {
    pub before_status: String,
    pub after_status: String,
    pub before_um_per_px: Option<f64>,
    pub after_um_per_px: Option<f64>,
    pub calibration_lost: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParameterDelta {
    pub name: String,
    pub before: Value,
    pub after: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactDigestDelta {
    pub path: String,
    pub change: String, // "added" | "changed" | "removed"
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScienceDiffBundle {
    pub baseline_run_id: Option<String>,
    pub candidate_run_id: Option<String>,
    pub study_state_before: Option<String>,
    pub study_state_after: Option<String>,
    pub calibration: Option<CalibrationDiff>,
    pub measurements: Vec<MeasurementDelta>,
    pub parameters: Vec<ParameterDelta>,
    pub artifacts: Vec<ArtifactDigestDelta>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualDiffBundle {
    pub code: Option<CodeDiffBundle>,
    pub science: Option<ScienceDiffBundle>,
}

fn validate_base_ref(raw: &str) -> Result<String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.starts_with('-')
        || clean.contains(['\0', ' ', '\t', '\n', '\r'])
    {
        return Err(OsiError::invalid("Invalid git base ref for diff"));
    }
    Ok(clean.to_owned())
}

/// Compute unified git diff and status inside a worktree directory.
pub fn compute_code_diff(worktree_path: &Path, base_ref: Option<&str>) -> Result<CodeDiffBundle> {
    let base = validate_base_ref(base_ref.unwrap_or("HEAD"))?;
    let diff_out = Command::new("git")
        .arg("-C")
        .arg(worktree_path)
        .args(["diff", "--unified=3", "--no-ext-diff", &base])
        .output()
        .map_err(|_| OsiError::new(ErrorCode::SubprocessError, "Failed to run git diff"))?;
    if !diff_out.status.success() {
        return Err(OsiError::new(
            ErrorCode::SubprocessError,
            "git diff exited with non-zero status",
        ));
    }

    let truncated = diff_out.stdout.len() > MAX_DIFF_BYTES;
    let slice = if truncated {
        &diff_out.stdout[..MAX_DIFF_BYTES]
    } else {
        &diff_out.stdout
    };
    let text = String::from_utf8_lossy(slice);
    let mut files = parse_unified_diff(&text);

    // Also include untracked files from `git status --porcelain` so newly written scripts appear.
    if let Ok(st_out) = Command::new("git")
        .arg("-C")
        .arg(worktree_path)
        .args(["status", "--porcelain"])
        .output()
    {
        if st_out.status.success() {
            let known: BTreeSet<String> = files.iter().map(|f| f.path.clone()).collect();
            for line in String::from_utf8_lossy(&st_out.stdout).lines() {
                if let Some(rest) = line.strip_prefix("?? ") {
                    let p = rest.trim().to_owned();
                    if !p.is_empty() && !known.contains(&p) {
                        files.push(CodeDiffFile {
                            path: p,
                            status: "untracked".into(),
                            additions: 0,
                            deletions: 0,
                            patch: "(new untracked file)".into(),
                        });
                    }
                }
            }
        }
    }

    let total_additions = files.iter().map(|f| f.additions).sum();
    let total_deletions = files.iter().map(|f| f.deletions).sum();

    Ok(CodeDiffBundle {
        base_ref: base,
        total_additions,
        total_deletions,
        truncated,
        files,
    })
}

fn parse_unified_diff(raw: &str) -> Vec<CodeDiffFile> {
    let mut files = Vec::new();
    let mut current_path: Option<String> = None;
    let mut current_status = "modified".to_owned();
    let mut current_add = 0usize;
    let mut current_del = 0usize;
    let mut current_lines: Vec<String> = Vec::new();

    let flush = |files: &mut Vec<CodeDiffFile>,
                 path: &mut Option<String>,
                 status: &mut String,
                 add: &mut usize,
                 del: &mut usize,
                 lines: &mut Vec<String>| {
        if let Some(p) = path.take() {
            files.push(CodeDiffFile {
                path: p,
                status: std::mem::replace(status, "modified".into()),
                additions: std::mem::take(add),
                deletions: std::mem::take(del),
                patch: std::mem::take(lines).join("\n"),
            });
        }
    };

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush(
                &mut files,
                &mut current_path,
                &mut current_status,
                &mut current_add,
                &mut current_del,
                &mut current_lines,
            );
            let parsed_path = rest
                .split(" b/")
                .nth(1)
                .unwrap_or(rest)
                .trim()
                .to_owned();
            current_path = Some(parsed_path);
            current_lines.push(line.to_owned());
            continue;
        }
        if current_path.is_none() {
            continue;
        }
        if line.starts_with("new file mode") {
            current_status = "added".into();
        } else if line.starts_with("deleted file mode") {
            current_status = "deleted".into();
        } else if line.starts_with('+') && !line.starts_with("+++ ") {
            current_add += 1;
        } else if line.starts_with('-') && !line.starts_with("--- ") {
            current_del += 1;
        }
        current_lines.push(line.to_owned());
    }
    flush(
        &mut files,
        &mut current_path,
        &mut current_status,
        &mut current_add,
        &mut current_del,
        &mut current_lines,
    );
    files
}

fn extract_measurements(doc: &Value) -> BTreeMap<String, (String, String, Option<f64>, Option<String>)> {
    let mut out = BTreeMap::new();
    let Some(arr) = doc.get("measurements").and_then(Value::as_array) else {
        return out;
    };
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let key = obj
            .get("key")
            .or_else(|| obj.get("name"))
            .or_else(|| obj.get("label"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("metric_{idx}"));
        let label = obj
            .get("label")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(&key)
            .to_owned();
        let unit = obj
            .get("unit")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let val = obj
            .get("value")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite());
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .map(str::to_owned);
        out.insert(key, (label, unit, val, status));
    }
    out
}

fn extract_calibration(doc: &Value) -> (String, Option<f64>) {
    let Some(cal) = doc.get("calibration").and_then(Value::as_object) else {
        return ("uncalibrated".into(), None);
    };
    let status = cal
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("uncalibrated")
        .to_owned();
    let um = cal
        .get("umPerPx")
        .or_else(|| cal.get("um_per_px"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0);
    (status, um)
}

fn extract_parameters(doc: &Value) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for path in ["/data/params", "/data/widget/params", "/data/thresholds", "/data/gates"] {
        if let Some(obj) = doc.pointer(path).and_then(Value::as_object) {
            for (k, v) in obj {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(hscore) = doc.pointer("/data/hScore").or_else(|| doc.pointer("/data/h_score")) {
        out.insert("hScore".into(), hscore.clone());
    }
    out
}

fn extract_artifacts(doc: &Value) -> BTreeMap<String, Option<String>> {
    let mut out = BTreeMap::new();
    if let Some(arr) = doc.get("artifacts").and_then(Value::as_array) {
        for item in arr {
            if let Some(obj) = item.as_object() {
                if let Some(p) = obj
                    .get("path")
                    .or_else(|| obj.get("name"))
                    .or_else(|| obj.get("uri"))
                    .and_then(Value::as_str)
                {
                    let sha = obj
                        .get("sha256")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    out.insert(p.to_owned(), sha);
                }
            }
        }
    }
    out
}

/// Compare two scientific run envelopes (`osi-run.json`) into a structured `ScienceDiffBundle`.
pub fn compute_science_diff(baseline: &Value, candidate: &Value) -> ScienceDiffBundle {
    let b_meas = extract_measurements(baseline);
    let c_meas = extract_measurements(candidate);
    let keys: BTreeSet<&String> = b_meas.keys().chain(c_meas.keys()).collect();

    let mut measurements = Vec::new();
    for key in keys {
        let b = b_meas.get(key);
        let c = c_meas.get(key);
        let label = c
            .map(|v| v.0.clone())
            .or_else(|| b.map(|v| v.0.clone()))
            .unwrap_or_else(|| key.clone());
        let unit = c
            .map(|v| v.1.clone())
            .or_else(|| b.map(|v| v.1.clone()))
            .unwrap_or_default();
        let bv = b.and_then(|v| v.2);
        let cv = c.and_then(|v| v.2);
        let delta = match (bv, cv) {
            (Some(x), Some(y)) => Some(y - x),
            _ => None,
        };
        let fold_change = match (bv, cv) {
            (Some(x), Some(y)) if x.abs() > f64::EPSILON => Some(y / x),
            _ => None,
        };
        measurements.push(MeasurementDelta {
            key: key.clone(),
            label,
            unit,
            baseline: bv,
            candidate: cv,
            delta,
            fold_change,
            status_before: b.and_then(|v| v.3.clone()),
            status_after: c.and_then(|v| v.3.clone()),
        });
    }

    let (before_status, before_um) = extract_calibration(baseline);
    let (after_status, after_um) = extract_calibration(candidate);
    let calibration_lost = before_status == "measured" && after_status != "measured";
    let calibration = Some(CalibrationDiff {
        before_status,
        after_status,
        before_um_per_px: before_um,
        after_um_per_px: after_um,
        calibration_lost,
    });

    let b_params = extract_parameters(baseline);
    let c_params = extract_parameters(candidate);
    let pkeys: BTreeSet<&String> = b_params.keys().chain(c_params.keys()).collect();
    let mut parameters = Vec::new();
    for k in pkeys {
        let bv = b_params.get(k).cloned().unwrap_or(Value::Null);
        let cv = c_params.get(k).cloned().unwrap_or(Value::Null);
        if bv != cv {
            parameters.push(ParameterDelta {
                name: k.clone(),
                before: bv,
                after: cv,
            });
        }
    }

    let b_art = extract_artifacts(baseline);
    let c_art = extract_artifacts(candidate);
    let akeys: BTreeSet<&String> = b_art.keys().chain(c_art.keys()).collect();
    let mut artifacts = Vec::new();
    for k in akeys {
        match (b_art.get(k), c_art.get(k)) {
            (None, Some(after)) => artifacts.push(ArtifactDigestDelta {
                path: k.clone(),
                change: "added".into(),
                before_sha256: None,
                after_sha256: after.clone(),
            }),
            (Some(before), None) => artifacts.push(ArtifactDigestDelta {
                path: k.clone(),
                change: "removed".into(),
                before_sha256: before.clone(),
                after_sha256: None,
            }),
            (Some(before), Some(after)) if before != after => artifacts.push(ArtifactDigestDelta {
                path: k.clone(),
                change: "changed".into(),
                before_sha256: before.clone(),
                after_sha256: after.clone(),
            }),
            _ => {}
        }
    }

    ScienceDiffBundle {
        baseline_run_id: baseline
            .get("runId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        candidate_run_id: candidate
            .get("runId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        study_state_before: baseline
            .get("studyState")
            .and_then(Value::as_str)
            .map(str::to_owned),
        study_state_after: candidate
            .get("studyState")
            .and_then(Value::as_str)
            .map(str::to_owned),
        calibration,
        measurements,
        parameters,
        artifacts,
    }
}
