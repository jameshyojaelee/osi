//! `contact-sheet.json`: lets the Hub reopen pulled cluster outputs for blinded review.

use osi_core::Result;
use osi_core::canonical::{now_iso, sha256_hex, uuid_v7};
use osi_core::vault::Vault;
use serde_json::{Value, json};
use std::path::Path;

pub const FILE_NAME: &str = "contact-sheet.json";

/// Files whose lengths and areas mean nothing without a scale.
const IMAGE_EXTENSIONS: &[&str] = &[
    "tif", "tiff", "png", "jpg", "jpeg", "svs", "scn", "ndpi", "mrxs", "qptiff", "dcm", "heic",
    "heif", "dng", "ome", "czi", "nd2", "lif",
];

/// `<stem>.osi.json` holds the metrics of the files called `<stem>`.
const COMPANION_SUFFIX: &str = ".osi.json";
/// Holds metrics by file name or stem.
const METRICS_FILE: &str = "metrics.json";

/// One pulled file; `path` is relative to the project vault.
#[derive(Debug, Clone)]
pub struct Artifact {
    pub path: String,
    pub sha256: String,
    pub size_bytes: usize,
    /// Content of a metrics file. `None` for every other file.
    metrics: Option<Value>,
}

impl Artifact {
    pub fn new(path: String, bytes: &[u8]) -> Self {
        let name = file_name(&path);
        let holds_metrics = name == METRICS_FILE || name.ends_with(COMPANION_SUFFIX);
        Self {
            metrics: holds_metrics
                .then(|| serde_json::from_slice(bytes).ok())
                .flatten(),
            path,
            sha256: sha256_hex(bytes),
            size_bytes: bytes.len(),
        }
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn stem(name: &str) -> &str {
    name.rsplit_once('.').map_or(name, |(stem, _)| stem)
}

fn extension(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// The size of the file, then the numbers its metrics files give for it.
fn metrics_of(artifact: &Artifact, all: &[Artifact]) -> Vec<Value> {
    let mut metrics = vec![json!({
        "key": "size_bytes",
        "label": "File size",
        "value": artifact.size_bytes,
        "unit": "B",
    })];
    let name = file_name(&artifact.path);
    let companion = format!("{}{COMPANION_SUFFIX}", stem(name));
    for source in all {
        let Some(doc) = &source.metrics else { continue };
        let source_name = file_name(&source.path);
        if source_name == companion {
            add_numbers(&mut metrics, doc.get("metrics").unwrap_or(doc));
        } else if source_name == METRICS_FILE {
            // Numbers without a file name could belong to any sample, so they are left out.
            if let Some(own) = doc.get(name).or_else(|| doc.get(stem(name))) {
                add_numbers(&mut metrics, own.get("metrics").unwrap_or(own));
            }
        }
    }
    metrics
}

/// Add `{key: number}` or `[{key, value, unit}]`. Labels in the file are ignored: free text could
/// name the condition of a blinded sample.
fn add_numbers(metrics: &mut Vec<Value>, source: &Value) {
    let found: Vec<(&str, &Value, &str)> = match source {
        Value::Object(fields) => fields.iter().map(|(k, v)| (k.as_str(), v, "")).collect(),
        Value::Array(rows) => rows
            .iter()
            .filter_map(|row| {
                let unit = row.get("unit").and_then(Value::as_str).unwrap_or_default();
                Some((row.get("key")?.as_str()?, row.get("value")?, unit))
            })
            .collect(),
        _ => Vec::new(),
    };
    for (key, value, unit) in found {
        let is_key = (1..=64).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
        if !is_key || !value.is_number() || metrics.iter().any(|m| m["key"] == key) {
            continue;
        }
        let unit = if unit.chars().count() <= 16 { unit } else { "" };
        metrics.push(json!({
            "key": key,
            "label": key.replace('_', " "),
            "value": value,
            "unit": unit,
        }));
    }
}

fn viewer(path: &str) -> &'static str {
    match extension(path).as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "svg" | "tif" | "tiff" | "pdf" => "figure",
        "csv" | "tsv" | "xlsx" => "table",
        _ => "file",
    }
}

/// File names often name the condition, so every item is blinded and gets a neutral label. The
/// order follows the hashes: the order of the names would give the conditions away too.
///
/// The IDs are new on every pull. A review is filed under `Reviews/<artifactId>/`, so a repeated ID
/// would attach it to files of another pull.
pub fn contact_sheet(mut artifacts: Vec<Artifact>) -> Value {
    artifacts.sort_by(|a, b| (&a.sha256, &a.path).cmp(&(&b.sha256, &b.path)));
    let run = uuid_v7().replace('-', "");
    // The end of a UUIDv7 is random; its start is the time.
    let run_tag = &run[run.len() - 12..];
    let items: Vec<_> = artifacts
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let id = format!("pull_{}_{run_tag}_{:03}", &a.sha256[..12], i + 1);
            let mut item = json!({
                "id": id,
                "sampleId": format!("S{:02}", i + 1),
                "artifactId": id,
                "label": format!("Item {}", i + 1),
                "fileName": file_name(&a.path),
                "blinded": true,
                "path": a.path,
                "sha256": a.sha256,
                "sizeBytes": a.size_bytes,
                "viewer": viewer(&a.path),
                "metrics": metrics_of(a, &artifacts),
            });
            if IMAGE_EXTENSIONS.contains(&extension(&a.path).as_str()) {
                // A copied file proves no scale. A missing one must never read as 1.0.
                item["calibration"] = json!({"status": "refused", "umPerPx": null});
            }
            item
        })
        .collect();
    json!({
        "schema": "osi.contact-sheet/1",
        "schemaVersion": "osi.contact-sheet/1",
        "runId": format!("run_pull_{run}"),
        "createdAtIso": now_iso(),
        "blinded": true,
        "items": items,
    })
}

/// Write the sheet into `folder` of the project vault and return its vault path.
pub fn write(vault: &Vault, folder: &str, artifacts: Vec<Artifact>) -> Result<String> {
    let path = format!("{folder}/{FILE_NAME}");
    vault.write_atomic(
        &path,
        &serde_json::to_vec_pretty(&contact_sheet(artifacts))?,
    )?;
    Ok(path)
}
