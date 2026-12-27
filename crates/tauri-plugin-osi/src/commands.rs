//! The 10 least-privilege `plugin:osi|*` Tauri v2 commands.
//!
//! Security & privacy invariants:
//! * No `vault_set_root` or privacy/strict-offline downgrade command is ever exposed.
//! * Caller studio identity is derived from the host-controlled `Webview::url()`, never trusted
//!   from JS parameters to impersonate or overwrite another studio.
//! * All Vault paths support dual flat-v1 and project-v2 resolution with strict traversal containment.
//! * `request_thumbnail_approval` validates & strips candidate previews via `PrivacyShield` without
//!   returning raw pixels or minting self-approved release tokens to webviews.

use std::{collections::BTreeSet, fs, path::Path};

use base64::Engine;
use osi_core::{
    ErrorCode, OsiError,
    canonical::{canonical_json, now_iso, sha256_hex, uuid_v7},
    design::{Source, UnitVsCondition, validate_design as core_validate_design},
    handoff::{
        AcceptedHandoff, HandoffEnvelope, MAX_HANDOFF_BYTES,
        accept_handoff as core_accept_handoff, publish_handoff as core_publish_handoff,
        record_receipt as core_record_receipt,
    },
    ledger::{AttemptStatus, Ledger, LedgerEntry, MethodsSummary},
    privacy::{Geometry, ImageKind, PrivacyShield, PrivacyTier},
    vault::{STUDIO_FOLDERS, Vault},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, Runtime, State, Webview, command};

use crate::{OsiPlugin, PluginError, PluginResult, resolve_default_vault_root};

#[cfg(not(target_os = "ios"))]
use crate::desktop::JobStatusResponse;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const MAX_INLINE_HANDOFF_BYTES: usize = 32 * 1024 * 1024;
const MAX_PREVIEW_INPUT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_NOTES_CHARS: usize = 2048;
const MAX_SUMMARY_DEPTH: usize = 6;
const MAX_SUMMARY_ENTRIES: usize = 10_000;

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> PluginResult<T> + Send + 'static,
) -> PluginResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| PluginError::from(OsiError::new(ErrorCode::SubprocessError, "Worker task panicked")))?
}

fn decode_b64(field: &str, value: &str, max_bytes: usize) -> PluginResult<Vec<u8>> {
    if value.len() > max_bytes / 3 * 4 + 4 {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            if field == "bytesBase64" {
                "Base64 payload exceeds maximum size"
            } else {
                "Encoded input exceeds maximum size"
            },
        )
        .into());
    }
    Ok(B64.decode(value.as_bytes())?)
}

fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && !slug.starts_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `Some(slug)` for a studio page, `None` for the Hub shell, and an error for any other URL.
pub(crate) fn classify_caller_url(url: &str) -> PluginResult<Option<String>> {
    Ok(osi_core::caller::classify_caller_url(url)?)
}

fn webview_caller_studio<R: Runtime>(webview: &Webview<R>) -> PluginResult<Option<String>> {
    let url = webview
        .url()
        .map_err(|_| OsiError::new(ErrorCode::PrivacyDenied, "Unrecognized caller origin"))?;
    let from_url = classify_caller_url(url.as_str())?;
    if let Some(label_slug) = webview.label().strip_prefix("studio-") {
        let label_slug = label_slug.to_ascii_lowercase();
        if from_url.as_deref() != Some(label_slug.as_str()) {
            return Err(OsiError::new(
                ErrorCode::PrivacyDenied,
                "Studio window URL does not match its window identity",
            )
            .into());
        }
        return Ok(Some(label_slug));
    }
    Ok(from_url)
}

pub(crate) fn derive_caller_slug(
    webview_caller: Option<&str>,
    requested: Option<&str>,
) -> PluginResult<String> {
    let normalized_req = requested
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(caller) = webview_caller {
        if let Some(req) = normalized_req.as_deref() {
            if req != caller {
                return Err(OsiError::new(
                    ErrorCode::PrivacyDenied,
                    "Studio webview cannot act on behalf of another studio",
                )
                .into());
            }
        }
        return Ok(caller.to_owned());
    }

    let Some(req) = normalized_req else {
        return Err(OsiError::new(
            ErrorCode::MissingRequiredArgument,
            "Studio slug is required from Hub caller",
        )
        .into());
    };
    if !is_valid_slug(&req) {
        return Err(OsiError::invalid("Invalid studio slug").into());
    }
    Ok(req)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VaultLayout {
    FlatV1,
    ProjectV2,
}

fn has_project_markers(root: &Path) -> bool {
    root.join("osi.yaml").is_file() || root.join("osi-refs.json").is_file()
}

/// Dual flat-v1 / project-v2 Vault resolution.
/// * If `project` is `Some(name)`: delegates to `Vault::project(Some(name))`, which enters
///   `<root>/<name>` when `osi.yaml` or `osi-refs.json` exists, or falls back to flat v1 if
///   canonical studio folders exist directly under `<root>`.
/// * If `project` is `None` and `raw_path` uses `vault://<proj>/<rest>`, checks whether
///   `<root>/<proj>` is an initialized project directory and strips `<proj>/` when resolving.
pub(crate) fn resolve_project_vault(
    base: &Vault,
    project: Option<&str>,
    raw_path: Option<&str>,
) -> PluginResult<(Vault, VaultLayout, Option<String>, Option<String>)> {
    let clean_project = project.map(str::trim).filter(|s| !s.is_empty());
    if let Some(proj) = clean_project {
        let resolved = base.project(Some(proj))?;
        let layout = if resolved.root() == base.root() {
            VaultLayout::FlatV1
        } else {
            VaultLayout::ProjectV2
        };
        let rel = raw_path.map(|p| {
            let trimmed = p.strip_prefix("vault://").unwrap_or(p);
            if layout == VaultLayout::ProjectV2 {
                trimmed
                    .strip_prefix(&format!("{proj}/"))
                    .unwrap_or(trimmed)
                    .to_owned()
            } else {
                trimmed.to_owned()
            }
        });
        return Ok((
            resolved,
            layout,
            (layout == VaultLayout::ProjectV2).then(|| proj.to_owned()),
            rel,
        ));
    }

    if let Some(raw) = raw_path {
        if let Some(after_scheme) = raw.strip_prefix("vault://") {
            if let Some((first, rest)) = after_scheme.split_once('/') {
                if !first.is_empty() && !rest.is_empty() {
                    let is_proj_dir = base
                        .resolve_for_write(&format!("{first}/osi.yaml"))
                        .map(|p| p.is_file())
                        .unwrap_or(false)
                        || base
                            .resolve_for_write(&format!("{first}/osi-refs.json"))
                            .map(|p| p.is_file())
                            .unwrap_or(false);
                    if is_proj_dir {
                        let resolved = base.project(Some(first))?;
                        return Ok((
                            resolved,
                            VaultLayout::ProjectV2,
                            Some(first.to_owned()),
                            Some(rest.to_owned()),
                        ));
                    }
                }
            }
            let layout = if has_project_markers(base.root()) {
                VaultLayout::ProjectV2
            } else {
                VaultLayout::FlatV1
            };
            return Ok((base.clone(), layout, None, Some(after_scheme.to_owned())));
        }
    }

    let layout = if has_project_markers(base.root()) {
        VaultLayout::ProjectV2
    } else {
        VaultLayout::FlatV1
    };
    Ok((base.clone(), layout, None, raw_path.map(str::to_owned)))
}

fn canonical_vault_relative(vault: &Vault, path: &Path) -> Option<String> {
    path.strip_prefix(vault.root())
        .ok()
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
}

// ---------------------------------------------------------------------------------------------
// 1. get_default_vault_root
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultVaultRootInfo {
    pub default_root: String,
    pub active_root: String,
    pub platform: String,
    pub is_env_overridden: bool,
}

#[command]
pub(crate) async fn get_default_vault_root<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
) -> PluginResult<DefaultVaultRootInfo> {
    let default_root = resolve_default_vault_root(Some(&app))?;
    let active_root = state.vault().root().to_path_buf();
    let is_env_overridden = {
        #[cfg(target_os = "ios")]
        {
            false
        }
        #[cfg(not(target_os = "ios"))]
        {
            std::env::var_os("OSI_VAULT_ROOT").is_some_and(|v| !v.is_empty())
        }
    };
    Ok(DefaultVaultRootInfo {
        default_root: default_root.to_string_lossy().into_owned(),
        active_root: active_root.to_string_lossy().into_owned(),
        platform: std::env::consts::OS.to_owned(),
        is_env_overridden,
    })
}

// ---------------------------------------------------------------------------------------------
// 2. resolve_vault_path
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedVaultPath {
    pub vault_root: String,
    pub layout: VaultLayout,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub relative_path: String,
    pub resolved_path: String,
    pub exists: bool,
}

#[command]
pub(crate) async fn resolve_vault_path<R: Runtime>(
    _app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
    relative_path: String,
    project: Option<String>,
    must_exist: Option<bool>,
) -> PluginResult<ResolvedVaultPath> {
    let base = state.vault().clone();
    blocking(move || {
        let (vault, layout, resolved_project, rel_opt) =
            resolve_project_vault(&base, project.as_deref(), Some(&relative_path))?;
        let rel = rel_opt.unwrap_or_default();
        let resolved = if must_exist.unwrap_or(true) {
            vault.resolve_existing(&rel)?
        } else {
            vault.resolve_for_write(&rel)?
        };
        let exists = resolved.try_exists()?;
        let normalized_rel = canonical_vault_relative(&vault, &resolved).unwrap_or(rel);
        Ok(ResolvedVaultPath {
            vault_root: vault.root().to_string_lossy().into_owned(),
            layout,
            project: resolved_project,
            relative_path: normalized_rel,
            resolved_path: resolved.to_string_lossy().into_owned(),
            exists,
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// 3. read_vault_summary
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderSummary {
    pub folder: String,
    pub studios: Vec<String>,
    pub item_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSummary {
    pub vault_root: String,
    pub layout: VaultLayout,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub privacy_tier: PrivacyTier,
    pub folders: Vec<FolderSummary>,
    pub total_items: usize,
    pub pending_handoffs: usize,
    pub consumed_handoffs: usize,
    pub ledger_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub methods_summary: Option<MethodsSummary>,
}

fn count_folder_entries(dir: &Path, depth: usize, items: &mut usize, bytes: &mut u64) -> PluginResult<()> {
    if depth > MAX_SUMMARY_DEPTH || *items >= MAX_SUMMARY_ENTRIES || !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        if *items >= MAX_SUMMARY_ENTRIES {
            break;
        }
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_file() {
            *items += 1;
            *bytes = bytes.saturating_add(entry.metadata()?.len());
        } else if ft.is_dir() {
            count_folder_entries(&path, depth + 1, items, bytes)?;
        }
    }
    Ok(())
}

fn count_handoffs(vault: &Vault) -> (usize, usize) {
    let dir = vault.root().join("Handoff");
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut pending = 0usize;
    let mut consumed = 0usize;
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let manifest_path = if path.join("envelope.json").is_file() {
            path.join("envelope.json")
        } else if path.join("handoff.json").is_file() {
            path.join("handoff.json")
        } else {
            continue;
        };
        let Ok(raw) = fs::read(manifest_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        let receipts_dir = path.join("receipts");
        let has_receipt = receipts_dir
            .is_dir()
            .then(|| fs::read_dir(&receipts_dir).ok())
            .flatten()
            .is_some_and(|mut it| it.any(|r| r.is_ok()));
        if val.get("consumedAtIso").and_then(Value::as_str).is_some() || has_receipt {
            consumed += 1;
        } else {
            pending += 1;
        }
    }
    (pending, consumed)
}

#[command]
pub(crate) async fn read_vault_summary<R: Runtime>(
    _app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
    project: Option<String>,
    studio_slug: Option<String>,
) -> PluginResult<VaultSummary> {
    let base = state.vault().clone();
    let privacy_tier = state.privacy_tier();
    blocking(move || {
        let (vault, layout, resolved_project, _) =
            resolve_project_vault(&base, project.as_deref(), None)?;

        let filter_folder = if let Some(slug) = studio_slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let matched = STUDIO_FOLDERS
                .iter()
                .find(|(s, f)| s.eq_ignore_ascii_case(slug) || f.eq_ignore_ascii_case(slug))
                .map(|(_, f)| *f)
                .ok_or_else(|| OsiError::invalid("Unknown studio"))?;
            Some(matched)
        } else {
            None
        };

        let mut seen = BTreeSet::new();
        let mut folders = Vec::new();
        let mut total_items = 0usize;

        for (_, folder_name) in STUDIO_FOLDERS {
            if let Some(target) = filter_folder {
                if *folder_name != target {
                    continue;
                }
            }
            if !seen.insert(*folder_name) {
                continue;
            }
            let studios: Vec<String> = STUDIO_FOLDERS
                .iter()
                .filter(|(_, f)| f == folder_name)
                .map(|(s, _)| (*s).to_owned())
                .collect();
            let dir = vault.root().join(folder_name);
            let mut item_count = 0usize;
            let mut total_bytes = 0u64;
            count_folder_entries(&dir, 0, &mut item_count, &mut total_bytes)?;
            total_items += item_count;
            folders.push(FolderSummary {
                folder: (*folder_name).to_owned(),
                studios,
                item_count,
                total_bytes,
            });
        }

        let (pending_handoffs, consumed_handoffs) = count_handoffs(&vault);

        let attempts_path = vault.root().join("Ledger").join("attempts.jsonl");
        let (ledger_verified, methods_summary) = if attempts_path.exists() {
            match Ledger::new(vault.root()).generate_methods_summary() {
                Ok(summary) => (true, Some(summary)),
                Err(_) => (false, None),
            }
        } else {
            (true, Some(MethodsSummary::default()))
        };

        Ok(VaultSummary {
            vault_root: vault.root().to_string_lossy().into_owned(),
            layout,
            project: resolved_project,
            privacy_tier,
            folders,
            total_items,
            pending_handoffs,
            consumed_handoffs,
            ledger_verified,
            methods_summary,
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// 4. accept_handoff
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptHandoffResponse {
    pub handoff_id: String,
    pub legacy: bool,
    pub manifest: Value,
    pub size_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_base64: Option<String>,
    pub receipt_recorded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_relative_path: Option<String>,
}

#[command]
pub(crate) async fn accept_handoff<R: Runtime>(
    _app: AppHandle<R>,
    webview: Webview<R>,
    state: State<'_, OsiPlugin<R>>,
    handoff_id: String,
    consumer: Option<String>,
    project: Option<String>,
    record_receipt: Option<bool>,
) -> PluginResult<AcceptHandoffResponse> {
    let caller_studio = webview_caller_studio(&webview)?;
    let effective_consumer = derive_caller_slug(caller_studio.as_deref(), consumer.as_deref())?;
    let base = state.vault().clone();
    let should_record = record_receipt.unwrap_or(true);

    blocking(move || {
        let (vault, _, _, _) = resolve_project_vault(&base, project.as_deref(), None)?;
        let AcceptedHandoff {
            manifest,
            payload,
            legacy,
        } = core_accept_handoff(&vault, &handoff_id, &effective_consumer)?;

        let receipt_relative_path = if should_record {
            let path = core_record_receipt(&vault, &handoff_id, &effective_consumer)?;
            canonical_vault_relative(&vault, &path)
        } else {
            None
        };

        let bytes_base64 = (payload.len() <= MAX_INLINE_HANDOFF_BYTES)
            .then(|| B64.encode(&payload));

        Ok(AcceptHandoffResponse {
            handoff_id,
            legacy,
            manifest,
            size_bytes: payload.len(),
            bytes_base64,
            receipt_recorded: receipt_relative_path.is_some(),
            receipt_relative_path,
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// 5. write_handoff
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteHandoffInput {
    pub from_app: Option<String>,
    pub to_app: String,
    pub payload_contract: String,
    pub mime_type: String,
    pub label: Option<String>,
    pub file_name: String,
    pub bytes_base64: String,
    pub source_sha256: String,
    pub raw_input_sha256s: Option<Vec<String>>,
    pub calibration: Option<Value>,
    pub style_contract: Option<Value>,
    pub project: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteHandoffResponse {
    pub envelope: HandoffEnvelope,
    pub relative_directory: String,
}

#[command]
pub(crate) async fn write_handoff<R: Runtime>(
    app: AppHandle<R>,
    webview: Webview<R>,
    state: State<'_, OsiPlugin<R>>,
    input: WriteHandoffInput,
) -> PluginResult<WriteHandoffResponse> {
    let caller_studio = webview_caller_studio(&webview)?;
    let from_app = derive_caller_slug(caller_studio.as_deref(), input.from_app.as_deref())?;
    let bytes = decode_b64(
        "bytesBase64",
        &input.bytes_base64,
        MAX_HANDOFF_BYTES as usize,
    )?;
    let base = state.vault().clone();

    let response = blocking(move || {
        let (vault, _, _, _) = resolve_project_vault(&base, input.project.as_deref(), None)?;
        let mut envelope = HandoffEnvelope::new(
            &from_app,
            &input.to_app,
            &input.payload_contract,
            &input.mime_type,
            &input.file_name,
            &input.source_sha256,
            &bytes,
        )?;
        if let Some(label) = input.label {
            envelope.label = label;
        }
        if let Some(raw_inputs) = input.raw_input_sha256s {
            envelope.provenance["rawInputSha256s"] = Value::Array(
                raw_inputs.into_iter().map(Value::String).collect(),
            );
        }
        envelope.calibration = input.calibration;
        envelope.style_contract = input.style_contract;

        core_publish_handoff(&vault, &envelope, &bytes)?;
        let relative_directory = format!("Handoff/{}", envelope.handoff_id);
        Ok(WriteHandoffResponse {
            envelope,
            relative_directory,
        })
    })
    .await?;

    let _ = app.emit(
        "osi:handoff-published",
        json!({
            "handoffId": response.envelope.handoff_id,
            "fromApp": response.envelope.from_app,
            "toApp": response.envelope.to_app,
            "payloadContract": response.envelope.payload_contract,
            "relativeDirectory": response.relative_directory,
        }),
    );

    Ok(response)
}

// ---------------------------------------------------------------------------------------------
// 6. validate_design
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateDesignResponse {
    pub valid: bool,
    pub experimental_unit: String,
    pub unit_vs_condition: UnitVsCondition,
    pub source: Source,
    pub sample_count: usize,
    pub biological_n: usize,
}

#[command]
pub(crate) async fn validate_design<R: Runtime>(
    _app: AppHandle<R>,
    _state: State<'_, OsiPlugin<R>>,
    design: Value,
    inferential: Option<bool>,
    condition: Option<String>,
) -> PluginResult<ValidateDesignResponse> {
    let parsed = core_validate_design(&design, inferential.unwrap_or(true))?;
    let biological_n = parsed.biological_n(condition.as_deref())?;
    Ok(ValidateDesignResponse {
        valid: true,
        experimental_unit: parsed.experimental_unit,
        unit_vs_condition: parsed.unit_vs_condition,
        source: parsed.source,
        sample_count: parsed.samples.len(),
        biological_n,
    })
}

// ---------------------------------------------------------------------------------------------
// 7. record_review
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordReviewResponse {
    pub artifact_id: String,
    pub decision: String,
    pub reviewer_app: String,
    pub recorded_at_iso: String,
    pub relative_path: String,
}

fn sanitize_notes(notes: &str) -> String {
    notes
        .chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(MAX_NOTES_CHARS)
        .collect()
}

#[command]
pub(crate) async fn record_review<R: Runtime>(
    _app: AppHandle<R>,
    webview: Webview<R>,
    state: State<'_, OsiPlugin<R>>,
    artifact_id: String,
    decision: String,
    reviewer_app: Option<String>,
    notes: Option<String>,
    metadata: Option<Value>,
    project: Option<String>,
) -> PluginResult<RecordReviewResponse> {
    let caller_studio = webview_caller_studio(&webview)?;
    let effective_reviewer =
        derive_caller_slug(caller_studio.as_deref(), reviewer_app.as_deref())?;
    if !matches!(
        decision.as_str(),
        "approved" | "rejected" | "needs_revision" | "flagged"
    ) {
        return Err(OsiError::invalid("Invalid review decision").into());
    }
    if let Some(meta) = &metadata {
        if !(meta.is_object() || meta.is_null()) {
            return Err(OsiError::invalid("Review metadata must be a JSON object").into());
        }
    }

    let base = state.vault().clone();
    blocking(move || {
        let (vault, _, _, _) = resolve_project_vault(&base, project.as_deref(), None)?;
        let recorded_at_iso = now_iso();
        let mut review_doc = json!({
            "schemaVersion": "review.v1",
            "artifactId": artifact_id,
            "decision": decision,
            "reviewerApp": effective_reviewer,
            "recordedAtIso": recorded_at_iso,
        });
        if let Some(text) = notes.as_deref() {
            review_doc["notes"] = Value::String(sanitize_notes(text));
        }
        if let Some(meta) = metadata.filter(|m| !m.is_null()) {
            review_doc["metadata"] = meta;
        }
        let written = vault.save_review(&artifact_id, &review_doc)?;
        let relative_path = canonical_vault_relative(&vault, &written)
            .ok_or_else(|| OsiError::new(ErrorCode::PathTraversal, "Review path unconfined"))?;
        Ok(RecordReviewResponse {
            artifact_id,
            decision,
            reviewer_app: effective_reviewer,
            recorded_at_iso,
            relative_path,
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// 8. get_privacy_tier
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyTierResponse {
    pub tier: PrivacyTier,
    pub strict_offline: bool,
    pub summary_only: bool,
    pub open_local_default: bool,
    pub clinical_escalated: bool,
    pub policy_loaded: bool,
}

#[command]
pub(crate) async fn get_privacy_tier<R: Runtime>(
    _app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
    path: Option<String>,
) -> PluginResult<PrivacyTierResponse> {
    let base_tier = state.privacy_tier();
    let sample_path = path.as_deref().map(Path::new);
    let effective = state.effective_privacy_shield(sample_path);
    Ok(PrivacyTierResponse {
        tier: effective.tier,
        strict_offline: effective.tier == PrivacyTier::StrictOffline,
        summary_only: effective.tier == PrivacyTier::SummaryOnly,
        open_local_default: effective.tier == PrivacyTier::OpenLocalDefault,
        clinical_escalated: effective.tier != base_tier,
        policy_loaded: state.policy_loaded(),
    })
}

// ---------------------------------------------------------------------------------------------
// 9. request_thumbnail_approval
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThumbnailApprovalRequest {
    pub vault_path: String,
    pub image_kind: String,
    pub level_zero: [u32; 2],
    pub downsample: f64,
    pub project: Option<String>,
    pub requested_by: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThumbnailApprovalPending {
    pub status: String,
    pub request_id: String,
    pub image_sha256: String,
    pub stripped_size_bytes: usize,
    pub approved: bool,
}

fn parse_image_kind(kind: &str) -> PluginResult<ImageKind> {
    match kind {
        "pyramid_level" => Ok(ImageKind::PyramidLevel),
        "label" => Ok(ImageKind::Label),
        "macro" => Ok(ImageKind::Macro),
        "overview" => Ok(ImageKind::Overview),
        "unclassified" => Ok(ImageKind::Unclassified),
        _ => Err(OsiError::invalid("Invalid image kind").into()),
    }
}

#[command]
pub(crate) async fn request_thumbnail_approval<R: Runtime>(
    app: AppHandle<R>,
    webview: Webview<R>,
    state: State<'_, OsiPlugin<R>>,
    request: ThumbnailApprovalRequest,
) -> PluginResult<ThumbnailApprovalPending> {
    let caller_studio = webview_caller_studio(&webview)?;
    let requested_by =
        derive_caller_slug(caller_studio.as_deref(), request.requested_by.as_deref())?;
    let kind = parse_image_kind(&request.image_kind)?;
    let geometry = Geometry {
        kind,
        level_zero: request.level_zero,
        downsample: request.downsample,
    };

    let base = state.vault().clone();
    let base_tier = state.privacy_tier();
    let scanner = state.preview_scanner();

    let pending = blocking(move || {
        let (vault, _, _, rel_opt) = resolve_project_vault(
            &base,
            request.project.as_deref(),
            Some(&request.vault_path),
        )?;
        let rel = rel_opt.unwrap_or(request.vault_path);
        let resolved = vault.resolve_existing(&rel)?;

        let shield = osi_core::privacy::PrivacyShield::effective(&[base_tier], Some(&resolved));
        if shield.tier == PrivacyTier::StrictOffline {
            return Err(OsiError::new(
                ErrorCode::StrictOfflineBlocked,
                "Strict offline policy blocks this operation",
            )
            .into());
        }

        let meta = fs::metadata(&resolved)?;
        if !meta.is_file() || meta.len() > MAX_PREVIEW_INPUT_BYTES {
            return Err(OsiError::new(
                ErrorCode::PrivacyDenied,
                "Privacy policy denied release",
            )
            .into());
        }
        let raw_png = fs::read(&resolved)?;
        let preview = shield.prepare_preview(&raw_png, geometry, |stripped| scanner(stripped))?;

        let image_sha256 = preview.image_sha256().to_owned();
        let stripped_bytes = preview.local_preview();
        let stripped_size_bytes = stripped_bytes.len();
        if sha256_hex(stripped_bytes) != image_sha256 {
            return Err(OsiError::new(
                ErrorCode::PrivacyDenied,
                "Preview integrity verification failed",
            )
            .into());
        }

        // Stage stripped preview inside hidden `.osi/pending-previews` (never readable via resolve_existing).
        let staging_dir = vault.root().join(".osi").join("pending-previews");
        fs::create_dir_all(&staging_dir)?;
        let request_id = format!("prv_{}", uuid_v7());
        let preview_path = staging_dir.join(format!("{image_sha256}.png"));
        let tmp_preview = staging_dir.join(format!(".{request_id}.png.tmp"));
        fs::write(&tmp_preview, stripped_bytes)?;
        fs::rename(&tmp_preview, &preview_path)?;

        let record_path = staging_dir.join(format!("{request_id}.json"));
        let tmp_record = staging_dir.join(format!(".{request_id}.json.tmp"));
        let record = json!({
            "requestId": request_id,
            "imageSha256": image_sha256,
            "requestedBy": requested_by,
            "vaultRelativePath": canonical_vault_relative(&vault, &resolved).unwrap_or(rel),
            "strippedSizeBytes": stripped_size_bytes,
            "createdAtIso": now_iso(),
            "status": "pending_human_approval",
        });
        fs::write(&tmp_record, canonical_json(&record)?.as_bytes())?;
        fs::rename(&tmp_record, &record_path)?;

        Ok(ThumbnailApprovalPending {
            status: "pending_human_approval".into(),
            request_id,
            image_sha256,
            stripped_size_bytes,
            approved: false,
        })
    })
    .await?;

    let _ = app.emit(
        "osi:thumbnail-approval-requested",
        json!({
            "requestId": pending.request_id,
            "imageSha256": pending.image_sha256,
            "status": pending.status,
        }),
    );

    Ok(pending)
}

// ---------------------------------------------------------------------------------------------
// 10. get_job_status
// ---------------------------------------------------------------------------------------------

#[cfg(not(target_os = "ios"))]
#[command]
pub(crate) async fn get_job_status<R: Runtime>(
    _app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
    job_id: String,
    project: Option<String>,
) -> PluginResult<JobStatusResponse> {
    let base = state.vault().clone();
    let supervisor = state.desktop().clone();
    blocking(move || {
        let (vault, _, _, _) = resolve_project_vault(&base, project.as_deref(), None)?;
        Ok(supervisor.get_job_status(&vault, &job_id)?)
    })
    .await
}

#[cfg(target_os = "ios")]
#[command]
pub(crate) async fn get_job_status<R: Runtime>(
    _app: AppHandle<R>,
    _state: State<'_, OsiPlugin<R>>,
    _job_id: String,
    _project: Option<String>,
) -> PluginResult<Value> {
    Err(PluginError::Unsupported(
        "get_job_status (desktop supervisor only)",
    ))
}

// ---------------------------------------------------------------------------------------------
// 11. list_projects
// ---------------------------------------------------------------------------------------------

const MAX_RUN_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LIST_PROJECTS: usize = 256;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectInfo {
    pub id: String,
    pub root: String,
    pub privacy_tier: PrivacyTier,
    pub has_recipe: bool,
    pub run_count: usize,
    pub ledger_entries: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectListResponse {
    pub vault_root: String,
    pub has_flat_v1: bool,
    pub projects: Vec<ProjectInfo>,
}

fn count_project_runs(project_root: &Path) -> usize {
    let mut count = 0usize;
    for dir in [
        project_root.join("Runs"),
        project_root.join("Handoff").join("Runs"),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(500) {
            if entry.file_type().is_ok_and(|ft| ft.is_dir() && !ft.is_symlink()) {
                let p = entry.path();
                if p.join("osi-run.json").is_file() || p.join("osi-refs.json").is_file() {
                    count += 1;
                }
            }
        }
    }
    count
}

fn summarize_project_dir(dir: &Path, id: String, host_tier: PrivacyTier) -> ProjectInfo {
    let policy_path = dir.join(".osi").join("privacy.yaml");
    let proj_tier = if policy_path.is_file() {
        PrivacyShield::from_policy(&policy_path).tier
    } else {
        PrivacyTier::SummaryOnly
    };
    let effective_tier = PrivacyShield::effective(&[host_tier, proj_tier], None).tier;
    let has_recipe = dir.join("osi.yaml").is_file();
    let run_count = count_project_runs(dir);
    let ledger_entries = Ledger::new(dir)
        .verify_chain()
        .map(|entries| entries.len())
        .unwrap_or(0);
    ProjectInfo {
        id,
        root: dir.to_string_lossy().into_owned(),
        privacy_tier: effective_tier,
        has_recipe,
        run_count,
        ledger_entries,
    }
}

#[command]
pub(crate) async fn list_projects<R: Runtime>(
    _app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
) -> PluginResult<ProjectListResponse> {
    let base = state.vault().clone();
    let host_tier = state.privacy_tier();
    blocking(move || {
        let root = base.root();
        let has_flat_v1 = STUDIO_FOLDERS
            .iter()
            .any(|(_, folder)| root.join(folder).is_dir());
        let mut projects = Vec::new();
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                if projects.len() >= MAX_LIST_PROJECTS {
                    break;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if !ft.is_dir() || ft.is_symlink() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let path = entry.path();
                if has_project_markers(&path) {
                    projects.push(summarize_project_dir(&path, name, host_tier));
                }
            }
        }
        projects.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(ProjectListResponse {
            vault_root: root.to_string_lossy().into_owned(),
            has_flat_v1,
            projects,
        })
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// 12. init_project (Hub-only)
// ---------------------------------------------------------------------------------------------

fn is_valid_project_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[command]
pub(crate) async fn init_project<R: Runtime>(
    _app: AppHandle<R>,
    webview: Webview<R>,
    state: State<'_, OsiPlugin<R>>,
    name: String,
    strict_offline: Option<bool>,
) -> PluginResult<ProjectInfo> {
    if webview_caller_studio(&webview)?.is_some() {
        return Err(OsiError::new(
            ErrorCode::PrivacyDenied,
            "Only the Hub can initialize Study Vault projects",
        )
        .into());
    }
    let clean = name.trim().to_owned();
    if !is_valid_project_id(&clean) {
        return Err(OsiError::invalid(
            "Project name must use 1-64 letters, digits, hyphens, or underscores",
        )
        .into());
    }
    let base = state.vault().clone();
    let host_tier = state.privacy_tier();
    blocking(move || {
        let project = base.init_project(&clean)?;
        let effective_strict =
            strict_offline.unwrap_or(false) || host_tier == PrivacyTier::StrictOffline;
        crate::write_vault_privacy_policy(project.root(), effective_strict)?;
        Ok(summarize_project_dir(project.root(), clean, host_tier))
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// 13. list_runs
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRunRecord {
    pub run_id: String,
    pub kind: String,
    pub app: String,
    pub tool: String,
    pub status: String,
    pub study_state: String,
    pub privacy_tier: PrivacyTier,
    pub created_at_iso: String,
    pub relative_path: String,
    pub payload: Value,
}

fn read_json_bounded_nofollow(path: &Path) -> Option<Value> {
    let bytes = osi_core::vault::read_regular_nofollow(path, MAX_RUN_FILE_BYTES)
        .ok()
        .flatten()?;
    serde_json::from_slice(&bytes).ok()
}

fn read_run_privacy_tier(dir: &Path, fallback: PrivacyTier) -> PrivacyTier {
    let policy_tier = read_json_bounded_nofollow(&dir.join("osi-run-policy.json"))
        .and_then(|v| v.get("privacyTier").cloned())
        .and_then(|v| serde_json::from_value::<PrivacyTier>(v).ok());
    match policy_tier {
        Some(t) => PrivacyShield::effective(&[fallback, t], None).tier,
        None => fallback,
    }
}

#[command]
pub(crate) async fn list_runs<R: Runtime>(
    _app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
    project: Option<String>,
    limit: Option<usize>,
) -> PluginResult<Vec<VaultRunRecord>> {
    let base = state.vault().clone();
    let base_tier = state.privacy_tier();
    let cap = limit.unwrap_or(100).clamp(1, 500);
    blocking(move || {
        let (vault, _, _, _) = resolve_project_vault(&base, project.as_deref(), None)?;
        let mut records = Vec::new();

        // 1. Canonical broker/studio runs under Runs/<runId>/osi-run.json
        let runs_dir = vault.root().join("Runs");
        if let Ok(entries) = fs::read_dir(&runs_dir) {
            for entry in entries.flatten() {
                if !entry
                    .file_type()
                    .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
                {
                    continue;
                }
                let dir = entry.path();
                let run_file = dir.join("osi-run.json");
                let Some(payload) = read_json_bounded_nofollow(&run_file) else {
                    continue;
                };
                let folder_name = entry.file_name().to_string_lossy().into_owned();
                let run_id = payload
                    .get("runId")
                    .and_then(Value::as_str)
                    .unwrap_or(&folder_name)
                    .to_owned();
                let app = payload
                    .get("app")
                    .and_then(Value::as_str)
                    .unwrap_or("osi")
                    .to_owned();
                let tool = payload
                    .get("tool")
                    .and_then(Value::as_str)
                    .unwrap_or("run")
                    .to_owned();
                let status = payload
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("ok")
                    .to_owned();
                let study_state = payload
                    .get("studyState")
                    .and_then(Value::as_str)
                    .unwrap_or("EXPLORATORY")
                    .to_owned();
                let created_at_iso = payload
                    .get("timestampIso")
                    .or_else(|| payload.get("createdAtIso"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let privacy_tier = read_run_privacy_tier(&dir, base_tier);
                let relative_path =
                    canonical_vault_relative(&vault, &run_file).unwrap_or_default();
                records.push(VaultRunRecord {
                    run_id,
                    kind: "osi-run".into(),
                    app,
                    tool,
                    status,
                    study_state,
                    privacy_tier,
                    created_at_iso,
                    relative_path,
                    payload,
                });
            }
        }

        // 2. Batch import runs under Handoff/Runs/<runId>/osi-refs.json
        let handoff_runs_dir = vault.root().join("Handoff").join("Runs");
        if let Ok(entries) = fs::read_dir(&handoff_runs_dir) {
            for entry in entries.flatten() {
                if !entry
                    .file_type()
                    .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
                {
                    continue;
                }
                let dir = entry.path();
                let refs_file = dir.join("osi-refs.json");
                let Some(payload) = read_json_bounded_nofollow(&refs_file) else {
                    continue;
                };
                let folder_name = entry.file_name().to_string_lossy().into_owned();
                let run_id = payload
                    .get("runId")
                    .and_then(Value::as_str)
                    .unwrap_or(&folder_name)
                    .to_owned();
                let app = payload
                    .get("targetStudio")
                    .or_else(|| payload.get("studio"))
                    .and_then(Value::as_str)
                    .unwrap_or("osi")
                    .to_owned();
                let created_at_iso = payload
                    .get("createdAtIso")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let relative_path =
                    canonical_vault_relative(&vault, &refs_file).unwrap_or_default();
                records.push(VaultRunRecord {
                    run_id,
                    kind: "osi-refs".into(),
                    app,
                    tool: "batch_import".into(),
                    status: "ok".into(),
                    study_state: "EXPLORATORY".into(),
                    privacy_tier: base_tier,
                    created_at_iso,
                    relative_path,
                    payload,
                });
            }
        }

        records.sort_by(|a, b| {
            b.created_at_iso
                .cmp(&a.created_at_iso)
                .then_with(|| b.run_id.cmp(&a.run_id))
        });
        records.truncate(cap);
        Ok(records)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// 14. read_ledger_entries
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEntriesResponse {
    pub vault_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub verified: bool,
    pub total_entries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    pub summary: MethodsSummary,
    pub entries: Vec<LedgerEntry>,
}

#[command]
pub(crate) async fn read_ledger_entries<R: Runtime>(
    _app: AppHandle<R>,
    state: State<'_, OsiPlugin<R>>,
    project: Option<String>,
    limit: Option<usize>,
) -> PluginResult<LedgerEntriesResponse> {
    let base = state.vault().clone();
    let cap = limit.unwrap_or(200).clamp(1, 1000);
    blocking(move || {
        let (vault, _, resolved_project, _) =
            resolve_project_vault(&base, project.as_deref(), None)?;
        let ledger = Ledger::new(vault.root());
        match ledger.verify_chain() {
            Ok(all) => {
                let total_entries = all.len();
                let head_hash = all.last().map(|e| e.entry_hash.clone());
                let mut summary = MethodsSummary {
                    attempts: total_entries,
                    ..Default::default()
                };
                for e in &all {
                    match e.attempt.status {
                        AttemptStatus::Ok => summary.executed_analyses += 1,
                        AttemptStatus::Flagged => {
                            summary.executed_analyses += 1;
                            summary.flagged += 1;
                        }
                        AttemptStatus::Refused => summary.refused += 1,
                        AttemptStatus::Error => summary.errors += 1,
                    }
                }
                let mut entries: Vec<LedgerEntry> = all.into_iter().rev().take(cap).collect();
                entries.shrink_to_fit();
                Ok(LedgerEntriesResponse {
                    vault_root: vault.root().to_string_lossy().into_owned(),
                    project: resolved_project,
                    verified: true,
                    total_entries,
                    head_hash,
                    summary,
                    entries,
                })
            }
            Err(_) => Ok(LedgerEntriesResponse {
                vault_root: vault.root().to_string_lossy().into_owned(),
                project: resolved_project,
                verified: false,
                total_entries: 0,
                head_hash: None,
                summary: MethodsSummary::default(),
                entries: Vec::new(),
            }),
        }
    })
    .await
}
