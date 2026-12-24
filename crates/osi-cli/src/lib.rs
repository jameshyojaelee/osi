//! CLI, 8-tool Meta-MCP server, unified agent installer, and WF5 app-factory scaffolder
//! for OpenScienceInfra (`openscienceinfra`).

pub mod cli;
pub mod connect;
pub mod contact_sheet;
pub mod mcp_apps;
pub mod mcp_server;
pub mod scaffold;

use osi_core::privacy::PrivacyTier;
use osi_core::schema_gate::closed_schema;
use osi_core::{ErrorCode, OsiError, Result};
use osi_supervisor::{PackCatalog, PreflightStatus};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Parse privacy tier string (`summary_only` | `strict_offline` | `open_local_default`).
pub fn parse_privacy_tier(raw: &str) -> Result<PrivacyTier> {
    match raw.trim() {
        "summary_only" => Ok(PrivacyTier::SummaryOnly),
        "strict_offline" => Ok(PrivacyTier::StrictOffline),
        "open_local_default" => Ok(PrivacyTier::OpenLocalDefault),
        _ => Err(OsiError::new(
            ErrorCode::PrivacyDenied,
            "Unknown privacy tier; expected summary_only, strict_offline, or open_local_default",
        )),
    }
}

/// Expand a leading `~/` using `HOME` / `USERPROFILE` when a client passes an unexpanded path.
pub fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("~/").or_else(|| (s == "~").then_some("")) {
        let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        if let Some(home) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            let base = PathBuf::from(home);
            return if rest.is_empty() { base } else { base.join(rest) };
        }
    }
    path.to_path_buf()
}

/// Resolve the Vault root path from explicit CLI flag, `OSI_VAULT_ROOT`, or `~/OSI-Vault`.
pub fn resolve_vault_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return expand_tilde(p);
    }
    expand_tilde(&osi_core::vault::default_vault_root())
}

/// Resolve the OSI home directory (`~/.osi` or `$OSI_HOME`) without creating it on disk.
pub fn resolve_osi_home(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(expand_tilde(p));
    }
    osi_supervisor::default_osi_home().ok()
}

/// Read-only lookup of an actively installed app version under `<osi_home>/apps/<slug>/`.
/// Never creates directories on disk.
pub fn active_installed_app_dir(osi_home: &Path, slug: &str) -> Option<PathBuf> {
    if slug.is_empty() || slug.contains(['/', '\\']) || slug.starts_with('.') {
        return None;
    }
    let app_dir = osi_home.join("apps").join(slug);
    let ptr_path = app_dir.join("current.json");
    let meta = fs::symlink_metadata(&ptr_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let ptr: Value = serde_json::from_slice(&fs::read(&ptr_path).ok()?).ok()?;
    let active = ptr.get("activeVersion").and_then(Value::as_str)?;
    if active.is_empty() || active.contains(['/', '\\']) || active.starts_with('.') {
        return None;
    }
    let ver_dir = app_dir.join(active);
    if ver_dir.join("osi-app.json").is_file() {
        Some(ver_dir)
    } else {
        None
    }
}

/// Resolve default privacy tier from explicit CLI flag, `OSI_PRIVACY_TIER`, or `summary_only`.
pub fn resolve_privacy_tier(explicit: Option<&str>) -> Result<PrivacyTier> {
    if let Some(raw) = explicit {
        return parse_privacy_tier(raw);
    }
    if let Ok(env_val) = std::env::var("OSI_PRIVACY_TIER") {
        if !env_val.trim().is_empty() {
            return parse_privacy_tier(&env_val);
        }
    }
    Ok(PrivacyTier::SummaryOnly)
}

/// Locate the OpenScienceInfra workspace or installed packs root containing `packs/`.
pub fn resolve_repo_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        if has_packs_dir(p) {
            return p.to_path_buf();
        }
    }
    if let Ok(env_root) = std::env::var("OSI_REPO_ROOT") {
        let p = PathBuf::from(env_root);
        if has_packs_dir(&p) {
            return p;
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(found) = walk_up_for_repo(&cwd) {
            return found;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if let Some(found) = walk_up_for_repo(parent) {
                return found;
            }
        }
    }
    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        let manifest_path = Path::new(manifest_dir);
        if let Some(repo) = manifest_path.parent().and_then(Path::parent) {
            if has_packs_dir(repo) {
                return repo.to_path_buf();
            }
        }
    }
    if let Ok(osi_home) = osi_supervisor::default_osi_home() {
        if osi_home.join("packs").is_dir() {
            return osi_home;
        }
    }
    explicit
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn has_packs_dir(dir: &Path) -> bool {
    dir.join("packs").is_dir()
}

fn walk_up_for_repo(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    for _ in 0..10 {
        let dir = cur?;
        if dir.join("packs").is_dir() && dir.join("schemas").is_dir() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    let mut cur = Some(start);
    for _ in 0..10 {
        let dir = cur?;
        if dir.join("packs").is_dir() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

/// Parse inline JSON or `@<file>` JSON argument payload.
pub fn load_args_value(raw: Option<&str>) -> Result<Value> {
    let Some(text) = raw else {
        return Ok(json!({}));
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    if let Some(path_str) = trimmed.strip_prefix('@') {
        let p = Path::new(path_str);
        match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Symlinks are not allowed for --args @file",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(OsiError::new(ErrorCode::NotFound, "Args file not found"));
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let bytes = fs::read(p)?;
        return serde_json::from_slice(&bytes).map_err(Into::into);
    }
    serde_json::from_str(trimmed).map_err(Into::into)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeCheck {
    pub tool: String,
    pub available: bool,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackVerifyItem {
    pub app: String,
    pub version: String,
    pub tier: String,
    pub schema_valid: bool,
    pub allowlist_only: bool,
    pub capabilities_count: usize,
    pub skill_digest_present: bool,
    pub binary_status: PreflightStatus,
    pub binary_code: Option<String>,
    pub resolved_binary: Option<String>,
    pub build_command: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyReport {
    pub ok: bool,
    pub packs_checked: usize,
    pub not_built_count: usize,
    pub packs: Vec<PackVerifyItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub ok: bool,
    pub vault_root: String,
    pub vault_exists: bool,
    pub vault_is_desktop_safe: bool,
    pub repo_root: String,
    pub runtimes: Vec<RuntimeCheck>,
    pub packs: Vec<PackVerifyItem>,
    pub clients: Vec<connect::ClientStatus>,
}

fn probe_command(cmd: &str, args: &[&str]) -> RuntimeCheck {
    match Command::new(cmd).args(args).output() {
        Ok(out) if out.status.success() => {
            let txt = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let ver = if txt.is_empty() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                (!err.is_empty()).then_some(err)
            } else {
                Some(txt)
            };
            RuntimeCheck {
                tool: cmd.to_owned(),
                available: true,
                version: ver,
            }
        }
        _ => RuntimeCheck {
            tool: cmd.to_owned(),
            available: false,
            version: None,
        },
    }
}

/// Verify either a single pack directory or all packs under `<repo_root>/packs/` (and active
/// bundles under `osi_home/apps/`). Distinguishes schema/allowlist contract validity from unbuilt
/// external Rust binaries (`NOT_BUILT` / `BUILD_REQUIRED`).
pub fn verify_packs(repo_root: &Path, single_pack: Option<&Path>) -> Result<VerifyReport> {
    let osi_home = resolve_osi_home(None);
    verify_packs_with_osi_home(repo_root, single_pack, osi_home.as_deref())
}

/// Like [`verify_packs`], with an explicit optional `osi_home` for hermetic testing.
pub fn verify_packs_with_osi_home(
    repo_root: &Path,
    single_pack: Option<&Path>,
    osi_home: Option<&Path>,
) -> Result<VerifyReport> {
    let mut pack_dirs = Vec::new();
    if let Some(p) = single_pack {
        if !p.is_dir() {
            return Err(OsiError::new(ErrorCode::NotFound, "Pack directory not found"));
        }
        pack_dirs.push(p.to_path_buf());
    } else {
        let packs_dir = repo_root.join("packs");
        if packs_dir.is_dir() {
            let mut dirs: Vec<PathBuf> = fs::read_dir(&packs_dir)?
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| p.is_dir() && p.join("osi-app.json").is_file())
                .collect();
            dirs.sort();
            pack_dirs.extend(dirs);
        }
        if let Some(home) = osi_home {
            let apps_dir = home.join("apps");
            if apps_dir.is_dir() {
                if let Ok(entries) = fs::read_dir(&apps_dir) {
                    let mut app_dirs: Vec<PathBuf> = entries
                        .filter_map(|e| e.ok().map(|d| d.path()))
                        .filter(|p| p.is_dir())
                        .collect();
                    app_dirs.sort();
                    for app_dir in app_dirs {
                        if let Some(slug) = app_dir.file_name().and_then(|s| s.to_str()) {
                            if let Some(ver_dir) = active_installed_app_dir(home, slug) {
                                pack_dirs.push(ver_dir);
                            }
                        }
                    }
                }
            }
        }
    }

    let catalog = PackCatalog::load_with_osi_home(repo_root, osi_home)?;
    let mut items = Vec::new();
    let mut all_valid = !pack_dirs.is_empty();
    let mut not_built_count = 0usize;

    for dir in pack_dirs {
        let mut errors = Vec::new();
        let manifest_path = dir.join("osi-app.json");
        let schemas_path = dir.join("schemas.json");

        let loaded = osi_supervisor::LoadedPack::load_from_dir(&dir);
        let (app_id, version, tier, caps_count, allowlist_only, skill_present, preflight) =
            match loaded {
                Ok(pack) => {
                    for cap in &pack.manifest.capabilities {
                        if let Err(e) = closed_schema(&cap.input_schema) {
                            errors.push(format!("capability {}: {}", cap.tool, e.message));
                        }
                    }
                    if !schemas_path.is_file() {
                        errors.push("missing schemas.json".into());
                    } else if pack.schemas_doc.get("allowlistOnly") != Some(&Value::Bool(true)) {
                        errors.push("schemas.json must declare allowlistOnly: true".into());
                    }
                    let pre = catalog.preflight_pack(&pack);
                    (
                        pack.manifest.id.clone(),
                        pack.manifest.version.clone(),
                        pack.manifest.tier.clone(),
                        pack.capabilities_by_tool.len(),
                        pack.allowlist_only,
                        pack.skill_digest.is_some(),
                        pre,
                    )
                }
                Err(e) => {
                    errors.push(format!("manifest/schema load failed: {}", e.message));
                    let fallback_name = dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("unknown")
                        .to_owned();
                    let pre = osi_supervisor::PreflightReport {
                        app: fallback_name.clone(),
                        status: PreflightStatus::NotBuilt,
                        code: Some(ErrorCode::NotBuilt),
                        checked_paths: vec![],
                        build_command: None,
                        resolved_binary: None,
                    };
                    (fallback_name, "0.0.0".into(), "?".into(), 0, false, false, pre)
                }
            };

        if !manifest_path.is_file() {
            errors.push("missing osi-app.json".into());
        }
        let schema_valid = errors.is_empty();
        if !schema_valid {
            all_valid = false;
        }
        let binary_code = if preflight.status == PreflightStatus::NotBuilt {
            not_built_count += 1;
            Some("BUILD_REQUIRED".to_owned())
        } else {
            None
        };

        items.push(PackVerifyItem {
            app: app_id,
            version,
            tier,
            schema_valid,
            allowlist_only,
            capabilities_count: caps_count,
            skill_digest_present: skill_present,
            binary_status: preflight.status,
            binary_code,
            resolved_binary: preflight.resolved_binary,
            build_command: preflight.build_command,
            errors,
        });
    }

    Ok(VerifyReport {
        ok: all_valid,
        packs_checked: items.len(),
        not_built_count,
        packs: items,
    })
}

/// Collect system, Vault, pack preflight, and AI client status for `openscienceinfra doctor`.
pub fn doctor_report(vault_root: &Path, repo_root: &Path) -> Result<DoctorReport> {
    let osi_home = resolve_osi_home(None);
    doctor_report_with_options(vault_root, repo_root, osi_home.as_deref(), None)
}

/// Like [`doctor_report`], allowing explicit `osi_home` and `home_override` for hermetic testing.
pub fn doctor_report_with_options(
    vault_root: &Path,
    repo_root: &Path,
    osi_home: Option<&Path>,
    home_override: Option<&Path>,
) -> Result<DoctorReport> {
    let runtimes = vec![
        probe_command("cargo", &["--version"]),
        probe_command("rustc", &["--version"]),
        probe_command("node", &["--version"]),
        probe_command("python3", &["--version"]),
        probe_command("uv", &["--version"]),
    ];

    let vault_str = vault_root.to_string_lossy().into_owned();
    #[cfg(not(target_os = "ios"))]
    let vault_is_desktop_safe =
        !vault_str.contains("/Documents/OSI-Vault") && !vault_str.ends_with("/Documents");
    #[cfg(target_os = "ios")]
    let vault_is_desktop_safe = true;

    let verify = verify_packs_with_osi_home(repo_root, None, osi_home)?;
    let clients = connect::inspect_all_clients_with_home(vault_root, repo_root, home_override);
    let ok = verify.ok && vault_is_desktop_safe && runtimes.iter().any(|r| r.tool == "node" && r.available);

    Ok(DoctorReport {
        ok,
        vault_root: vault_str,
        vault_exists: vault_root.exists(),
        vault_is_desktop_safe,
        repo_root: repo_root.to_string_lossy().into_owned(),
        runtimes,
        packs: verify.packs,
        clients,
    })
}
