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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSecurityDiagnostics {
    pub vault_is_symlink: bool,
    pub vault_permissions_octal: Option<String>,
    pub vault_permissions_secure: bool,
    pub osi_state_permissions_secure: bool,
    pub osi_home_permissions_secure: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackDigestDiagnostic {
    pub app: String,
    pub version: String,
    pub source: String,
    pub manifest_sha256: Option<String>,
    pub schemas_sha256: Option<String>,
    pub skill_digest_sha256: Option<String>,
    pub status: String,
    pub healthy: bool,
    pub issues: Vec<String>,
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
    pub pack_digests: Vec<PackDigestDiagnostic>,
    pub workspace_security: WorkspaceSecurityDiagnostics,
    pub clients: Vec<connect::ClientStatus>,
    pub issues: Vec<String>,
}

fn probe_command(cmd: &str, args: &[&str]) -> RuntimeCheck {
    let mut command = Command::new(cmd);
    command.args(args);
    for dangerous in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "NODE_PATH",
        "RUBYOPT",
        "PERL5OPT",
        "JAVA_TOOL_OPTIONS",
    ] {
        command.env_remove(dangerous);
    }
    match command.output() {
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
    let pack_digests = inspect_pack_digests(repo_root, osi_home);
    let workspace_security = inspect_workspace_security(vault_root, osi_home);
    let clients = connect::inspect_all_clients_with_home(vault_root, repo_root, home_override);

    let mut issues = Vec::new();
    if !vault_is_desktop_safe {
        issues.push(format!(
            "UNSAFE_DESKTOP_VAULT_PATH: '{}' resides inside ~/Documents; move Vault to ~/OSI-Vault",
            vault_str
        ));
    }
    issues.extend(workspace_security.issues.iter().cloned());
    for client in &clients {
        issues.extend(client.issues.iter().cloned());
    }
    for digest in &pack_digests {
        issues.extend(digest.issues.iter().cloned());
    }

    let ok = verify.ok
        && vault_is_desktop_safe
        && runtimes.iter().any(|r| r.tool == "node" && r.available)
        && issues.is_empty();

    Ok(DoctorReport {
        ok,
        vault_root: vault_str,
        vault_exists: vault_root.exists(),
        vault_is_desktop_safe,
        repo_root: repo_root.to_string_lossy().into_owned(),
        runtimes,
        packs: verify.packs,
        pack_digests,
        workspace_security,
        clients,
        issues,
    })
}

fn path_mode_octal(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .map(|m| format!("{:04o}", m.permissions().mode() & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn is_owner_only_unix(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink() && (m.permissions().mode() & 0o077) == 0)
    }
    #[cfg(not(unix))]
    {
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink())
    }
}

fn is_not_world_writable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink() && (m.permissions().mode() & 0o002) == 0)
    }
    #[cfg(not(unix))]
    {
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink())
    }
}

fn inspect_workspace_security(
    vault_root: &Path,
    osi_home: Option<&Path>,
) -> WorkspaceSecurityDiagnostics {
    let mut issues = Vec::new();
    let vault_meta = fs::symlink_metadata(vault_root).ok();
    let vault_is_symlink = vault_meta.as_ref().is_some_and(|m| m.file_type().is_symlink())
        || connect::reject_symlinks_in_path(vault_root).is_err();
    let vault_permissions_octal = path_mode_octal(vault_root);

    let mut vault_permissions_secure = true;
    if vault_is_symlink {
        vault_permissions_secure = false;
        issues.push(format!(
            "SYMLINK_VAULT_ROOT: vault path '{}' or an ancestor is a symlink",
            vault_root.display()
        ));
    } else if vault_meta.is_some() && !is_not_world_writable(vault_root) {
        vault_permissions_secure = false;
        issues.push(format!(
            "INSECURE_VAULT_PERMISSIONS: vault root '{}' is world-writable ({})",
            vault_root.display(),
            vault_permissions_octal.as_deref().unwrap_or("unknown")
        ));
    }

    let mut osi_state_permissions_secure = true;
    if !vault_is_symlink {
        let osi_dir = vault_root.join(".osi");
        if let Ok(meta) = fs::symlink_metadata(&osi_dir) {
            if meta.file_type().is_symlink() {
                osi_state_permissions_secure = false;
                issues.push(format!(
                    "SYMLINK_OSI_STATE: '{}' is a symlink",
                    osi_dir.display()
                ));
            } else {
                if !is_owner_only_unix(&osi_dir) {
                    osi_state_permissions_secure = false;
                    issues.push(format!(
                        "INSECURE_OSI_STATE_PERMISSIONS: '{}' has mode {} (expected 0700)",
                        osi_dir.display(),
                        path_mode_octal(&osi_dir).as_deref().unwrap_or("unknown")
                    ));
                }
                let db_path = osi_dir.join("jobs.sqlite");
                if let Ok(db_meta) = fs::symlink_metadata(&db_path) {
                    if db_meta.file_type().is_symlink() {
                        osi_state_permissions_secure = false;
                        issues.push(format!(
                            "SYMLINK_OSI_STATE: '{}' is a symlink",
                            db_path.display()
                        ));
                    } else if !is_owner_only_unix(&db_path) {
                        osi_state_permissions_secure = false;
                        issues.push(format!(
                            "INSECURE_OSI_STATE_PERMISSIONS: '{}' has mode {} (expected 0600)",
                            db_path.display(),
                            path_mode_octal(&db_path).as_deref().unwrap_or("unknown")
                        ));
                    }
                }
                let job_meta_dir = osi_dir.join("job_meta");
                if let Ok(jm_meta) = fs::symlink_metadata(&job_meta_dir) {
                    if jm_meta.file_type().is_symlink() {
                        osi_state_permissions_secure = false;
                        issues.push(format!(
                            "SYMLINK_OSI_STATE: '{}' is a symlink",
                            job_meta_dir.display()
                        ));
                    } else if jm_meta.is_dir() {
                        if let Ok(entries) = fs::read_dir(&job_meta_dir) {
                            for entry in entries.flatten() {
                                let p = entry.path();
                                if let Ok(em) = fs::symlink_metadata(&p) {
                                    if em.file_type().is_symlink() || !is_owner_only_unix(&p) {
                                        osi_state_permissions_secure = false;
                                        issues.push(format!(
                                            "INSECURE_JOB_SIDECAR_PERMISSIONS: '{}' must be a regular 0600 file",
                                            p.display()
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut osi_home_permissions_secure = true;
    if let Some(home) = osi_home {
        if let Ok(hm) = fs::symlink_metadata(home) {
            if hm.file_type().is_symlink() || connect::reject_symlinks_in_path(home).is_err() {
                osi_home_permissions_secure = false;
                issues.push(format!(
                    "SYMLINK_OSI_HOME: '{}' or an ancestor is a symlink",
                    home.display()
                ));
            } else {
                if !is_not_world_writable(home) {
                    osi_home_permissions_secure = false;
                    issues.push(format!(
                        "INSECURE_OSI_HOME_PERMISSIONS: '{}' is world-writable",
                        home.display()
                    ));
                }
                for sensitive in ["trusted_keys.json", "registry.state.json"] {
                    let sp = home.join(sensitive);
                    if let Ok(sm) = fs::symlink_metadata(&sp) {
                        if sm.file_type().is_symlink() {
                            osi_home_permissions_secure = false;
                            issues.push(format!(
                                "SYMLINK_OSI_HOME_FILE: '{}' is a symlink",
                                sp.display()
                            ));
                        } else if !is_owner_only_unix(&sp) {
                            osi_home_permissions_secure = false;
                            issues.push(format!(
                                "INSECURE_OSI_HOME_FILE_PERMISSIONS: '{}' has mode {} (expected 0600)",
                                sp.display(),
                                path_mode_octal(&sp).as_deref().unwrap_or("unknown")
                            ));
                        }
                    }
                }
            }
        }
    }

    WorkspaceSecurityDiagnostics {
        vault_is_symlink,
        vault_permissions_octal,
        vault_permissions_secure,
        osi_state_permissions_secure,
        osi_home_permissions_secure,
        issues,
    }
}

fn inspect_pack_digests(repo_root: &Path, osi_home: Option<&Path>) -> Vec<PackDigestDiagnostic> {
    use osi_core::canonical::sha256_hex;
    use std::collections::BTreeSet;

    let mut targets: Vec<(PathBuf, &'static str)> = Vec::new();
    let packs_dir = repo_root.join("packs");
    if packs_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&packs_dir) {
            let mut dirs: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| {
                    fs::symlink_metadata(p).ok().is_some_and(|m| m.is_dir())
                        && fs::symlink_metadata(p.join("osi-app.json")).is_ok()
                })
                .collect();
            dirs.sort();
            for d in dirs {
                targets.push((d, "workspace"));
            }
        }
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
                            targets.push((ver_dir, "installed"));
                        }
                    }
                }
            }
        }
    }

    let registry_doc: Option<Value> = osi_home.and_then(|home| {
        let reg_path = home.join("registry.v2.json");
        let meta = fs::symlink_metadata(&reg_path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        serde_json::from_slice(&fs::read(&reg_path).ok()?).ok()
    });

    let mut diagnostics = Vec::with_capacity(targets.len());
    for (dir, source) in targets {
        let mut issues = Vec::new();
        let manifest_path = dir.join("osi-app.json");
        let schemas_path = dir.join("schemas.json");
        let bundle_path = dir.join("bundle.bin");

        let manifest_is_symlink = fs::symlink_metadata(&manifest_path)
            .ok()
            .is_some_and(|m| m.file_type().is_symlink());
        let schemas_is_symlink = fs::symlink_metadata(&schemas_path)
            .ok()
            .is_some_and(|m| m.file_type().is_symlink());
        let bundle_meta = fs::symlink_metadata(&bundle_path).ok();
        let bundle_is_symlink = bundle_meta
            .as_ref()
            .is_some_and(|m| m.file_type().is_symlink());

        let manifest_bytes = if manifest_is_symlink {
            None
        } else {
            fs::read(&manifest_path).ok()
        };
        let manifest_sha256 = manifest_bytes.as_ref().map(sha256_hex);
        let schemas_bytes = if schemas_is_symlink {
            None
        } else {
            fs::read(&schemas_path).ok()
        };
        let schemas_sha256 = schemas_bytes.as_ref().map(sha256_hex);

        let manifest_parsed = manifest_bytes
            .as_deref()
            .and_then(|b| osi_core::manifest::parse_manifest(b).ok());

        let (app_id, app_ver) = match &manifest_parsed {
            Some(m) => (m.id.clone(), m.version.clone()),
            None => (
                dir.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown")
                    .to_owned(),
                "0.0.0".to_owned(),
            ),
        };

        for (label, is_sym) in [
            ("osi-app.json", manifest_is_symlink),
            ("schemas.json", schemas_is_symlink),
            ("bundle.bin", bundle_is_symlink),
        ] {
            if is_sym {
                issues.push(format!(
                    "SYMLINK_PACK_FILE: pack '{}' file '{}' is a symlink",
                    app_id, label
                ));
            }
        }

        let mut skill_digest_sha256 = None;
        if let Some(ref manifest) = manifest_parsed {
            let declared_tools: BTreeSet<&str> =
                manifest.capabilities.iter().map(|c| c.tool.as_str()).collect();

            if let Some(ref sb) = schemas_bytes {
                if let Ok(sc_doc) = serde_json::from_slice::<Value>(sb) {
                    if let Some(sc_caps) = sc_doc.get("capabilities").and_then(Value::as_object) {
                        let schema_tools: BTreeSet<&str> =
                            sc_caps.keys().map(String::as_str).collect();
                        if schema_tools != declared_tools {
                            issues.push(format!(
                                "STALE_SCHEMAS_DIGEST: pack '{}' schemas.json capabilities differ from osi-app.json",
                                app_id
                            ));
                        }
                    }
                }
            }

            let skill_path = manifest
                .skill_path
                .as_deref()
                .and_then(|rel| {
                    let candidate = repo_root.join(rel);
                    fs::symlink_metadata(&candidate).is_ok().then_some(candidate)
                })
                .unwrap_or_else(|| dir.join("SKILL.digest.json"));

            if let Ok(sm) = fs::symlink_metadata(&skill_path) {
                if sm.file_type().is_symlink() {
                    issues.push(format!(
                        "SYMLINK_PACK_FILE: pack '{}' SKILL.digest.json is a symlink",
                        app_id
                    ));
                } else if sm.is_file() {
                    if let Ok(sd_bytes) = fs::read(&skill_path) {
                        skill_digest_sha256 = Some(sha256_hex(&sd_bytes));
                        match serde_json::from_slice::<Value>(&sd_bytes) {
                            Ok(sd_doc) => {
                                if let Some(sd_app) = sd_doc.get("appId").and_then(Value::as_str) {
                                    if sd_app != manifest.id {
                                        issues.push(format!(
                                            "STALE_SKILL_DIGEST: pack '{}' SKILL.digest.json appId '{}' != '{}'",
                                            app_id, sd_app, manifest.id
                                        ));
                                    }
                                }
                                if let Some(sd_ver) = sd_doc.get("version").and_then(Value::as_str)
                                {
                                    if sd_ver != manifest.version {
                                        issues.push(format!(
                                            "STALE_SKILL_DIGEST: pack '{}' SKILL.digest.json version '{}' != osi-app.json version '{}'",
                                            app_id, sd_ver, manifest.version
                                        ));
                                    }
                                }
                                if let Some(workflows) =
                                    sd_doc.get("workflows").and_then(Value::as_array)
                                {
                                    for wf in workflows {
                                        let wf_id = wf
                                            .get("id")
                                            .and_then(Value::as_str)
                                            .unwrap_or("workflow");
                                        if let Some(tools) =
                                            wf.get("tools").and_then(Value::as_array)
                                        {
                                            for t in tools.iter().filter_map(Value::as_str) {
                                                if !declared_tools.contains(t) {
                                                    issues.push(format!(
                                                        "STALE_SKILL_DIGEST_TOOL: pack '{}' workflow '{}' references unknown tool '{}'",
                                                        app_id, wf_id, t
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                issues.push(format!(
                                    "CORRUPT_SKILL_DIGEST: pack '{}' SKILL.digest.json is not valid JSON",
                                    app_id
                                ));
                            }
                        }
                    }
                }
            } else if source == "workspace" || manifest.skill_path.is_some() {
                issues.push(format!(
                    "MISSING_SKILL_DIGEST: pack '{}' is missing SKILL.digest.json",
                    app_id
                ));
            }
        }

        let receipt_path = dir.join("install.receipt.json");
        if let Ok(rm) = fs::symlink_metadata(&receipt_path) {
            if rm.file_type().is_symlink() {
                issues.push(format!(
                    "SYMLINK_PACK_FILE: pack '{}' install.receipt.json is a symlink",
                    app_id
                ));
            } else if rm.is_file() {
                if let Ok(rb) = fs::read(&receipt_path) {
                    if let Ok(receipt) = serde_json::from_slice::<Value>(&rb) {
                        if receipt.get("manifestSha256").and_then(Value::as_str)
                            != manifest_sha256.as_deref()
                        {
                            issues.push(format!(
                                "STALE_RECEIPT_DIGEST: installed pack '{}' osi-app.json SHA-256 drifted from install.receipt.json",
                                app_id
                            ));
                        }
                        if receipt.get("toolManifestSha256").and_then(Value::as_str)
                            != schemas_sha256.as_deref()
                        {
                            issues.push(format!(
                                "STALE_RECEIPT_DIGEST: installed pack '{}' schemas.json SHA-256 drifted from install.receipt.json",
                                app_id
                            ));
                        }
                        if !bundle_is_symlink
                            && bundle_meta.as_ref().is_some_and(|m| m.is_file())
                        {
                            if let Ok(bb) = fs::read(&bundle_path) {
                                let actual_bsha = sha256_hex(&bb);
                                if receipt.get("bundleSha256").and_then(Value::as_str)
                                    != Some(actual_bsha.as_str())
                                {
                                    issues.push(format!(
                                        "STALE_RECEIPT_DIGEST: installed pack '{}' bundle.bin SHA-256 drifted from install.receipt.json",
                                        app_id
                                    ));
                                }
                            }
                        }
                    } else {
                        issues.push(format!(
                            "CORRUPT_RECEIPT_DIGEST: installed pack '{}' install.receipt.json is invalid JSON",
                            app_id
                        ));
                    }
                }
            }
        }

        if source == "installed" {
            if let Some(apps) = registry_doc.as_ref().and_then(|d| d.get("apps")).and_then(Value::as_array) {
                if let Some(reg_entry) = apps
                    .iter()
                    .find(|a| a["id"] == app_id && a["version"] == app_ver)
                {
                    if reg_entry.get("revoked").and_then(Value::as_bool) == Some(true) {
                        issues.push(format!(
                            "REVOKED_PACK_VERSION: installed pack '{}@{}' is revoked in registry.v2.json",
                            app_id, app_ver
                        ));
                    }
                    if reg_entry.get("manifestSha256").and_then(Value::as_str)
                        != manifest_sha256.as_deref()
                        || reg_entry.get("toolManifestSha256").and_then(Value::as_str)
                            != schemas_sha256.as_deref()
                    {
                        issues.push(format!(
                            "STALE_REGISTRY_DIGEST: installed pack '{}@{}' digests differ from registry.v2.json",
                            app_id, app_ver
                        ));
                    }
                }
            }
        }

        let healthy = issues.is_empty() && manifest_sha256.is_some() && schemas_sha256.is_some();
        let status = if healthy {
            "ok".to_owned()
        } else if manifest_sha256.is_none() || schemas_sha256.is_none() {
            "missing".to_owned()
        } else {
            "stale".to_owned()
        };

        diagnostics.push(PackDigestDiagnostic {
            app: app_id,
            version: app_ver,
            source: source.to_owned(),
            manifest_sha256,
            schemas_sha256,
            skill_digest_sha256,
            status,
            healthy,
            issues,
        });
    }
    diagnostics
}
