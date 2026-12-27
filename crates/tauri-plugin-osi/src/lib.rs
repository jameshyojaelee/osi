//! `tauri-plugin-osi`: thin Tauri v2 bridge (`plugin:osi|*`) wrapping `osi-core`
//! (unconditionally, iOS-safe) and `osi-supervisor` (desktop `#[cfg(not(target_os = "ios"))]`).
//!
//! Coexists cleanly alongside `plugin:osi-platform|*` (`OpenScienceInfra-iOS`).

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use osi_core::{
    ErrorCode, OsiError,
    privacy::{PrivacyShield, PrivacyTier, ScanResult},
    vault::Vault,
};
use serde::{Serialize, Serializer};
use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
};

pub mod commands;
#[cfg(not(target_os = "ios"))]
pub mod desktop;

#[cfg(not(target_os = "ios"))]
use desktop::DesktopSupervisor;

pub type PreviewScanner = Arc<dyn Fn(&[u8]) -> osi_core::Result<ScanResult> + Send + Sync>;

pub type PluginResult<T> = std::result::Result<T, PluginError>;

/// Errors serialized as structured `error.v1` JSON (`OsiError`) so internal paths/PHI never leak.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("{0}")]
    Osi(#[from] OsiError),
    #[error("File operation failed")]
    Io(#[from] std::io::Error),
    #[error("Invalid base64 payload")]
    Base64(#[from] base64::DecodeError),
    #[error("Tauri runtime error")]
    Tauri(#[from] tauri::Error),
    #[error("{0} is not available on this platform")]
    Unsupported(&'static str),
}

impl PluginError {
    pub fn as_osi_error(&self) -> OsiError {
        match self {
            Self::Osi(e) => e.clone(),
            Self::Io(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    OsiError::new(ErrorCode::NotFound, "Resource not found")
                } else {
                    OsiError::invalid("File operation failed")
                }
            }
            Self::Base64(_) => OsiError::invalid("Invalid base64 payload"),
            Self::Tauri(_) => OsiError::new(ErrorCode::SubprocessError, "Tauri runtime operation failed"),
            Self::Unsupported(msg) => {
                let mut err = OsiError::new(ErrorCode::NotBuilt, "Unsupported on this platform");
                err.message = format!("{msg} is not available on this platform");
                err
            }
        }
    }
}

impl Serialize for PluginError {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.as_osi_error().serialize(serializer)
    }
}

/// Fail-closed default preview scanner: without a verified local OCR/barcode/burned-in
/// scanner attached, all scan flags remain `None` so `PrivacyShield::prepare_preview`
/// refuses thumbnail release (`PrivacyDenied`) instead of assuming clean pixels.
fn default_preview_scanner() -> PreviewScanner {
    Arc::new(|_stripped_png: &[u8]| Ok(ScanResult::default()))
}

/// Managed plugin state for `plugin:osi|*`.
///
/// Privacy policy is always read live from `<vault>/.osi/privacy.yaml` (or `$OSI_PRIVACY_POLICY`)
/// rather than cached once at startup, so Strict Offline Mode toggles take effect immediately.
pub struct OsiPlugin<R: Runtime> {
    vault: Vault,
    fallback_tier: RwLock<Option<PrivacyTier>>,
    scanner: PreviewScanner,
    #[cfg(not(target_os = "ios"))]
    desktop: DesktopSupervisor,
    _runtime: std::marker::PhantomData<fn() -> R>,
}

impl<R: Runtime> OsiPlugin<R> {
    /// Initializes plugin state for the resolved Vault root and privacy policy using the
    /// fail-closed default preview scanner.
    pub fn new(vault_root: impl AsRef<Path>) -> PluginResult<Self> {
        let vault = Vault::new(vault_root)?;
        #[cfg(not(target_os = "ios"))]
        let desktop = DesktopSupervisor::init(vault.root())?;
        Ok(Self {
            vault,
            fallback_tier: RwLock::new(None),
            scanner: default_preview_scanner(),
            #[cfg(not(target_os = "ios"))]
            desktop,
            _runtime: std::marker::PhantomData,
        })
    }

    /// Initializes plugin state for the resolved Vault root and privacy policy with a
    /// verified local OCR/barcode/burned-in preview scanner.
    pub fn with_scanner(vault_root: impl AsRef<Path>, scanner: PreviewScanner) -> PluginResult<Self> {
        let mut plugin = Self::new(vault_root)?;
        plugin.scanner = scanner;
        Ok(plugin)
    }

    /// Host/test constructor with explicit privacy tier & optional custom local scanner.
    pub fn with_policy(
        vault_root: impl AsRef<Path>,
        tier: PrivacyTier,
        scanner: Option<PreviewScanner>,
    ) -> PluginResult<Self> {
        let vault = Vault::new(vault_root)?;
        #[cfg(not(target_os = "ios"))]
        let desktop = DesktopSupervisor::init(vault.root())?;
        Ok(Self {
            vault,
            fallback_tier: RwLock::new(Some(tier)),
            scanner: scanner.unwrap_or_else(default_preview_scanner),
            #[cfg(not(target_os = "ios"))]
            desktop,
            _runtime: std::marker::PhantomData,
        })
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    fn live_privacy_policy(&self) -> (PrivacyShield, bool) {
        let fallback = *self.fallback_tier.read().unwrap_or_else(|e| e.into_inner());
        load_privacy_policy_with_fallback(self.vault.root(), fallback)
    }

    pub fn privacy_tier(&self) -> PrivacyTier {
        self.live_privacy_policy().0.tier
    }

    pub fn policy_loaded(&self) -> bool {
        self.live_privacy_policy().1
    }

    /// Re-reads the live policy from disk and drops any fixed fallback override when a policy file
    /// is present on disk. Host-only Rust API (never exposed as a webview command).
    pub fn refresh_privacy_policy(&self) -> PrivacyTier {
        if self.vault.root().join(".osi").join("privacy.yaml").exists()
            || std::env::var_os("OSI_PRIVACY_POLICY").is_some_and(|v| !v.is_empty())
        {
            if let Ok(mut guard) = self.fallback_tier.write() {
                *guard = None;
            }
        }
        self.privacy_tier()
    }

    /// Atomically writes `<vault>/.osi/privacy.yaml` (`strict_offline` or `summary_only`) and
    /// immediately returns the live `PrivacyTier`. Host-only Rust API (never a webview command).
    pub fn sync_strict_offline(&self, enabled: bool) -> PluginResult<PrivacyTier> {
        write_vault_privacy_policy(self.vault.root(), enabled)?;
        Ok(self.refresh_privacy_policy())
    }

    pub fn effective_privacy_shield(&self, path: Option<&Path>) -> PrivacyShield {
        PrivacyShield::effective(&[self.privacy_tier()], path)
    }

    pub fn preview_scanner(&self) -> PreviewScanner {
        Arc::clone(&self.scanner)
    }

    #[cfg(not(target_os = "ios"))]
    pub fn desktop(&self) -> &DesktopSupervisor {
        &self.desktop
    }
}

/// Access `plugin:osi` state from any `tauri::Manager` (`app.osi()`).
pub trait OsiExt<R: Runtime> {
    fn osi(&self) -> &OsiPlugin<R>;
}

impl<R: Runtime, T: Manager<R>> OsiExt<R> for T {
    fn osi(&self) -> &OsiPlugin<R> {
        self.state::<OsiPlugin<R>>().inner()
    }
}

fn load_privacy_policy_with_fallback(
    vault_root: &Path,
    fallback: Option<PrivacyTier>,
) -> (PrivacyShield, bool) {
    if let Some(env_policy) = std::env::var_os("OSI_PRIVACY_POLICY").filter(|v| !v.is_empty()) {
        return (PrivacyShield::from_policy(Path::new(&env_policy)), true);
    }
    let policy_path = vault_root.join(".osi").join("privacy.yaml");
    if policy_path.exists() {
        (PrivacyShield::from_policy(&policy_path), true)
    } else if let Some(tier) = fallback {
        (PrivacyShield::new(tier), true)
    } else {
        (PrivacyShield::new(PrivacyTier::SummaryOnly), false)
    }
}

/// Atomically persists the canonical privacy policy (`strict_offline` or `summary_only`) to
/// `<vault_root>/.osi/privacy.yaml`, refusing symlinks so it stays confined to the vault.
pub fn write_vault_privacy_policy(vault_root: &Path, strict_offline: bool) -> PluginResult<PathBuf> {
    let osi_dir = vault_root.join(".osi");
    if let Ok(meta) = fs::symlink_metadata(&osi_dir) {
        if meta.file_type().is_symlink() {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Vault .osi directory must not be a symlink",
            )
            .into());
        }
    }
    fs::create_dir_all(&osi_dir)?;
    let policy_path = osi_dir.join("privacy.yaml");
    if let Ok(meta) = fs::symlink_metadata(&policy_path) {
        if meta.file_type().is_symlink() {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Vault privacy.yaml must not be a symlink",
            )
            .into());
        }
    }
    let content = if strict_offline {
        "tier: strict_offline\n"
    } else {
        "tier: summary_only\n"
    };
    let tmp_path = osi_dir.join(format!(".privacy.yaml.{}.tmp", uuid::Uuid::new_v4()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, &policy_path)?;
    Ok(policy_path)
}

/// Resolves the canonical default OSI Vault root:
/// * Desktop: `$OSI_VAULT_ROOT` if set, otherwise `~/OSI-Vault` (never `~/Documents`).
/// * iOS: `<App>/Documents/OSI-Vault` (explicitly exempted sandbox path).
pub fn resolve_default_vault_root<R: Runtime>(
    app: Option<&tauri::AppHandle<R>>,
) -> PluginResult<PathBuf> {
    #[cfg(target_os = "ios")]
    {
        if let Some(handle) = app {
            if let Ok(docs) = handle.path().document_dir() {
                return Ok(docs.join("OSI-Vault"));
            }
        }
        Ok(osi_core::vault::default_vault_root())
    }
    #[cfg(not(target_os = "ios"))]
    {
        if let Some(root) = std::env::var_os("OSI_VAULT_ROOT").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(root));
        }
        let home_avail = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .is_some_and(|v| !v.is_empty());
        if home_avail {
            return Ok(osi_core::vault::default_vault_root());
        }
        if let Some(handle) = app {
            if let Ok(data) = handle.path().app_data_dir() {
                return Ok(data.join("OSI-Vault"));
            }
        }
        Err(OsiError::invalid("Home directory unavailable and OSI_VAULT_ROOT not set").into())
    }
}

fn build_plugin<R: Runtime>(scanner: Option<PreviewScanner>) -> TauriPlugin<R> {
    Builder::new("osi")
        .invoke_handler(tauri::generate_handler![
            commands::get_default_vault_root,
            commands::resolve_vault_path,
            commands::read_vault_summary,
            commands::accept_handoff,
            commands::write_handoff,
            commands::validate_design,
            commands::record_review,
            commands::get_privacy_tier,
            commands::request_thumbnail_approval,
            commands::get_job_status,
            commands::list_projects,
            commands::init_project,
            commands::list_runs,
            commands::read_ledger_entries,
        ])
        .setup(move |app, _api| {
            let vault_root = resolve_default_vault_root(Some(app))?;
            let state = match scanner.clone() {
                Some(s) => OsiPlugin::<R>::with_scanner(&vault_root, s)?,
                None => OsiPlugin::<R>::new(&vault_root)?,
            };
            app.manage(state);
            Ok(())
        })
        .build()
}

/// Builds the `plugin:osi|*` Tauri v2 plugin with the fail-closed default preview scanner.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    build_plugin(None)
}

/// Builds the `plugin:osi|*` Tauri v2 plugin with a verified local OCR/barcode preview scanner.
pub fn init_with_scanner<R: Runtime>(scanner: PreviewScanner) -> TauriPlugin<R> {
    build_plugin(Some(scanner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, fs};

    use base64::Engine;
    use osi_core::{
        canonical::sha256_hex,
        ledger::{Attempt, AttemptStatus, Ledger},
    };
    use serde_json::json;
    use tauri::test::{MockRuntime, mock_builder, mock_context, noop_assets};

    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    fn manifest_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn quoted_in(src: &str, start: &str, end: &str) -> BTreeSet<String> {
        let begin = src
            .find(start)
            .unwrap_or_else(|| panic!("{start} not found"))
            + start.len();
        let body = &src[begin..];
        let body = &body[..body.find(end).unwrap()];
        body.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect()
    }

    fn make_png(width: u32, height: u32, with_text_chunk: bool) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, width, height);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            if with_text_chunk {
                enc.add_text_chunk("Comment".into(), "Patient John Doe MRN 12345".into())
                    .unwrap();
            }
            let mut writer = enc.write_header().unwrap();
            let pixels = vec![128u8; (width * height * 4) as usize];
            writer.write_image_data(&pixels).unwrap();
        }
        out
    }

    fn test_app(
        vault_root: &Path,
        tier: PrivacyTier,
        scanner: Option<PreviewScanner>,
    ) -> tauri::App<MockRuntime> {
        let state = OsiPlugin::<MockRuntime>::with_policy(vault_root, tier, scanner).unwrap();
        mock_builder()
            .manage(state)
            .build(mock_context(noop_assets()))
            .unwrap()
    }

    fn test_webview(
        app: &tauri::App<MockRuntime>,
        label: &str,
        url: &str,
    ) -> tauri::Webview<MockRuntime> {
        let win = tauri::WebviewWindowBuilder::new(
            app,
            label,
            tauri::WebviewUrl::External(url.parse().unwrap()),
        )
        .build()
        .unwrap();
        let wv: &tauri::Webview<MockRuntime> = win.as_ref();
        wv.clone()
    }

    #[test]
    fn build_rs_commands_match_lib_handler_and_least_privilege_permissions() {
        let build_rs = fs::read_to_string(manifest_dir().join("build.rs")).unwrap();
        let build_cmds = quoted_in(&build_rs, "const COMMANDS: &[&str] = &[", "];");
        assert_eq!(build_cmds.len(), 14);

        let lib_rs = fs::read_to_string(manifest_dir().join("src/lib.rs")).unwrap();
        let start = lib_rs.find("generate_handler![").unwrap();
        let body = &lib_rs[start..lib_rs[start..].find("])").unwrap() + start];
        let handler_cmds: BTreeSet<String> = body
            .split("commands::")
            .skip(1)
            .map(|s| s.split(',').next().unwrap().trim().to_string())
            .collect();
        assert_eq!(handler_cmds, build_cmds);

        let default_toml =
            fs::read_to_string(manifest_dir().join("permissions/default.toml")).unwrap();
        let parsed: toml::Value = toml::from_str(&default_toml).unwrap();
        let perms: BTreeSet<String> = parsed["default"]["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();

        let expected: BTreeSet<String> = build_cmds
            .iter()
            .map(|c| format!("allow-{}", c.replace('_', "-")))
            .collect();
        assert_eq!(perms, expected);

        for forbidden in [
            "vault_set_root",
            "vault-set-root",
            "set_strict_offline",
            "set-strict-offline",
            "set_privacy_tier",
            "set-privacy-tier",
        ] {
            let allow_name = format!("allow-{}", forbidden.replace('_', "-"));
            assert!(
                !perms.contains(forbidden)
                    && !perms.contains(&allow_name)
                    && !build_cmds.contains(forbidden)
                    && !handler_cmds.contains(forbidden),
                "forbidden privilege {forbidden} exposed"
            );
        }
    }

    #[test]
    fn desktop_default_vault_is_home_osi_vault_not_documents() {
        let root = resolve_default_vault_root::<MockRuntime>(None).unwrap();
        assert_eq!(root.file_name().and_then(|s| s.to_str()), Some("OSI-Vault"));
        if std::env::var_os("OSI_VAULT_ROOT").is_none_or(|v| v.is_empty()) {
            let parent = root.parent().unwrap().file_name().and_then(|s| s.to_str());
            assert_ne!(
                parent,
                Some("Documents"),
                "Desktop vault must never live inside ~/Documents"
            );
        }
    }

    #[test]
    fn dual_flat_v1_and_project_v2_vault_resolution_and_containment() {
        let tmp = tempfile::tempdir().unwrap();
        let base_vault = Vault::new(tmp.path().join("OSI-Vault")).unwrap();

        // Flat v1 file at root
        base_vault
            .write_atomic("Plasmids/pUC19.gb", b"LOCUS pUC19")
            .unwrap();

        // Project v2 initialized under <root>/proj_alpha
        let proj = base_vault.init_project("proj_alpha").unwrap();
        proj.write_atomic("Imaging/cell.tif", b"TIFFBYTES").unwrap();

        let app = test_app(base_vault.root(), PrivacyTier::SummaryOnly, None);
        let state = app.state::<OsiPlugin<MockRuntime>>();

        // 1. Flat v1 path resolution
        let (v1, layout1, proj1, rel1) =
            commands::resolve_project_vault(state.vault(), None, Some("Plasmids/pUC19.gb"))
                .unwrap();
        assert_eq!(layout1, commands::VaultLayout::FlatV1);
        assert_eq!(proj1, None);
        assert!(v1.resolve_existing(rel1.as_deref().unwrap()).is_ok());

        // 2. Project v2 via explicit project param
        let (v2, layout2, proj2, rel2) = commands::resolve_project_vault(
            state.vault(),
            Some("proj_alpha"),
            Some("Imaging/cell.tif"),
        )
        .unwrap();
        assert_eq!(layout2, commands::VaultLayout::ProjectV2);
        assert_eq!(proj2.as_deref(), Some("proj_alpha"));
        assert!(v2.resolve_existing(rel2.as_deref().unwrap()).is_ok());

        // 3. Project v2 via vault://<project>/... URI
        let (v3, layout3, proj3, rel3) = commands::resolve_project_vault(
            state.vault(),
            None,
            Some("vault://proj_alpha/Imaging/cell.tif"),
        )
        .unwrap();
        assert_eq!(layout3, commands::VaultLayout::ProjectV2);
        assert_eq!(proj3.as_deref(), Some("proj_alpha"));
        assert!(v3.resolve_existing(rel3.as_deref().unwrap()).is_ok());

        // 4. Fallback to flat v1 when unknown project name is queried and studio folders exist
        let (_, layout4, proj4, _) =
            commands::resolve_project_vault(state.vault(), Some("legacy_unspecified"), None)
                .unwrap();
        assert_eq!(layout4, commands::VaultLayout::FlatV1);
        assert_eq!(proj4, None);

        // 5. Traversal & `.osi` hidden folder blocked
        assert!(state.vault().resolve_existing("../outside.txt").is_err());
        assert!(state.vault().resolve_existing(".osi/jobs.sqlite").is_err());
        assert!(state.vault().resolve_for_write(".osi/evil.txt").is_err());

        // 6. Command-level resolve_vault_path & get_default_vault_root
        let default_info = tauri::async_runtime::block_on(commands::get_default_vault_root(
            app.handle().clone(),
            state.clone(),
        ))
        .unwrap();
        assert!(default_info.default_root.ends_with("OSI-Vault"));

        let resolved_v2 = tauri::async_runtime::block_on(commands::resolve_vault_path(
            app.handle().clone(),
            state.clone(),
            "vault://proj_alpha/Imaging/cell.tif".into(),
            None,
            Some(true),
        ))
        .unwrap();
        assert_eq!(resolved_v2.layout, commands::VaultLayout::ProjectV2);
        assert_eq!(resolved_v2.project.as_deref(), Some("proj_alpha"));
        assert!(resolved_v2.exists);

        let traversal_err = tauri::async_runtime::block_on(commands::resolve_vault_path(
            app.handle().clone(),
            state.clone(),
            ".osi/jobs.sqlite".into(),
            None,
            Some(false),
        ))
        .unwrap_err();
        assert_eq!(traversal_err.as_osi_error().code, ErrorCode::PathTraversal);
    }

    #[test]
    fn caller_identity_prevents_studio_spoofing() {
        let classify = |url| commands::classify_caller_url(url);
        assert_eq!(classify("tauri://localhost/").unwrap(), None);
        for url in [
            "osiapp://pstash/index.html",
            "http://osiapp.pstash/",
            "tauri://localhost/studios/PStash/index.html",
            "tauri://localhost//studios/pstash/",
            "tauri://localhost/%73tudios/pstash/",
        ] {
            assert_eq!(classify(url).unwrap().as_deref(), Some("pstash"), "{url}");
        }
        for url in ["about:blank", "https://example.org/", "tauri://localhost/other"] {
            let err = classify(url).unwrap_err();
            assert_eq!(err.as_osi_error().code, ErrorCode::PrivacyDenied, "{url}");
        }

        // Studio webview cannot pass another studio slug
        let err = commands::derive_caller_slug(Some("flowcyto"), Some("sigcurve")).unwrap_err();
        assert_eq!(err.as_osi_error().code, ErrorCode::PrivacyDenied);

        // Studio webview defaults to its own identity when requested is None or matches
        assert_eq!(
            commands::derive_caller_slug(Some("flowcyto"), None).unwrap(),
            "flowcyto"
        );
        assert_eq!(
            commands::derive_caller_slug(Some("flowcyto"), Some("FlowCyto")).unwrap(),
            "flowcyto"
        );

        // Hub shell must provide a valid slug
        assert!(commands::derive_caller_slug(None, None).is_err());
        assert_eq!(
            commands::derive_caller_slug(None, Some("figsmith")).unwrap(),
            "figsmith"
        );
    }

    #[test]
    fn a_page_cannot_pass_for_the_hub_by_the_spelling_of_its_url() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app(tmp.path(), PrivacyTier::SummaryOnly, None);
        let state = app.state::<OsiPlugin<MockRuntime>>();
        // Each page asks to act as FlowCyto, which only the Hub may do.
        for (i, url) in [
            "http://osiapp.pstash/",
            "tauri://localhost//studios/pstash/",
            "tauri://localhost/%73tudios/pstash/",
            "https://example.org/",
            "tauri://localhost/other",
        ]
        .into_iter()
        .enumerate()
        {
            let page = test_webview(&app, &format!("page-{i}"), url);
            let claim = || Some("flowcyto".to_owned());
            let input = commands::WriteHandoffInput {
                from_app: claim(),
                to_app: "figsmith".into(),
                payload_contract: "osi.table.csv/1".into(),
                mime_type: "text/csv".into(),
                label: None,
                file_name: "t.csv".into(),
                bytes_base64: B64.encode("a,b\n"),
                source_sha256: "a".repeat(64),
                raw_input_sha256s: None,
                calibration: None,
                style_contract: None,
                project: None,
            };
            let handle = || app.handle().clone();
            let written = tauri::async_runtime::block_on(commands::write_handoff(
                handle(),
                page.clone(),
                state.clone(),
                input,
            ))
            .map(drop);
            let accepted = tauri::async_runtime::block_on(commands::accept_handoff(
                handle(),
                page.clone(),
                state.clone(),
                uuid::Uuid::new_v4().to_string(),
                claim(),
                None,
                None,
            ))
            .map(drop);
            let reviewed = tauri::async_runtime::block_on(commands::record_review(
                handle(),
                page.clone(),
                state.clone(),
                "art_1".into(),
                "approved".into(),
                claim(),
                None,
                None,
                None,
            ))
            .map(drop);
            let previewed = tauri::async_runtime::block_on(commands::request_thumbnail_approval(
                handle(),
                page.clone(),
                state.clone(),
                commands::ThumbnailApprovalRequest {
                    vault_path: "Imaging/x.png".into(),
                    image_kind: "overview".into(),
                    level_zero: [1, 1],
                    downsample: 1.0,
                    project: None,
                    requested_by: claim(),
                },
            ))
            .map(drop);
            for result in [written, accepted, reviewed, previewed] {
                let err = result.expect_err(url);
                assert_eq!(err.as_osi_error().code, ErrorCode::PrivacyDenied, "{url}");
            }
        }
        assert!(!state.vault().root().join("Reviews/art_1").exists());
    }

    #[test]
    fn handoff_write_and_accept_enforces_svg_firewall_v2_and_v1_compat() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app(tmp.path(), PrivacyTier::SummaryOnly, None);
        let state = app.state::<OsiPlugin<MockRuntime>>();
        let flowcyto_wv = test_webview(
            &app,
            "flowcyto",
            "tauri://localhost/studios/flowcyto/index.html",
        );
        let figsmith_wv = test_webview(
            &app,
            "figsmith",
            "tauri://localhost/studios/figsmith/index.html",
        );

        let clean_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>"#;
        let unsupported_svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>hi</div></foreignObject><rect width="10" height="10"/></svg>"#;
        let scripted_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><script>alert(1)</script><rect width="10" height="10"/></svg>"#;

        // 1. Spoofing fromApp from flowcyto webview fails
        let spoof_res = tauri::async_runtime::block_on(commands::write_handoff(
            app.handle().clone(),
            flowcyto_wv.clone(),
            state.clone(),
            commands::WriteHandoffInput {
                from_app: Some("sigcurve".into()),
                to_app: "figsmith".into(),
                payload_contract: "osi.panel.svg/1".into(),
                mime_type: "image/svg+xml".into(),
                label: Some("Gated Plot".into()),
                file_name: "plot.svg".into(),
                bytes_base64: B64.encode(clean_svg),
                source_sha256: "a".repeat(64),
                raw_input_sha256s: None,
                calibration: None,
                style_contract: None,
                project: None,
            },
        ));
        assert_eq!(
            spoof_res.unwrap_err().as_osi_error().code,
            ErrorCode::PrivacyDenied
        );

        // 2a. Unsupported visual SVG (<foreignObject>) is refused by SVG firewall
        let unsupported_res = tauri::async_runtime::block_on(commands::write_handoff(
            app.handle().clone(),
            flowcyto_wv.clone(),
            state.clone(),
            commands::WriteHandoffInput {
                from_app: None,
                to_app: "figsmith".into(),
                payload_contract: "osi.panel.svg/1".into(),
                mime_type: "image/svg+xml".into(),
                label: Some("Bad Plot".into()),
                file_name: "bad.svg".into(),
                bytes_base64: B64.encode(unsupported_svg),
                source_sha256: "a".repeat(64),
                raw_input_sha256s: None,
                calibration: None,
                style_contract: None,
                project: None,
            },
        ));
        assert!(unsupported_res.is_err());

        // 2b. Scripted SVG has <script> stripped by firewall on accept (cleanSha256 != rawSha256)
        let scripted_written = tauri::async_runtime::block_on(commands::write_handoff(
            app.handle().clone(),
            flowcyto_wv.clone(),
            state.clone(),
            commands::WriteHandoffInput {
                from_app: None,
                to_app: "figsmith".into(),
                payload_contract: "osi.panel.svg/1".into(),
                mime_type: "image/svg+xml".into(),
                label: Some("Scripted Plot".into()),
                file_name: "scripted.svg".into(),
                bytes_base64: B64.encode(scripted_svg),
                source_sha256: "a".repeat(64),
                raw_input_sha256s: None,
                calibration: None,
                style_contract: None,
                project: None,
            },
        ))
        .unwrap();
        assert_ne!(
            scripted_written.envelope.clean_sha256.as_deref(),
            Some(scripted_written.envelope.raw_sha256.as_str())
        );
        let scripted_accepted = tauri::async_runtime::block_on(commands::accept_handoff(
            app.handle().clone(),
            figsmith_wv.clone(),
            state.clone(),
            scripted_written.envelope.handoff_id,
            None,
            None,
            Some(false),
        ))
        .unwrap();
        let accepted_svg_str =
            String::from_utf8(B64.decode(scripted_accepted.bytes_base64.unwrap()).unwrap())
                .unwrap();
        assert!(!accepted_svg_str.contains("<script"));
        assert!(!accepted_svg_str.contains("alert(1)"));

        // 3. Valid v2 handoff succeeds and is accepted by figsmith with receipt
        let written = tauri::async_runtime::block_on(commands::write_handoff(
            app.handle().clone(),
            flowcyto_wv.clone(),
            state.clone(),
            commands::WriteHandoffInput {
                from_app: None,
                to_app: "figsmith".into(),
                payload_contract: "osi.panel.svg/1".into(),
                mime_type: "image/svg+xml".into(),
                label: Some("Clean Plot".into()),
                file_name: "plot.svg".into(),
                bytes_base64: B64.encode(clean_svg),
                source_sha256: "a".repeat(64),
                raw_input_sha256s: Some(vec!["b".repeat(64)]),
                calibration: None,
                style_contract: None,
                project: None,
            },
        ))
        .unwrap();
        assert_eq!(written.envelope.from_app, "flowcyto");

        // Wrong consumer rejected
        let wrong_consumer = tauri::async_runtime::block_on(commands::accept_handoff(
            app.handle().clone(),
            flowcyto_wv.clone(),
            state.clone(),
            written.envelope.handoff_id.clone(),
            None,
            None,
            None,
        ));
        assert_eq!(
            wrong_consumer.unwrap_err().as_osi_error().code,
            ErrorCode::PrivacyDenied
        );

        let accepted = tauri::async_runtime::block_on(commands::accept_handoff(
            app.handle().clone(),
            figsmith_wv.clone(),
            state.clone(),
            written.envelope.handoff_id.clone(),
            None,
            None,
            Some(true),
        ))
        .unwrap();
        assert!(!accepted.legacy);
        assert!(accepted.receipt_recorded);
        assert!(accepted.bytes_base64.is_some());

        // 4. Legacy v1 handoff.json compatibility read
        let legacy_id = uuid::Uuid::new_v4().to_string();
        let legacy_dir = state.vault().root().join("Handoff").join(&legacy_id);
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("table.csv"), b"x,y\n1,2\n").unwrap();
        let v1 = json!({
            "schemaVersion": 1,
            "handoffId": legacy_id,
            "fromStudio": "sigcurve",
            "toStudio": "figsmith",
            "mimeType": "text/csv",
            "label": "legacy",
            "fileName": "table.csv",
            "sizeBytes": 8,
            "createdAtIso": "2026-01-01T00:00:00Z",
            "extraFloat": 1.230000
        });
        fs::write(
            legacy_dir.join("handoff.json"),
            serde_json::to_vec_pretty(&v1).unwrap(),
        )
        .unwrap();

        let accepted_v1 = tauri::async_runtime::block_on(commands::accept_handoff(
            app.handle().clone(),
            figsmith_wv,
            state.clone(),
            legacy_id,
            None,
            None,
            Some(false),
        ))
        .unwrap();
        assert!(accepted_v1.legacy);
        assert_eq!(
            B64.decode(accepted_v1.bytes_base64.unwrap()).unwrap(),
            b"x,y\n1,2\n"
        );
    }

    #[test]
    fn design_validation_and_review_recording_work() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app(tmp.path(), PrivacyTier::SummaryOnly, None);
        let state = app.state::<OsiPlugin<MockRuntime>>();
        let hub_wv = test_webview(&app, "hub", "tauri://localhost/index.html");

        let inferred_design = json!({
            "schemaVersion": "design.v1",
            "experimentalUnit": "mouse",
            "unitVsCondition": "nested",
            "source": "inferred_from_filename",
            "samples": [
                {"sampleId": "s1", "unitId": "m1", "condition": "ctrl", "role": "control_baseline"},
                {"sampleId": "s2", "unitId": "m1", "condition": "ctrl", "role": "control_baseline", "technicalRepOf": "s1"},
                {"sampleId": "s3", "unitId": "m2", "condition": "ctrl", "role": "control_baseline"},
                {"sampleId": "s4", "unitId": "m3", "condition": "tx", "role": "test"},
                {"sampleId": "s5", "unitId": "m4", "condition": "tx", "role": "test"}
            ]
        });

        let err = tauri::async_runtime::block_on(commands::validate_design(
            app.handle().clone(),
            state.clone(),
            inferred_design.clone(),
            None,
            None,
        ))
        .unwrap_err();
        assert_eq!(err.as_osi_error().code, ErrorCode::DesignUnconfirmed);

        let mut confirmed = inferred_design;
        confirmed["source"] = json!("user_confirmed");
        let res = tauri::async_runtime::block_on(commands::validate_design(
            app.handle().clone(),
            state.clone(),
            confirmed,
            Some(true),
            None,
        ))
        .unwrap();
        assert!(res.valid);
        assert_eq!(res.sample_count, 5);
        assert_eq!(res.biological_n, 4);

        let rev = tauri::async_runtime::block_on(commands::record_review(
            app.handle().clone(),
            hub_wv,
            state.clone(),
            "art_01".into(),
            "approved".into(),
            Some("figsmith".into()),
            Some("Clean\u{202e} figure".into()),
            None,
            None,
        ))
        .unwrap();
        assert!(rev.relative_path.starts_with("Reviews/art_01/"));
        let raw_rev = fs::read_to_string(state.vault().resolve_existing(&rev.relative_path).unwrap()).unwrap();
        assert!(!raw_rev.contains('\u{202e}'));
    }

    fn clean_scanner() -> PreviewScanner {
        Arc::new(|_stripped_png: &[u8]| {
            Ok(ScanResult {
                ocr_text: Some(false),
                barcode: Some(false),
                burned_in: Some(false),
            })
        })
    }

    #[test]
    fn default_unconfigured_scanner_fails_closed_and_with_scanner_validates_all_flags() {
        let png = make_png(64, 64, false);

        // 1. OsiPlugin::new() without a configured scanner must fail closed with PrivacyDenied
        let default_tmp = tempfile::tempdir().unwrap();
        let default_plugin = OsiPlugin::<MockRuntime>::new(default_tmp.path()).unwrap();
        default_plugin
            .vault()
            .write_atomic("Imaging/thumb.png", &png)
            .unwrap();
        let default_app = mock_builder()
            .manage(default_plugin)
            .build(mock_context(noop_assets()))
            .unwrap();
        let default_wv = test_webview(
            &default_app,
            "pixelogy-default",
            "tauri://localhost/studios/pixelogy/index.html",
        );
        let denied_err = tauri::async_runtime::block_on(commands::request_thumbnail_approval(
            default_app.handle().clone(),
            default_wv,
            default_app.state::<OsiPlugin<MockRuntime>>(),
            commands::ThumbnailApprovalRequest {
                vault_path: "Imaging/thumb.png".into(),
                image_kind: "pyramid_level".into(),
                level_zero: [256, 256],
                downsample: 4.0,
                project: None,
                requested_by: None,
            },
        ))
        .unwrap_err();
        assert_eq!(denied_err.as_osi_error().code, ErrorCode::PrivacyDenied);

        // 2. OsiPlugin::with_scanner() succeeds when all three flags are Some(false)
        let ok_tmp = tempfile::tempdir().unwrap();
        let ok_plugin =
            OsiPlugin::<MockRuntime>::with_scanner(ok_tmp.path(), clean_scanner()).unwrap();
        ok_plugin
            .vault()
            .write_atomic("Imaging/thumb.png", &png)
            .unwrap();
        let ok_app = mock_builder()
            .manage(ok_plugin)
            .build(mock_context(noop_assets()))
            .unwrap();
        let ok_wv = test_webview(
            &ok_app,
            "pixelogy-ok",
            "tauri://localhost/studios/pixelogy/index.html",
        );
        let ok_res = tauri::async_runtime::block_on(commands::request_thumbnail_approval(
            ok_app.handle().clone(),
            ok_wv,
            ok_app.state::<OsiPlugin<MockRuntime>>(),
            commands::ThumbnailApprovalRequest {
                vault_path: "Imaging/thumb.png".into(),
                image_kind: "pyramid_level".into(),
                level_zero: [256, 256],
                downsample: 4.0,
                project: None,
                requested_by: None,
            },
        ))
        .unwrap();
        assert_eq!(ok_res.status, "pending_human_approval");

        // 3. Any field returning Some(true) or None rejects with PrivacyDenied
        for bad_scan in [
            ScanResult {
                ocr_text: Some(true),
                barcode: Some(false),
                burned_in: Some(false),
            },
            ScanResult {
                ocr_text: Some(false),
                barcode: Some(true),
                burned_in: Some(false),
            },
            ScanResult {
                ocr_text: Some(false),
                barcode: Some(false),
                burned_in: Some(true),
            },
            ScanResult {
                ocr_text: None,
                barcode: Some(false),
                burned_in: Some(false),
            },
            ScanResult {
                ocr_text: Some(false),
                barcode: None,
                burned_in: Some(false),
            },
            ScanResult {
                ocr_text: Some(false),
                barcode: Some(false),
                burned_in: None,
            },
        ] {
            let bad_tmp = tempfile::tempdir().unwrap();
            let scanner: PreviewScanner = Arc::new(move |_| Ok(bad_scan));
            let bad_plugin =
                OsiPlugin::<MockRuntime>::with_scanner(bad_tmp.path(), scanner).unwrap();
            bad_plugin
                .vault()
                .write_atomic("Imaging/thumb.png", &png)
                .unwrap();
            let bad_app = mock_builder()
                .manage(bad_plugin)
                .build(mock_context(noop_assets()))
                .unwrap();
            let bad_wv = test_webview(
                &bad_app,
                "pixelogy-bad",
                "tauri://localhost/studios/pixelogy/index.html",
            );
            let err = tauri::async_runtime::block_on(commands::request_thumbnail_approval(
                bad_app.handle().clone(),
                bad_wv,
                bad_app.state::<OsiPlugin<MockRuntime>>(),
                commands::ThumbnailApprovalRequest {
                    vault_path: "Imaging/thumb.png".into(),
                    image_kind: "pyramid_level".into(),
                    level_zero: [256, 256],
                    downsample: 4.0,
                    project: None,
                    requested_by: None,
                },
            ))
            .unwrap_err();
            assert_eq!(
                err.as_osi_error().code,
                ErrorCode::PrivacyDenied,
                "expected PrivacyDenied for scan result {bad_scan:?}"
            );
        }
    }

    #[test]
    fn privacy_tier_and_thumbnail_approval_enforce_zero_pixel_default_and_clinical_floor() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app(tmp.path(), PrivacyTier::SummaryOnly, Some(clean_scanner()));
        let state = app.state::<OsiPlugin<MockRuntime>>();
        let pixelogy_wv = test_webview(
            &app,
            "pixelogy",
            "tauri://localhost/studios/pixelogy/index.html",
        );

        // Clinical extension automatically escalates to strict_offline
        let clin = tauri::async_runtime::block_on(commands::get_privacy_tier(
            app.handle().clone(),
            state.clone(),
            Some("Imaging/slide.svs".into()),
        ))
        .unwrap();
        assert_eq!(clin.tier, PrivacyTier::StrictOffline);
        assert!(clin.clinical_escalated);

        // Write valid 64x64 PNG with PHI text chunk (which strip_png must remove)
        let png = make_png(64, 64, true);
        state
            .vault()
            .write_atomic("Imaging/thumb.png", &png)
            .unwrap();

        // Label image must be rejected
        let label_err = tauri::async_runtime::block_on(commands::request_thumbnail_approval(
            app.handle().clone(),
            pixelogy_wv.clone(),
            state.clone(),
            commands::ThumbnailApprovalRequest {
                vault_path: "Imaging/thumb.png".into(),
                image_kind: "label".into(),
                level_zero: [256, 256],
                downsample: 4.0,
                project: None,
                requested_by: None,
            },
        ))
        .unwrap_err();
        assert_eq!(label_err.as_osi_error().code, ErrorCode::PrivacyDenied);

        // Valid pyramid_level stages stripped preview for human review without releasing pixels
        let pending = tauri::async_runtime::block_on(commands::request_thumbnail_approval(
            app.handle().clone(),
            pixelogy_wv.clone(),
            state.clone(),
            commands::ThumbnailApprovalRequest {
                vault_path: "Imaging/thumb.png".into(),
                image_kind: "pyramid_level".into(),
                level_zero: [256, 256],
                downsample: 4.0,
                project: None,
                requested_by: None,
            },
        ))
        .unwrap();
        assert_eq!(pending.status, "pending_human_approval");
        assert!(!pending.approved);

        // Staged preview has PHI text chunk stripped and lives under hidden .osi/
        let staged_png = fs::read(
            state
                .vault()
                .root()
                .join(".osi/pending-previews")
                .join(format!("{}.png", pending.image_sha256)),
        )
        .unwrap();
        assert!(!staged_png.windows(4).any(|w| w == b"MRN "));
        assert_eq!(sha256_hex(&staged_png), pending.image_sha256);

        // Strict offline blocks thumbnail requests
        let strict_tmp = tempfile::tempdir().unwrap();
        let strict_app = test_app(strict_tmp.path(), PrivacyTier::StrictOffline, None);
        let strict_state = strict_app.state::<OsiPlugin<MockRuntime>>();
        strict_state
            .vault()
            .write_atomic("Imaging/thumb.png", &png)
            .unwrap();
        let strict_wv = test_webview(
            &strict_app,
            "pixelogy-strict",
            "tauri://localhost/studios/pixelogy/index.html",
        );
        let strict_err = tauri::async_runtime::block_on(commands::request_thumbnail_approval(
            strict_app.handle().clone(),
            strict_wv,
            strict_state,
            commands::ThumbnailApprovalRequest {
                vault_path: "Imaging/thumb.png".into(),
                image_kind: "pyramid_level".into(),
                level_zero: [256, 256],
                downsample: 4.0,
                project: None,
                requested_by: None,
            },
        ))
        .unwrap_err();
        assert_eq!(
            strict_err.as_osi_error().code,
            ErrorCode::StrictOfflineBlocked
        );

        // Malformed privacy.yaml fails closed to strict_offline
        let policy_tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(policy_tmp.path().join(".osi")).unwrap();
        fs::write(policy_tmp.path().join(".osi/privacy.yaml"), "tier: [broken").unwrap();
        let plugin_state = OsiPlugin::<MockRuntime>::new(policy_tmp.path()).unwrap();
        assert_eq!(plugin_state.privacy_tier(), PrivacyTier::StrictOffline);
    }

    #[test]
    fn vault_summary_and_desktop_job_status_work() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app(tmp.path(), PrivacyTier::SummaryOnly, None);
        let state = app.state::<OsiPlugin<MockRuntime>>();

        state
            .vault()
            .write_atomic("CellCounts/slide01.heic", b"HEIC")
            .unwrap();
        let ledger = Ledger::new(state.vault().root());
        let attempt = Attempt::new("cytocount", "analyze_slide", &json!({"x": 1}), AttemptStatus::Ok).unwrap();
        ledger.append(&attempt).unwrap();

        let summary = tauri::async_runtime::block_on(commands::read_vault_summary(
            app.handle().clone(),
            state.clone(),
            None,
            Some("cytocount".into()),
        ))
        .unwrap();
        assert!(summary.ledger_verified);
        assert_eq!(summary.total_items, 1);
        assert_eq!(summary.folders[0].folder, "CellCounts");
        assert_eq!(summary.methods_summary.unwrap().executed_analyses, 1);

        #[cfg(not(target_os = "ios"))]
        {
            let store = osi_supervisor::jobs::JobStore::open(state.vault().root()).unwrap();
            let job = store
                .create_job(
                    "pixelogy",
                    "segment",
                    &json!({"n": 2}),
                    &["a.tif".into(), "b.tif".into()],
                    2,
                )
                .unwrap();
            let status = tauri::async_runtime::block_on(commands::get_job_status(
                app.handle().clone(),
                state.clone(),
                job.job_id.clone(),
                None,
            ))
            .unwrap();
            assert!(status.supported);
            assert_eq!(status.progress_total, 2);
            assert_eq!(status.items.len(), 2);

            // Host-only single-use approval token round-trip
            let token = state
                .desktop()
                .issue_thumbnail_approval(state.vault(), &"f".repeat(64), 300)
                .unwrap();
            assert!(
                state
                    .desktop()
                    .consume_thumbnail_approval(state.vault(), &token, &"f".repeat(64))
                    .is_ok()
            );
            // Replay fails
            assert!(
                state
                    .desktop()
                    .consume_thumbnail_approval(state.vault(), &token, &"f".repeat(64))
                    .is_err()
            );
        }
    }

    #[test]
    fn privacy_policy_updates_live_without_restart_and_studio_window_cannot_impersonate_hub() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin = OsiPlugin::<MockRuntime>::new(tmp.path()).unwrap();
        assert_eq!(plugin.privacy_tier(), PrivacyTier::SummaryOnly);
        assert!(!plugin.policy_loaded());

        // Host writes strict_offline policy to <vault>/.osi/privacy.yaml; plugin sees it immediately.
        let tier = plugin.sync_strict_offline(true).unwrap();
        assert_eq!(tier, PrivacyTier::StrictOffline);
        assert_eq!(plugin.privacy_tier(), PrivacyTier::StrictOffline);
        assert!(plugin.policy_loaded());

        let app = mock_builder()
            .manage(plugin)
            .build(mock_context(noop_assets()))
            .unwrap();
        let state = app.state::<OsiPlugin<MockRuntime>>();

        let live_on = tauri::async_runtime::block_on(commands::get_privacy_tier(
            app.handle().clone(),
            state.clone(),
            None,
        ))
        .unwrap();
        assert!(live_on.strict_offline);
        assert_eq!(live_on.tier, PrivacyTier::StrictOffline);

        // Toggle back to summary_only on disk; command reflects it immediately without restart.
        state.sync_strict_offline(false).unwrap();
        let live_off = tauri::async_runtime::block_on(commands::get_privacy_tier(
            app.handle().clone(),
            state.clone(),
            None,
        ))
        .unwrap();
        assert!(!live_off.strict_offline);
        assert_eq!(live_off.tier, PrivacyTier::SummaryOnly);

        // Even if a studio-* window rewrites its URL to /index.html via history.replaceState,
        // webview label binding refuses it from acting as Hub or another studio.
        let spoofed = test_webview(&app, "studio-sigcurve", "tauri://localhost/index.html");
        let err = tauri::async_runtime::block_on(commands::record_review(
            app.handle().clone(),
            spoofed,
            state.clone(),
            "art_spoof".into(),
            "approved".into(),
            Some("flowcyto".into()),
            None,
            None,
            None,
        ))
        .unwrap_err();
        assert_eq!(err.as_osi_error().code, ErrorCode::PrivacyDenied);
    }

    #[test]
    fn projects_runs_and_ledger_commands_enforce_hub_only_and_chain_integrity() {
        let tmp = tempfile::tempdir().unwrap();
        let app = test_app(tmp.path(), PrivacyTier::SummaryOnly, None);
        let state = app.state::<OsiPlugin<MockRuntime>>();
        let main_wv = test_webview(&app, "main", "tauri://localhost/index.html");
        let studio_wv = test_webview(&app, "studio-flowcyto", "osiapp://flowcyto/index.html");

        // Studio cannot initialize a Study Vault project
        let err = tauri::async_runtime::block_on(commands::init_project(
            app.handle().clone(),
            studio_wv,
            state.clone(),
            "liver-study".into(),
            None,
        ))
        .unwrap_err();
        assert_eq!(err.as_osi_error().code, ErrorCode::PrivacyDenied);

        // Hub initializes a project cleanly
        let proj = tauri::async_runtime::block_on(commands::init_project(
            app.handle().clone(),
            main_wv.clone(),
            state.clone(),
            "liver-study".into(),
            Some(false),
        ))
        .unwrap();
        assert_eq!(proj.id, "liver-study");
        assert_eq!(proj.privacy_tier, PrivacyTier::SummaryOnly);

        // Host StrictOffline enforces StrictOffline floor on newly initialized projects
        state.sync_strict_offline(true).unwrap();
        let clinical_proj = tauri::async_runtime::block_on(commands::init_project(
            app.handle().clone(),
            main_wv,
            state.clone(),
            "clinical-wsi".into(),
            Some(false),
        ))
        .unwrap();
        assert_eq!(clinical_proj.privacy_tier, PrivacyTier::StrictOffline);
        state.sync_strict_offline(false).unwrap();

        let listed = tauri::async_runtime::block_on(commands::list_projects(
            app.handle().clone(),
            state.clone(),
        ))
        .unwrap();
        assert_eq!(listed.projects.len(), 2);
        assert_eq!(listed.projects[0].id, "clinical-wsi");
        assert_eq!(listed.projects[1].id, "liver-study");

        // Persist a synthetic run + ledger attempt inside liver-study and verify hydration
        let study_vault = state.vault().project(Some("liver-study")).unwrap();
        study_vault
            .write_atomic(
                "Runs/run_test_01/osi-run.json",
                br#"{"runId":"run_test_01","app":"sigcurve","tool":"fit_curve","status":"ok","studyState":"EXPLORATORY","timestampIso":"2026-12-27T10:00:00Z"}"#,
            )
            .unwrap();
        let ledger = Ledger::new(study_vault.root());
        ledger
            .append(&Attempt::new("sigcurve", "fit_curve", &json!({"x": 1}), AttemptStatus::Ok).unwrap())
            .unwrap();
        ledger
            .append(&Attempt::new("pixelogy", "quantify", &json!({}), AttemptStatus::Refused).unwrap())
            .unwrap();

        let runs = tauri::async_runtime::block_on(commands::list_runs(
            app.handle().clone(),
            state.clone(),
            Some("liver-study".into()),
            Some(10),
        ))
        .unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].run_id, "run_test_01");
        assert_eq!(runs[0].app, "sigcurve");

        let ledger_res = tauri::async_runtime::block_on(commands::read_ledger_entries(
            app.handle().clone(),
            state.clone(),
            Some("liver-study".into()),
            Some(50),
        ))
        .unwrap();
        assert!(ledger_res.verified);
        assert_eq!(ledger_res.total_entries, 2);
        assert_eq!(ledger_res.summary.executed_analyses, 1);
        assert_eq!(ledger_res.summary.refused, 1);
        assert_eq!(ledger_res.entries.len(), 2);
        assert_eq!(ledger_res.entries[0].seq, 2); // newest first

        // Tampering with attempts.jsonl fails closed (verified = false, empty entries)
        let attempts_path = study_vault.root().join("Ledger").join("attempts.jsonl");
        let corrupted = fs::read_to_string(&attempts_path)
            .unwrap()
            .replace("fit_curve", "tampered_tool");
        fs::write(&attempts_path, corrupted).unwrap();
        let tampered = tauri::async_runtime::block_on(commands::read_ledger_entries(
            app.handle().clone(),
            state.clone(),
            Some("liver-study".into()),
            Some(50),
        ))
        .unwrap();
        assert!(!tampered.verified);
        assert!(tampered.entries.is_empty());
        assert!(tampered.head_hash.is_none());
    }
}
