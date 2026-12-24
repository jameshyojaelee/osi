//! Dynamic app store and execution lane 1 (Tier 0, static Web/WASM studios).
//!
//! A studio is data, not host code: it is installed from a signed `registry.v2`, served from
//! `~/.osi/apps/<slug>/<version>/` over `osiapp://<slug>/`, and opened in its own window with its
//! own storage profile. Nothing per studio is compiled into the host.

use crate::installer::{
    ActivePointer, BundleInstaller, InstallReceipt, current_platform_key, reject_link,
    validate_segment,
};
use fs2::FileExt;
use osi_core::canonical::sha256_hex;
use osi_core::manifest::{AppManifest, TrustedKeys, parse_manifest, parse_registry};
use osi_core::vault::validate_relative_name;
use osi_core::{ErrorCode, OsiError, Result};
use osi_platform_core::permissions::{
    PermissionDiff, PermissionSet, UpgradeConsentToken, check_consent, diff_permissions,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// `osiapp://hub/` addresses the Hub itself, so no app may take that name.
const HUB_SLUG: &str = "hub";
const INDEX: &str = "index.html";
/// Written by the installer. They describe the installation and are not part of the studio.
const PRIVATE_FILES: [&str; 2] = ["bundle.bin", "install.receipt.json"];

/// Everything needed to verify one app version. Nothing in it is trusted before the registry
/// signature has been checked.
#[derive(Debug, Clone, Copy)]
pub struct StorePackage<'a> {
    pub registry: &'a [u8],
    pub trusted_keys: &'a TrustedKeys,
    pub app_id: &'a str,
    pub version: &'a str,
    pub platform: &'a str,
    pub bundle: &'a [u8],
    pub manifest: &'a [u8],
    pub tool_manifest: &'a [u8],
}

/// Where the files of a package are. What is absent has its usual place below the OSI home:
/// `registry.v2.json`, `trusted_keys.json` and `cache/<app>/<version>/`.
#[derive(Debug, Clone, Default)]
pub struct PackagePaths {
    pub registry: Option<PathBuf>,
    pub trusted_keys: Option<PathBuf>,
    pub bundle_dir: Option<PathBuf>,
}

/// The bytes of a [`StorePackage`], read from disk and not verified yet.
#[derive(Debug, Clone)]
pub struct PackageFiles {
    registry: Vec<u8>,
    trusted_keys: TrustedKeys,
    app_id: String,
    version: String,
    bundle: Vec<u8>,
    manifest: Vec<u8>,
    tool_manifest: Vec<u8>,
}

impl PackageFiles {
    /// Without a `version`, take the first entry of the app that is not revoked.
    pub fn load(
        osi_home: &Path,
        paths: &PackagePaths,
        app_id: &str,
        version: Option<&str>,
    ) -> Result<Self> {
        let or_home =
            |path: &Option<PathBuf>, name| path.clone().unwrap_or_else(|| osi_home.join(name));
        let read = |path: PathBuf, missing| {
            fs::read(path).map_err(|_| OsiError::new(ErrorCode::NotFound, missing))
        };
        let configured = "Signed registry.v2.json or trusted_keys.json not configured";
        let registry = read(or_home(&paths.registry, "registry.v2.json"), configured)?;
        let trusted_keys = read(
            or_home(&paths.trusted_keys, "trusted_keys.json"),
            configured,
        )?;
        parse_registry(&registry)?;
        let document: Value = serde_json::from_slice(&registry)?;
        let version = document["apps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["id"] == app_id && a["revoked"] != true)
            .filter_map(|a| a["version"].as_str())
            .find(|v| version.is_none_or(|wanted| wanted == *v))
            .ok_or_else(|| {
                OsiError::new(ErrorCode::NotFound, "App version not found in registry")
            })?;
        validate_segment(app_id)?;
        validate_segment(version)?;
        let dir = match &paths.bundle_dir {
            Some(dir) => dir.clone(),
            None => osi_home.join("cache").join(app_id).join(version),
        };
        let downloaded = "The app's bundle, osi-app.json or schemas.json has not been downloaded";
        Ok(Self {
            trusted_keys: serde_json::from_slice(&trusted_keys)?,
            app_id: app_id.to_owned(),
            version: version.to_owned(),
            bundle: read(dir.join("bundle.bin"), downloaded)?,
            manifest: read(dir.join("osi-app.json"), downloaded)?,
            tool_manifest: read(dir.join("schemas.json"), downloaded)?,
            registry,
        })
    }

    /// The package for the platform this program runs on.
    pub fn package(&self) -> StorePackage<'_> {
        StorePackage {
            registry: &self.registry,
            trusted_keys: &self.trusted_keys,
            app_id: &self.app_id,
            version: &self.version,
            platform: current_platform_key(),
            bundle: &self.bundle,
            manifest: &self.manifest,
            tool_manifest: &self.tool_manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionPreview {
    pub app_id: String,
    pub from_version: Option<String>,
    pub to_version: String,
    /// A first install shows every permission but needs no token: installing is the consent.
    pub first_install: bool,
    pub requires_consent: bool,
    #[serde(flatten)]
    pub diff: PermissionDiff,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub id: String,
    pub version: String,
    pub previous_version: Option<String>,
    pub runtime: String,
    /// SHA-256 of the installed bundle.
    pub sha256: String,
    pub installed_at_iso: String,
    pub permissions: PermissionSet,
}

/// One broken app must not hide the others, so it is listed with its problem.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokenApp {
    pub id: String,
    pub error: OsiError,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApps {
    pub apps: Vec<InstalledApp>,
    pub broken: Vec<BrokenApp>,
}

struct ActiveApp {
    dir: PathBuf,
    pointer: ActivePointer,
    manifest: AppManifest,
    receipt: Value,
}

#[derive(Debug, Clone)]
pub struct DynamicStore {
    installer: BundleInstaller,
}

impl DynamicStore {
    pub fn new(osi_home: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            installer: BundleInstaller::new(osi_home)?,
        })
    }

    /// Verify the package, then report how its permissions differ from the active version.
    pub fn preview_permission_diff(&self, package: &StorePackage) -> Result<PermissionPreview> {
        self.permission_change(&self.verify(package)?)
    }

    /// Permission change for a manifest that the caller has already verified.
    pub fn permission_change(&self, manifest: &AppManifest) -> Result<PermissionPreview> {
        let active = self.installer.active_pointer(&manifest.id)?;
        let old = match &active {
            None => PermissionSet::none(),
            // A damaged installation proves nothing about what was consented to earlier.
            Some(_) => self
                .load_active(&manifest.id)
                .and_then(|app| PermissionSet::from_manifest(&app.manifest))
                .unwrap_or_else(|_| PermissionSet::none()),
        };
        let diff = diff_permissions(&old, &PermissionSet::from_manifest(manifest)?)?;
        Ok(PermissionPreview {
            app_id: manifest.id.clone(),
            to_version: manifest.version.clone(),
            first_install: active.is_none(),
            requires_consent: active.is_some() && diff.requires_reconsent,
            from_version: active.map(|p| p.active_version),
            diff,
        })
    }

    /// Install or upgrade. An upgrade that asks for more access fails with `APPROVAL_REQUIRED`
    /// and changes nothing until `consent` matches exactly this permission change.
    pub fn install_app(
        &self,
        package: &StorePackage,
        consent: Option<&UpgradeConsentToken>,
    ) -> Result<InstallReceipt> {
        // Held from diff to install, so a concurrent install cannot change what is compared.
        let _lock = self.lock()?;
        let preview = self.preview_permission_diff(package)?;
        if let Some(from) = &preview.from_version {
            check_consent(
                package.app_id,
                from,
                package.version,
                &preview.diff,
                consent,
            )?;
        }
        let (receipt, _) = self.installer.install_verified(
            package.registry,
            package.trusted_keys,
            package.app_id,
            package.version,
            package.platform,
            package.bundle,
            package.manifest,
            package.tool_manifest,
        )?;
        Ok(receipt)
    }

    /// Return to the previous version. Its permissions were accepted when it was installed, so
    /// no new consent is needed; a previous version that fails its own check is refused.
    pub fn rollback_app(&self, app_id: &str) -> Result<String> {
        let _lock = self.lock()?;
        let pointer = self.pointer(app_id)?;
        if let Some(previous) = &pointer.previous_version {
            self.load_version(app_id, previous)?;
        }
        self.installer.rollback_app(app_id)
    }

    pub fn list_installed(&self) -> Result<InstalledApps> {
        let apps_dir = self.installer.osi_home().join("apps");
        reject_link(&apps_dir)?;
        let mut found = InstalledApps::default();
        if !apps_dir.is_dir() {
            return Ok(found);
        }
        let mut ids: Vec<String> = fs::read_dir(&apps_dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        ids.retain(|id| !id.starts_with('.'));
        ids.sort();
        for id in ids {
            match self.describe(&id) {
                Ok(app) => found.apps.push(app),
                Err(error) => found.broken.push(BrokenApp { id, error }),
            }
        }
        Ok(found)
    }

    fn describe(&self, id: &str) -> Result<InstalledApp> {
        let app = self.load_active(id)?;
        let installed = fs::metadata(app.dir.join("install.receipt.json"))?.modified()?;
        Ok(InstalledApp {
            id: id.to_owned(),
            permissions: PermissionSet::from_manifest(&app.manifest)?,
            version: app.pointer.active_version,
            previous_version: app.pointer.previous_version,
            runtime: app.manifest.runtime,
            sha256: app.receipt["bundleSha256"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            installed_at_iso: OffsetDateTime::from(installed)
                .format(&Rfc3339)
                .map_err(|_| OsiError::invalid("Invalid install time"))?,
        })
    }

    /// Directory of the active version, after checking it against its install receipt.
    pub fn resolve_active_dir(&self, app_id: &str) -> Result<PathBuf> {
        Ok(self.load_active(app_id)?.dir)
    }

    pub fn active_manifest(&self, app_id: &str) -> Result<AppManifest> {
        Ok(self.load_active(app_id)?.manifest)
    }

    fn pointer(&self, app_id: &str) -> Result<ActivePointer> {
        self.installer
            .active_pointer(app_id)?
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "App is not installed"))
    }

    fn load_active(&self, app_id: &str) -> Result<ActiveApp> {
        let pointer = self.pointer(app_id)?;
        let (dir, manifest, receipt) = self.load_version(app_id, &pointer.active_version)?;
        Ok(ActiveApp {
            dir,
            pointer,
            manifest,
            receipt,
        })
    }

    fn load_version(&self, app_id: &str, version: &str) -> Result<(PathBuf, AppManifest, Value)> {
        let dir = self.installer.version_dir(app_id, version)?;
        let mut parent = self.installer.osi_home().to_path_buf();
        for part in ["apps", app_id, version] {
            parent.push(part);
            reject_link(&parent)?;
        }
        let read = |name: &str| -> Result<Vec<u8>> {
            let path = dir.join(name);
            reject_link(&path)?;
            Ok(fs::read(path)?)
        };
        let raw = read("osi-app.json")?;
        let receipt: Value = serde_json::from_slice(&read("install.receipt.json")?)?;
        let manifest = parse_manifest(&raw)?;
        if receipt["manifestSha256"] != sha256_hex(&raw)
            || manifest.id != app_id
            || manifest.version != version
        {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Installed app differs from its install receipt",
            ));
        }
        Ok((dir, manifest, receipt))
    }

    fn verify(&self, package: &StorePackage) -> Result<AppManifest> {
        if package.app_id == HUB_SLUG {
            return Err(OsiError::invalid("This app id is reserved for the Hub"));
        }
        let registry = parse_registry(package.registry)?;
        let verified =
            registry.verify(package.trusted_keys, &self.installer.registry_state_path())?;
        verified.verify_bundle(
            package.app_id,
            package.version,
            package.platform,
            package.bundle,
        )?;
        verified.verify_manifests(
            package.app_id,
            package.version,
            package.manifest,
            package.tool_manifest,
        )
    }

    fn lock(&self) -> Result<File> {
        let path = self.installer.osi_home().join("store.lock");
        reject_link(&path)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        FileExt::lock_exclusive(&file)?;
        Ok(file)
    }
}

// ---------------------------------------------------------------------------------------------
// osiapp:// protocol
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppResponse {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl AppResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Never says why, because the page that asked is not trusted.
    fn error(status: u16) -> Self {
        Self {
            status,
            headers: vec![
                ("Content-Type", "text/plain; charset=utf-8".into()),
                ("X-Content-Type-Options", "nosniff".into()),
                ("Content-Security-Policy", "default-src 'none'".into()),
            ],
            body: Vec::new(),
        }
    }
}

/// Serves the static files of installed studios.
#[derive(Debug, Clone)]
pub struct OsiAppProtocolHandler {
    store: DynamicStore,
}

impl OsiAppProtocolHandler {
    pub fn new(store: DynamicStore) -> Self {
        Self { store }
    }

    /// `window_label` is the webview that asks. A studio window gets its own files only.
    pub fn handle(
        &self,
        method: &str,
        uri: &str,
        window_label: Option<&str>,
        strict_offline: bool,
    ) -> AppResponse {
        if !matches!(method, "GET" | "HEAD") {
            return AppResponse::error(405);
        }
        match self.respond(uri, window_label, strict_offline) {
            Ok(mut response) => {
                if method == "HEAD" {
                    response.body.clear();
                }
                response
            }
            Err(e) if e.code == ErrorCode::NotFound => AppResponse::error(404),
            Err(_) => AppResponse::error(403),
        }
    }

    fn respond(
        &self,
        uri: &str,
        window_label: Option<&str>,
        strict_offline: bool,
    ) -> Result<AppResponse> {
        let (slug, path) = parse_app_uri(uri)?;
        if window_label.is_some_and(|label| label != window_label_for(slug)) {
            return Err(forbidden_path());
        }
        let app = self.store.load_active(slug)?;
        let body = read_asset(&app.dir, &path)?;
        Ok(AppResponse {
            status: 200,
            headers: vec![
                ("Content-Type", mime_type(&path).into()),
                ("Content-Length", body.len().to_string()),
                (
                    "Content-Security-Policy",
                    content_security_policy(&app.manifest, strict_offline)?,
                ),
                ("X-Content-Type-Options", "nosniff".into()),
                ("Cross-Origin-Resource-Policy", "same-origin".into()),
                ("Referrer-Policy", "no-referrer".into()),
                // An upgrade changes the files behind the same URL.
                ("Cache-Control", "no-cache".into()),
            ],
            body,
        })
    }
}

fn forbidden_path() -> OsiError {
    OsiError::new(ErrorCode::PathTraversal, "Invalid or unconfined path")
}

/// Split `osiapp://<slug>/<path>` into a slug and a clean relative path.
fn parse_app_uri(uri: &str) -> Result<(&str, String)> {
    let rest = uri.strip_prefix("osiapp://").ok_or_else(forbidden_path)?;
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (slug, raw_path) = rest.split_once('/').unwrap_or((rest, ""));
    if raw_path.is_empty() {
        return Ok((slug, INDEX.into()));
    }
    // Decoded once per segment, so `%2f` cannot add a level and `%252e` stays a literal name.
    let segments = raw_path
        .split('/')
        .map(|raw| {
            let name = percent_decode(raw)?;
            if name.contains('/') {
                return Err(forbidden_path());
            }
            Ok(name)
        })
        .collect::<Result<Vec<_>>>()?;
    let path = segments.join("/");
    // Refuses `..`, dotfiles, `.osi`, empty segments, backslashes, colons and control characters.
    validate_relative_name(&path)?;
    if PRIVATE_FILES.iter().any(|f| path.eq_ignore_ascii_case(f)) {
        return Err(forbidden_path());
    }
    Ok((slug, path))
}

fn percent_decode(raw: &str) -> Result<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let mut digit = || {
            bytes
                .next()
                .and_then(|d| char::from(d).to_digit(16))
                .ok_or_else(forbidden_path)
        };
        let value = digit()? * 16 + digit()?;
        out.push(value as u8);
    }
    String::from_utf8(out).map_err(|_| forbidden_path())
}

fn read_asset(dir: &Path, relative: &str) -> Result<Vec<u8>> {
    let mut path = dir.to_path_buf();
    for segment in relative.split('/') {
        path.push(segment);
        reject_link(&path)?;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW closes the gap after the check; O_NONBLOCK keeps a FIFO from hanging it.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(&path)?;
    if !file.metadata()?.is_file() {
        return Err(OsiError::new(ErrorCode::NotFound, "Resource not found"));
    }
    let mut body = Vec::new();
    file.read_to_end(&mut body)?;
    Ok(body)
}

fn mime_type(path: &str) -> &'static str {
    let extension = path
        .rsplit_once('.')
        .map_or("", |(_, e)| e)
        .to_ascii_lowercase();
    match extension.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" | "md" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// Scripts come from the bundle only. Online, a page may also reach the hosts in its signed
/// `networkAllowlist`; under `strict_offline` it may open no connection at all.
pub fn content_security_policy(manifest: &AppManifest, strict_offline: bool) -> Result<String> {
    let connect = if strict_offline || stays_offline(manifest) {
        "'none'".to_owned()
    } else {
        let mut sources = String::from("'self' osiapp: ipc: http://ipc.localhost");
        for host in PermissionSet::from_manifest(manifest)?.network_allowlist {
            // Anything that is not a plain host name could add its own CSP directive.
            if is_dns_host(host.strip_prefix("*.").unwrap_or(&host)) {
                sources.push_str(&format!(" https://{host}"));
            }
        }
        sources
    };
    Ok([
        "default-src 'self' osiapp: blob: data:",
        "script-src 'self' osiapp: blob: 'wasm-unsafe-eval'",
        "worker-src 'self' osiapp: blob:",
        "style-src 'self' osiapp: 'unsafe-inline'",
        &format!("connect-src {connect}"),
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ]
    .join("; "))
}

/// An app that declares `strict_offline` for itself stays offline in any vault.
fn stays_offline(manifest: &AppManifest) -> bool {
    manifest.privacy_floor == "strict_offline"
}

fn is_dns_host(host: &str) -> bool {
    host.contains('.')
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// ---------------------------------------------------------------------------------------------
// Window isolation
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HostPlatform {
    Macos,
    Windows,
    Linux,
    Ios,
    Ipados,
}

impl HostPlatform {
    /// iPadOS cannot be told apart at compile time; the iOS shell passes it explicitly.
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "ios") {
            Self::Ios
        } else {
            Self::Linux
        }
    }

    fn is_mobile(self) -> bool {
        matches!(self, Self::Ios | Self::Ipados)
    }
}

/// What one studio window may call. Everything is derived from the signed manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioCapability {
    pub identifier: String,
    pub window_label: String,
    /// Host commands as `<plugin>:<command>`.
    pub commands: BTreeSet<String>,
    /// Tools declared in `osi-app.json`.
    pub tools: BTreeSet<String>,
    pub network_allowlist: BTreeSet<String>,
}

impl StudioCapability {
    fn from_manifest(manifest: &AppManifest) -> Result<Self> {
        let permissions = PermissionSet::from_manifest(manifest)?;
        let mut commands = BTreeSet::from(["osi:get_privacy_tier", "osi:validate_design"]);
        if !permissions.vault_read.is_empty() {
            commands.extend([
                "osi:resolve_vault_path",
                "osi:read_vault_summary",
                "osi:request_thumbnail_approval",
            ]);
        }
        if !manifest.consumes.is_empty() {
            commands.insert("osi:accept_handoff");
        }
        if !permissions.vault_write.is_empty() {
            commands.insert("osi:record_review");
        }
        if permissions
            .vault_write
            .iter()
            .any(|p| p.starts_with("Handoff/"))
        {
            commands.insert("osi:write_handoff");
        }
        if manifest.capabilities.iter().any(|c| c.effect != "read") {
            commands.insert("osi:get_job_status");
        }
        let hosts = &permissions.network_allowlist;
        let is_loopback =
            |host: &&String| matches!(host.as_str(), "127.0.0.1:11434" | "localhost:11434");
        if hosts.iter().any(|h| !is_loopback(&h)) {
            commands.insert("osi-store:proxy_eln_request");
        }
        if hosts.iter().any(|h| is_loopback(&h)) {
            commands.insert("osi-store:proxy_ollama_request");
        }
        Ok(Self {
            identifier: window_label_for(&manifest.id),
            window_label: window_label_for(&manifest.id),
            commands: commands.into_iter().map(str::to_owned).collect(),
            tools: manifest
                .capabilities
                .iter()
                .map(|c| c.tool.clone())
                .collect(),
            network_allowlist: permissions.network_allowlist,
        })
    }

    pub fn allows_command(&self, command: &str) -> bool {
        self.commands.contains(command)
    }

    pub fn allows_tool(&self, tool: &str) -> bool {
        self.tools.contains(tool)
    }

    /// Whether the signed manifest lists `host`, exactly or through a `*.` entry.
    pub fn allows_host(&self, host: &str) -> bool {
        self.network_allowlist.iter().any(|entry| {
            entry.eq_ignore_ascii_case(host)
                || entry.strip_prefix('*').is_some_and(|suffix| {
                    suffix.starts_with('.')
                        && host
                            .to_ascii_lowercase()
                            .ends_with(&suffix.to_ascii_lowercase())
                })
        })
    }

    /// The same rules as a Tauri v2 capability, for `Manager::add_capability`.
    pub fn to_tauri_capability(&self) -> Value {
        let permissions: Vec<String> = self
            .commands
            .iter()
            .filter_map(|c| c.split_once(':'))
            .map(|(plugin, command)| format!("{plugin}:allow-{}", command.replace('_', "-")))
            .collect();
        let slug = self.window_label.trim_start_matches("studio-");
        json!({
            "identifier": self.identifier,
            "description": "Commands granted by the studio's signed osi-app.json",
            "windows": [self.window_label],
            "permissions": permissions,
            // WebView2 shows osiapp://<slug>/ as this origin, which Tauri treats as remote.
            "remote": {"urls": [format!("http://osiapp.{slug}/*")]},
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Navigation {
    /// Stay inside the studio.
    Allow,
    /// `osiapp://hub/...`: cancel, and let the Hub act on the request.
    HubRequest,
    Deny,
}

/// Description of one studio's desktop window. The Tauri host builds the window from it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowIsolationPolicy {
    pub app_id: String,
    pub version: String,
    pub label: String,
    pub url: String,
    /// Own cookies, local storage and cache. WKWebView has no directory option and takes
    /// `data_store_identifier` instead.
    pub profile_dir: PathBuf,
    pub data_store_identifier: [u8; 16],
    pub with_global_tauri: bool,
    pub strict_offline: bool,
    pub capability: StudioCapability,
    pub initialization_script: String,
}

pub fn window_label_for(slug: &str) -> String {
    format!("studio-{slug}")
}

impl WindowIsolationPolicy {
    pub fn new(
        store: &DynamicStore,
        app_id: &str,
        platform: HostPlatform,
        strict_offline: bool,
    ) -> Result<Self> {
        let manifest = store.active_manifest(app_id)?;
        let strict_offline = strict_offline || stays_offline(&manifest);
        let digest = osi_core::canonical::canonical_sha256(&json!(["osi.profile/1", app_id]))?;
        let mut data_store_identifier = [0u8; 16];
        hex::decode_to_slice(&digest[..32], &mut data_store_identifier)
            .map_err(|_| OsiError::invalid("Invalid profile identifier"))?;
        Ok(Self {
            app_id: app_id.to_owned(),
            version: manifest.version.clone(),
            label: window_label_for(app_id),
            url: format!("osiapp://{app_id}/{INDEX}"),
            profile_dir: store.installer.osi_home().join("profiles").join(app_id),
            data_store_identifier,
            with_global_tauri: false,
            strict_offline,
            capability: StudioCapability::from_manifest(&manifest)?,
            initialization_script: host_init_script(app_id, platform, strict_offline)?,
        })
    }

    /// Decide a top-level navigation of this window.
    pub fn navigation(&self, url: &str) -> Navigation {
        let own = [
            format!("osiapp://{}/", self.app_id),
            // WebView2 spelling of the same origin.
            format!("http://osiapp.{}/", self.app_id),
        ];
        if own.iter().any(|origin| url.starts_with(origin)) {
            Navigation::Allow
        } else if url.starts_with("osiapp://hub/") || url.starts_with("http://osiapp.hub/") {
            Navigation::HubRequest
        } else {
            Navigation::Deny
        }
    }
}

/// `window.__OSI_HOST__` version 2. The version 1 fields keep their names and defaults.
pub fn host_init_script(
    slug: &str,
    platform: HostPlatform,
    strict_offline: bool,
) -> Result<String> {
    let mobile = platform.is_mobile();
    let host = json!({
        "schemaVersion": 2,
        "hostVersion": env!("CARGO_PKG_VERSION"),
        "platform": platform,
        "studioSlug": slug,
        "vaultRoot": "OSI-Vault",
        "safeAreaInsets": {"top": 0, "right": 0, "bottom": 0, "left": 0},
        "applePencilConnected": false,
        "pendingOpenFile": null,
        "pendingHandoffId": null,
        "pendingRunId": null,
    });
    let capabilities = json!({
        "isolatedWindow": !mobile,
        // Sidecars talk over Unix domain sockets.
        "nativeSidecars": matches!(platform, HostPlatform::Macos | HostPlatform::Linux),
        "uvPython": !mobile,
        "r2LazyBundles": false,
        "strictOfflineEnforced": strict_offline,
        "customProtocol": if mobile { "tauri" } else { "osiapp" },
    });
    // On iOS all studios share one origin and live in their own folder.
    let asset_base = if mobile {
        format!("/studios/{slug}/")
    } else {
        "/".to_owned()
    };
    Ok(INIT_SCRIPT
        .replace("__HOST__", &js_literal(&host)?)
        .replace("__CAPABILITIES__", &js_literal(&capabilities)?)
        .replace("__ASSET_BASE__", &js_literal(&json!(asset_base))?))
}

const INIT_SCRIPT: &str = r#"(() => {
  if (window.__OSI_HOST__) return;
  const host = __HOST__;
  const assetBase = __ASSET_BASE__;
  host.capabilities = Object.freeze(__CAPABILITIES__);
  host.resolveBinaryUrl = (relativePath) => {
    const parts = String(relativePath).split('/');
    if (parts.some((p) => p === '' || p.startsWith('.') || /[\\:?#%\u0000-\u001f]/.test(p))) {
      throw new TypeError('resolveBinaryUrl expects a plain path inside the studio bundle');
    }
    return new URL(assetBase + parts.map(encodeURIComponent).join('/'), window.location.href).href;
  };
  host.returnToHub = () => { window.location.assign('osiapp://hub/return'); };
  host.openStudio = (slug, options = {}) => {
    const query = new URLSearchParams({ slug: String(slug) });
    for (const key of ['handoffId', 'filePath', 'runId']) {
      if (options[key] != null) query.set(key, String(options[key]));
    }
    window.location.assign('osiapp://hub/open?' + query);
  };
  Object.defineProperty(window, '__OSI_HOST__', { value: host, enumerable: true });
})();
"#;

/// JSON that is also safe inside a `<script>` element and in older JavaScript parsers.
fn js_literal(value: &Value) -> Result<String> {
    Ok(serde_json::to_string(value)?
        .replace('<', "\\u003c")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}
