use flate2::read::GzDecoder;
use osi_core::canonical::{canonical_json, sha256_hex, uuid_v7};
use osi_core::manifest::{parse_registry, AppManifest, TrustedKeys};
use osi_core::vault::validate_relative_name;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use tar::{Archive, EntryType};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallReceipt {
    pub app_id: String,
    pub version: String,
    pub targets_version: u64,
    pub install_dir: PathBuf,
    pub bundle_sha256: String,
    pub manifest_sha256: String,
    pub tool_manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivePointer {
    pub(crate) active_version: String,
    pub(crate) previous_version: Option<String>,
}

pub fn default_osi_home() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("OSI_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|v| !v.is_empty())
        .ok_or_else(|| OsiError::invalid("Home directory unavailable for ~/.osi"))?;
    Ok(PathBuf::from(home).join(".osi"))
}

pub fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "darwin-aarch64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "darwin-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-aarch64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64")
    )))]
    {
        "unknown"
    }
}

pub(crate) fn reject_link(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Symlinks are prohibited in installer paths",
        )),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

pub(crate) fn validate_segment(seg: &str) -> Result<()> {
    if seg.contains('/') || seg.contains('\\') {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Invalid path segment",
        ));
    }
    validate_relative_name(seg)
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        OsiError::new(ErrorCode::PathTraversal, "Missing parent directory")
    })?;
    reject_link(path)?;
    let tmp = parent.join(format!(".{}.tmp", uuid_v7()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let res = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[derive(Debug, Clone)]
pub struct BundleInstaller {
    osi_home: PathBuf,
}

impl BundleInstaller {
    pub fn new(osi_home: impl AsRef<Path>) -> Result<Self> {
        let root = osi_home.as_ref();
        reject_link(root)?;
        fs::create_dir_all(root)?;
        Ok(Self {
            osi_home: root.canonicalize()?,
        })
    }

    pub fn osi_home(&self) -> &Path {
        &self.osi_home
    }

    pub fn registry_state_path(&self) -> PathBuf {
        self.osi_home.join("registry.state.json")
    }

    pub fn app_dir(&self, slug: &str) -> Result<PathBuf> {
        validate_segment(slug)?;
        Ok(self.osi_home.join("apps").join(slug))
    }

    pub fn version_dir(&self, slug: &str, version: &str) -> Result<PathBuf> {
        validate_segment(slug)?;
        validate_segment(version)?;
        Ok(self.app_dir(slug)?.join(version))
    }

    /// Verify registry signature + expiry + monotonic anti-rollback, verify bundle & manifests,
    /// then stage and atomically install into `<osi_home>/apps/<slug>/<version>/`.
    #[allow(clippy::too_many_arguments)]
    pub fn install_verified(
        &self,
        registry_bytes: &[u8],
        trusted_keys: &TrustedKeys,
        app_id: &str,
        version: &str,
        platform: &str,
        bundle_bytes: &[u8],
        manifest_bytes: &[u8],
        tool_manifest_bytes: &[u8],
    ) -> Result<(InstallReceipt, AppManifest)> {
        validate_segment(app_id)?;
        validate_segment(version)?;

        let registry = parse_registry(registry_bytes)?;
        let verified = registry.verify(trusted_keys, &self.registry_state_path())?;
        verified.verify_bundle(app_id, version, platform, bundle_bytes)?;
        let parsed_manifest =
            verified.verify_manifests(app_id, version, manifest_bytes, tool_manifest_bytes)?;

        // Validate tool manifest JSON
        let _: Value = serde_json::from_slice(tool_manifest_bytes)?;

        let app_root = self.app_dir(app_id)?;
        reject_link(&self.osi_home.join("apps"))?;
        fs::create_dir_all(&app_root)?;
        reject_link(&app_root)?;

        let dest = app_root.join(version);
        reject_link(&dest)?;

        // Read existing active pointer if present so rollback stays atomic
        let ptr_path = app_root.join("current.json");
        reject_link(&ptr_path)?;
        let previous_version = if ptr_path.try_exists()? {
            serde_json::from_slice::<ActivePointer>(&fs::read(&ptr_path)?)
                .ok()
                .map(|p| p.active_version)
                .filter(|v| v != version)
        } else {
            None
        };

        let stage = app_root.join(format!(".stage-{}", uuid_v7()));
        fs::create_dir(&stage)?;

        let install_res = (|| -> Result<()> {
            if is_gzip_archive(bundle_bytes) {
                unpack_tar_safely(
                    GzDecoder::new(Cursor::new(bundle_bytes)),
                    &stage,
                    manifest_bytes,
                    tool_manifest_bytes,
                )?;
            } else if is_tar_archive(bundle_bytes) {
                unpack_tar_safely(
                    Cursor::new(bundle_bytes),
                    &stage,
                    manifest_bytes,
                    tool_manifest_bytes,
                )?;
            }
            atomic_write_file(&stage.join("osi-app.json"), manifest_bytes)?;
            atomic_write_file(&stage.join("schemas.json"), tool_manifest_bytes)?;
            atomic_write_file(&stage.join("bundle.bin"), bundle_bytes)?;
            let receipt_meta = json!({
                "appId": app_id,
                "version": version,
                "platform": platform,
                "targetsVersion": registry.targets_version(),
                "bundleSha256": sha256_hex(bundle_bytes),
                "manifestSha256": sha256_hex(manifest_bytes),
                "toolManifestSha256": sha256_hex(tool_manifest_bytes),
            });
            atomic_write_file(
                &stage.join("install.receipt.json"),
                canonical_json(&receipt_meta)?.as_bytes(),
            )?;
            #[cfg(unix)]
            File::open(&stage)?.sync_all()?;

            if dest.try_exists()? {
                let backup = app_root.join(format!(".rollback-{}", uuid_v7()));
                fs::rename(&dest, &backup)?;
                if let Err(e) = fs::rename(&stage, &dest) {
                    let _ = fs::rename(&backup, &dest);
                    return Err(e.into());
                }
                let _ = fs::remove_dir_all(&backup);
            } else {
                fs::rename(&stage, &dest)?;
            }
            #[cfg(unix)]
            File::open(&app_root)?.sync_all()?;

            let ptr = ActivePointer {
                active_version: version.to_owned(),
                previous_version,
            };
            atomic_write_file(&ptr_path, canonical_json(&ptr)?.as_bytes())?;
            Ok(())
        })();

        if let Err(err) = install_res {
            let _ = fs::remove_dir_all(&stage);
            return Err(err);
        }

        let receipt = InstallReceipt {
            app_id: app_id.to_owned(),
            version: version.to_owned(),
            targets_version: registry.targets_version(),
            install_dir: dest,
            bundle_sha256: sha256_hex(bundle_bytes),
            manifest_sha256: sha256_hex(manifest_bytes),
            tool_manifest_sha256: sha256_hex(tool_manifest_bytes),
        };
        Ok((receipt, parsed_manifest))
    }

    pub(crate) fn active_pointer(&self, app_id: &str) -> Result<Option<ActivePointer>> {
        let ptr_path = self.app_dir(app_id)?.join("current.json");
        reject_link(&ptr_path)?;
        if !ptr_path.try_exists()? {
            return Ok(None);
        }
        Ok(Some(serde_json::from_slice(&fs::read(ptr_path)?)?))
    }

    pub fn active_version(&self, app_id: &str) -> Result<Option<String>> {
        Ok(self.active_pointer(app_id)?.map(|p| p.active_version))
    }

    pub fn rollback_app(&self, app_id: &str) -> Result<String> {
        let app_root = self.app_dir(app_id)?;
        let ptr_path = app_root.join("current.json");
        reject_link(&ptr_path)?;
        let ptr: ActivePointer = serde_json::from_slice(&fs::read(&ptr_path)?)
            .map_err(|_| OsiError::new(ErrorCode::NotFound, "No active installation pointer"))?;
        let Some(prev) = ptr.previous_version else {
            return Err(OsiError::new(
                ErrorCode::NotFound,
                "No previous version available for rollback",
            ));
        };
        validate_segment(&prev)?;
        let prev_dir = app_root.join(&prev);
        if !prev_dir.is_dir() {
            return Err(OsiError::new(
                ErrorCode::NotFound,
                "Previous version directory missing",
            ));
        }
        let updated = ActivePointer {
            active_version: prev.clone(),
            previous_version: Some(ptr.active_version),
        };
        atomic_write_file(&ptr_path, canonical_json(&updated)?.as_bytes())?;
        Ok(prev)
    }
}

const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const MAX_ARCHIVE_UNPACKED_BYTES: u64 = 256 * 1024 * 1024;

fn is_gzip_archive(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn is_tar_archive(bytes: &[u8]) -> bool {
    bytes.len() >= 263 && &bytes[257..262] == b"ustar"
}

fn normalize_tar_rel_path(raw: &Path) -> Result<Option<String>> {
    let raw_str = raw.to_string_lossy();
    if raw_str.contains('\\') || raw_str.chars().any(char::is_control) {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Invalid archive entry path",
        ));
    }
    let trimmed = raw_str.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    if trimmed.starts_with('/') {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Absolute path prohibited in archive",
        ));
    }
    validate_relative_name(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

fn unpack_tar_safely<R: Read>(
    reader: R,
    stage: &Path,
    expected_manifest: &[u8],
    expected_tools: &[u8],
) -> Result<()> {
    let canon_stage = stage.canonicalize()?;
    let mut archive = Archive::new(reader);
    let mut total_bytes: u64 = 0;
    let mut count: usize = 0;

    let entries = archive
        .entries()
        .map_err(|_| OsiError::invalid("Malformed bundle tar archive"))?;

    for entry_res in entries {
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(OsiError::invalid("Bundle archive exceeds entry count limit"));
        }
        let entry =
            entry_res.map_err(|_| OsiError::invalid("Malformed bundle archive entry"))?;
        let entry_type = entry.header().entry_type();
        if !matches!(entry_type, EntryType::Regular | EntryType::Directory) {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Archive contains prohibited link or special file",
            ));
        }

        let raw_path = entry
            .path()
            .map_err(|_| OsiError::new(ErrorCode::PathTraversal, "Invalid archive entry path"))?
            .into_owned();
        let Some(rel) = normalize_tar_rel_path(&raw_path)? else {
            continue;
        };
        if rel.eq_ignore_ascii_case("install.receipt.json")
            || rel.eq_ignore_ascii_case("current.json")
            || rel.eq_ignore_ascii_case("bundle.bin")
        {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Archive attempts to overwrite reserved metadata file",
            ));
        }

        let dest = canon_stage.join(&rel);
        if entry_type == EntryType::Directory {
            fs::create_dir_all(&dest)?;
            if !dest.canonicalize()?.starts_with(&canon_stage) {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Archive directory escapes staging root",
                ));
            }
            continue;
        }

        let size = entry.header().size().map_err(|_| OsiError::invalid("Invalid entry size"))?;
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_ARCHIVE_UNPACKED_BYTES {
            return Err(OsiError::invalid("Bundle archive exceeds size limit"));
        }

        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
            if !parent.canonicalize()?.starts_with(&canon_stage) {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Archive entry escapes staging root",
                ));
            }
        }
        let mut buf = Vec::with_capacity(size.min(1024 * 1024) as usize);
        entry
            .take(MAX_ARCHIVE_UNPACKED_BYTES + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 != size {
            return Err(OsiError::invalid("Archive entry length mismatch"));
        }

        if rel.eq_ignore_ascii_case("osi-app.json")
            && sha256_hex(&buf) != sha256_hex(expected_manifest)
        {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Archive osi-app.json differs from signed manifest",
            ));
        }
        if rel.eq_ignore_ascii_case("schemas.json")
            && sha256_hex(&buf) != sha256_hex(expected_tools)
        {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Archive schemas.json differs from signed tool manifest",
            ));
        }

        atomic_write_file(&dest, &buf)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::tempdir;

    fn sample_manifest(version: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schemaVersion": "osi-app.v2",
            "id": "demo-app",
            "name": "Demo App",
            "version": version,
            "tier": "B",
            "discipline": "analysis",
            "engineOwner": "sigcurve",
            "runtime": "mcp-stdio",
            "entrypoint": { "command": "node", "args": ["index.js"] },
            "consumes": [{ "type": "text/csv" }],
            "produces": ["osi.table/1"],
            "capabilities": [{
                "id": "demo.run",
                "tool": "run_demo",
                "description": "Run demo",
                "effect": "read",
                "batchMode": "single",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                }
            }],
            "permissions": {
                "vaultRead": ["Stats/**"],
                "vaultWrite": [],
                "networkAllowlist": [],
                "subprocess": false
            },
            "privacyFloor": "summary_only",
            "supportedExtensions": ["csv"]
        }))
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_registry(
        signing_key: &SigningKey,
        targets_version: u64,
        expires_iso: &str,
        version: &str,
        platform: &str,
        bundle: &[u8],
        manifest: &[u8],
        tools: &[u8],
    ) -> Vec<u8> {
        let apps = json!([{
            "id": "demo-app",
            "version": version,
            "tier": "B",
            "discipline": "analysis",
            "engineOwner": "sigcurve",
            "runtime": "mcp-stdio",
            "description": "Demo",
            "tags": ["demo"],
            "minHostVersion": "0.1.0",
            "platforms": {
                platform: {
                    "url": "https://example.invalid/demo.tar.gz",
                    "sizeBytes": bundle.len() as u64,
                    "sha256": sha256_hex(bundle)
                }
            },
            "manifestSha256": sha256_hex(manifest),
            "toolManifestSha256": sha256_hex(tools)
        }]);
        let targets_bytes = canonical_json(&json!({
            "targetsVersion": targets_version,
            "expiresIso": expires_iso,
            "apps": apps
        }))
        .unwrap()
        .into_bytes();
        let sig = signing_key.sign(&targets_bytes);
        serde_json::to_vec(&json!({
            "schemaVersion": "registry.v2",
            "generatedAtIso": "2026-12-23T00:00:00Z",
            "signing": {
                "targetsVersion": targets_version,
                "expiresIso": expires_iso,
                "signatures": [{
                    "keyId": "k1",
                    "sigHex": hex::encode(sig.to_bytes())
                }]
            },
            "apps": apps
        }))
        .unwrap()
    }

    #[test]
    fn installs_verified_bundle_and_blocks_rollback_and_tamper() {
        let dir = tempdir().unwrap();
        let installer = BundleInstaller::new(dir.path()).unwrap();
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = TrustedKeys::new();
        keys.insert("k1".into(), sk.verifying_key().to_bytes());

        let platform = current_platform_key();
        let bundle1 = b"bundle-v1-bytes";
        let manifest1 = sample_manifest("1.0.0");
        let tools1 = br#"{"schemaVersion":"osi-schemas.v1","capabilities":{}}"#;
        let reg1 = signed_registry(
            &sk,
            10,
            "2099-01-01T00:00:00Z",
            "1.0.0",
            platform,
            bundle1,
            &manifest1,
            tools1,
        );

        let (receipt1, app1) = installer
            .install_verified(
                &reg1, &keys, "demo-app", "1.0.0", platform, bundle1, &manifest1, tools1,
            )
            .unwrap();
        assert_eq!(app1.version, "1.0.0");
        assert!(receipt1.install_dir.join("osi-app.json").is_file());
        assert_eq!(installer.active_version("demo-app").unwrap().as_deref(), Some("1.0.0"));

        // Install v2 (targetsVersion 11)
        let bundle2 = b"bundle-v2-bytes";
        let manifest2 = sample_manifest("2.0.0");
        let reg2 = signed_registry(
            &sk,
            11,
            "2099-01-01T00:00:00Z",
            "2.0.0",
            platform,
            bundle2,
            &manifest2,
            tools1,
        );
        installer
            .install_verified(
                &reg2, &keys, "demo-app", "2.0.0", platform, bundle2, &manifest2, tools1,
            )
            .unwrap();
        assert_eq!(installer.active_version("demo-app").unwrap().as_deref(), Some("2.0.0"));

        // Anti-rollback: targetsVersion 10 must be rejected!
        let err = installer
            .install_verified(
                &reg1, &keys, "demo-app", "1.0.0", platform, bundle1, &manifest1, tools1,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::SignatureVerificationFailed);

        // Tampered bundle fails SHA-256 verification and preserves v2!
        let err = installer
            .install_verified(
                &reg2,
                &keys,
                "demo-app",
                "2.0.0",
                platform,
                b"tampered",
                &manifest2,
                tools1,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::SignatureVerificationFailed);
        assert_eq!(installer.active_version("demo-app").unwrap().as_deref(), Some("2.0.0"));

        // Rollback switches active pointer back to 1.0.0
        let rolled = installer.rollback_app("demo-app").unwrap();
        assert_eq!(rolled, "1.0.0");
        assert_eq!(installer.active_version("demo-app").unwrap().as_deref(), Some("1.0.0"));
    }

    #[test]
    fn unpacks_tar_gz_safely_and_rejects_traversal_or_symlinks() {
        use flate2::{write::GzEncoder, Compression};
        use tar::{Builder, Header};

        let dir = tempdir().unwrap();
        let installer = BundleInstaller::new(dir.path()).unwrap();
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let mut keys = TrustedKeys::new();
        keys.insert("k1".into(), sk.verifying_key().to_bytes());
        let platform = current_platform_key();

        let manifest = sample_manifest("1.0.0");
        let tools = br#"{"schemaVersion":"osi-schemas.v1","allowlistOnly":true,"capabilities":{}}"#;
        let adapter_code = b"export const tools = { run_demo: () => ({ ok: true }) };";

        let mut tar_gz = Vec::new();
        {
            let enc = GzEncoder::new(&mut tar_gz, Compression::default());
            let mut tb = Builder::new(enc);
            for (name, bytes) in [
                ("osi-app.json", manifest.as_slice()),
                ("schemas.json", tools.as_slice()),
                ("adapter.mjs", adapter_code.as_slice()),
            ] {
                let mut hdr = Header::new_gnu();
                hdr.set_size(bytes.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tb.append_data(&mut hdr, name, bytes).unwrap();
            }
            tb.finish().unwrap();
        }

        let reg = signed_registry(
            &sk,
            1,
            "2099-01-01T00:00:00Z",
            "1.0.0",
            platform,
            &tar_gz,
            &manifest,
            tools,
        );
        let (receipt, _) = installer
            .install_verified(
                &reg, &keys, "demo-app", "1.0.0", platform, &tar_gz, &manifest, tools,
            )
            .unwrap();
        assert_eq!(
            fs::read(receipt.install_dir.join("adapter.mjs")).unwrap(),
            adapter_code
        );

        // Hostile archive with a symlink entry must be rejected and leave nothing behind
        let mut evil_tar_gz = Vec::new();
        {
            let enc = GzEncoder::new(&mut evil_tar_gz, Compression::default());
            let mut tb = Builder::new(enc);
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            hdr.set_link_name("/etc/passwd").unwrap();
            hdr.set_cksum();
            tb.append_data(&mut hdr, "evil_link", std::io::empty()).unwrap();
            tb.finish().unwrap();
        }
        let manifest2 = sample_manifest("2.0.0");
        let reg2 = signed_registry(
            &sk,
            2,
            "2099-01-01T00:00:00Z",
            "2.0.0",
            platform,
            &evil_tar_gz,
            &manifest2,
            tools,
        );
        let err = installer
            .install_verified(
                &reg2,
                &keys,
                "demo-app",
                "2.0.0",
                platform,
                &evil_tar_gz,
                &manifest2,
                tools,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PathTraversal);
        assert!(!installer.version_dir("demo-app", "2.0.0").unwrap().exists());
    }
}
