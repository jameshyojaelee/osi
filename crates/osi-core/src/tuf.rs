//! Pure-Rust TUF (The Update Framework) metadata verification engine.
//!
//! Portable and iOS-safe (zero desktop-only dependencies, `#![forbid(unsafe_code)]`).
//! All metadata roles are signed as RFC 8785 canonical JSON using strict Ed25519
//! (`ed25519-dalek` via [`crate::manifest::verify_ed25519`]) and SHA-256 digests.
//!
//! Protections enforced:
//! - Threshold multi-key signatures (e.g. 2-of-3 for `root` and `targets`), rejecting
//!   duplicate `keyId`s and duplicate underlying public keys.
//! - Chained monotonic root key rotation (`old + 1` must satisfy BOTH old and new thresholds).
//! - Rollback & freeze-attack protection via persisted local [`TufCheckpoint`] + expiry checks.
//! - Mix-and-match protection via `timestamp -> snapshot -> targets` SHA-256 & version pinning.
//! - Publisher delegations with strict path & `appId` prefix enforcement.
//! - Explicit revocation enforcement blocking install and launch of compromised app versions.
//! - Institutional / private Update Site pinning via [`UpdateSiteConfig`].

use crate::{
    ErrorCode, OsiError, Result,
    canonical::{canonical_json, canonical_sha256, sha256_hex, valid_sha},
    manifest::verify_ed25519,
    vault::{atomic_write, reject_link},
};
use ed25519_dalek::VerifyingKey;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Wire specification version for OSI TUF metadata documents.
pub const OSI_TUF_SPEC_VERSION: &str = "osi-tuf.v1";

/// Detached signature envelope schema version (`registry.json.sig`).
pub const OSI_DETACHED_SIG_SCHEMA: &str = "osi-detached-sig.v1";

/// Standard 24-hour TTL for `timestamp.json` freeze-attack protection.
pub const DEFAULT_TIMESTAMP_TTL_SECS: i64 = 24 * 60 * 60;

/// Maximum exact JSON integer (`2^53 - 1`), ensuring parity with JavaScript runtimes.
const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

/// Valid OSI app tiers.
const VALID_TIERS: [&str; 3] = ["A", "B", "C"];

fn tuf_error(message: &'static str) -> OsiError {
    OsiError::new(ErrorCode::SignatureVerificationFailed, message)
}

fn parse_rfc3339(ts: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(ts, &Rfc3339)
        .map_err(|_| tuf_error("Invalid RFC 3339 expiry timestamp in TUF metadata"))
}

fn check_version(version: u64) -> Result<()> {
    if version == 0 || version > MAX_SAFE_INT {
        return Err(tuf_error("TUF metadata version must be in 1..=2^53-1"));
    }
    Ok(())
}

fn check_not_expired(expires_str: &str, now: OffsetDateTime, msg: &'static str) -> Result<OffsetDateTime> {
    let expires = parse_rfc3339(expires_str)?;
    if now > expires {
        return Err(tuf_error(msg));
    }
    Ok(expires)
}

fn decode_pubkey_hex(hex_str: &str) -> Result<[u8; 32]> {
    if !valid_sha(hex_str) {
        return Err(tuf_error("Invalid Ed25519 public key hex in TUF metadata"));
    }
    let bytes = hex::decode(hex_str).map_err(|_| tuf_error("Invalid Ed25519 public key hex"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| tuf_error("Ed25519 public key must be 32 bytes"))?;
    // Validate that the bytes represent a valid Ed25519 point.
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| tuf_error("Invalid Ed25519 verifying key in TUF metadata"))?;
    Ok(arr)
}

fn validate_target_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
        || path.chars().any(char::is_control)
    {
        return Err(tuf_error("Unsafe target path in TUF metadata"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(tuf_error("Unsafe target path segment in TUF metadata"));
        }
    }
    Ok(())
}

fn validate_tier(tier: &str) -> Result<()> {
    if !VALID_TIERS.contains(&tier) {
        return Err(tuf_error("Unknown app tier in TUF metadata"));
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// Core TUF Metadata Types
// -------------------------------------------------------------------------------------------------

/// Single Ed25519 signature over the RFC 8785 canonical JSON of a metadata `signed` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TufSignature {
    pub key_id: String,
    pub sig_hex: String,
}

/// Signed TUF metadata envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedMetadata<T> {
    pub signed: T,
    pub signatures: Vec<TufSignature>,
}

impl<T: Serialize> SignedMetadata<T> {
    /// RFC 8785 canonical JSON bytes of the `signed` payload (exact bytes covered by Ed25519).
    pub fn signed_canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json(&self.signed)?.into_bytes())
    }

    /// RFC 8785 canonical JSON bytes of the complete signed envelope.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json(self)?.into_bytes())
    }
}

/// Detached signature file (e.g. `registry.json.sig`) verifiable against TUF `targets` keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetachedSignature {
    pub schema_version: String,
    pub file: String,
    pub sha256: String,
    pub length: u64,
    pub signatures: Vec<TufSignature>,
}

/// Authorized signing keys and minimum threshold for a single TUF role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleSpec {
    pub key_ids: Vec<String>,
    pub threshold: u32,
}

/// Top-level role definitions in [`RootMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootRoles {
    pub root: RoleSpec,
    pub targets: RoleSpec,
    pub snapshot: RoleSpec,
    pub timestamp: RoleSpec,
}

/// TUF `root.json` signed payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootMetadata {
    pub spec_version: String,
    pub role: String,
    pub version: u64,
    pub expires: String,
    pub consistent_snapshot: bool,
    /// Map of `keyId -> lowercase 64-char Ed25519 public key hex`.
    pub keys: BTreeMap<String, String>,
    pub roles: RootRoles,
}

impl RootMetadata {
    /// Deterministic SHA-256 fingerprint of this root's canonical JSON payload.
    /// Used to pin institutional / private Update Sites in [`UpdateSiteConfig`].
    pub fn fingerprint(&self) -> Result<String> {
        canonical_sha256(self)
    }

    /// Validate structural invariants, key encodings, and threshold satisfiability.
    pub fn validate(&self) -> Result<()> {
        if self.spec_version != OSI_TUF_SPEC_VERSION {
            return Err(tuf_error("Unsupported TUF specVersion in root metadata"));
        }
        if self.role != "root" {
            return Err(tuf_error("Root metadata must declare role \"root\""));
        }
        check_version(self.version)?;
        parse_rfc3339(&self.expires)?;
        if self.keys.is_empty() {
            return Err(tuf_error("Root metadata must contain at least one key"));
        }

        let mut decoded_keys = BTreeMap::new();
        for (key_id, pubkey_hex) in &self.keys {
            if key_id.is_empty() {
                return Err(tuf_error("Empty keyId in root metadata"));
            }
            decoded_keys.insert(key_id.as_str(), decode_pubkey_hex(pubkey_hex)?);
        }

        for spec in [
            &self.roles.root,
            &self.roles.targets,
            &self.roles.snapshot,
            &self.roles.timestamp,
        ] {
            validate_role_spec(spec, &decoded_keys)?;
        }
        Ok(())
    }

    fn decoded_keys(&self) -> Result<BTreeMap<String, [u8; 32]>> {
        self.keys
            .iter()
            .map(|(id, hex_str)| Ok((id.clone(), decode_pubkey_hex(hex_str)?)))
            .collect()
    }
}

fn validate_role_spec(spec: &RoleSpec, keys: &BTreeMap<&str, [u8; 32]>) -> Result<()> {
    if spec.threshold == 0 {
        return Err(tuf_error("TUF role threshold must be at least 1"));
    }
    let mut seen_ids = HashSet::new();
    let mut distinct_pubkeys = HashSet::new();
    for key_id in &spec.key_ids {
        if !seen_ids.insert(key_id.as_str()) {
            return Err(tuf_error("Duplicate keyId in TUF role keyIds"));
        }
        let pk = keys
            .get(key_id.as_str())
            .ok_or_else(|| tuf_error("TUF role references unknown keyId"))?;
        distinct_pubkeys.insert(*pk);
    }
    if distinct_pubkeys.len() < spec.threshold as usize {
        return Err(tuf_error(
            "TUF role threshold exceeds number of distinct authorized keys",
        ));
    }
    Ok(())
}

/// Target artifact record pinned by [`TargetsMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetEntry {
    pub length: u64,
    pub sha256: String,
    pub app_id: String,
    pub app_version: String,
    pub tier: String,
}

/// Delegated publisher role restricted to explicit target & app-ID prefixes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DelegatedRole {
    pub name: String,
    pub key_ids: Vec<String>,
    pub threshold: u32,
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub terminating: bool,
}

/// Per-publisher delegation table inside top-level [`TargetsMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Delegations {
    /// Map of `keyId -> lowercase 64-char Ed25519 public key hex`.
    pub keys: BTreeMap<String, String>,
    pub roles: Vec<DelegatedRole>,
}

/// Explicit revocation record blocking install & launch of compromised app versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokedApp {
    pub app_id: String,
    /// Specific version to revoke. `None` or `Some("*")` revokes every version of `app_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RevokedApp {
    /// Whether this revocation entry matches `(app_id, app_version)`.
    pub fn matches(&self, app_id: &str, app_version: &str) -> bool {
        if self.app_id != app_id {
            return false;
        }
        match self.app_version.as_deref() {
            None | Some("*") => true,
            Some(v) => v == app_version,
        }
    }
}

/// TUF `targets.json` (and delegated publisher targets) signed payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetsMetadata {
    pub spec_version: String,
    pub role: String,
    pub version: u64,
    pub expires: String,
    pub targets: BTreeMap<String, TargetEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegations: Option<Delegations>,
    #[serde(default)]
    pub revoked: Vec<RevokedApp>,
}

impl TargetsMetadata {
    fn validate(&self, expected_role: &str) -> Result<()> {
        if self.spec_version != OSI_TUF_SPEC_VERSION {
            return Err(tuf_error("Unsupported TUF specVersion in targets metadata"));
        }
        if self.role != expected_role {
            return Err(tuf_error("Targets metadata role mismatch"));
        }
        check_version(self.version)?;
        parse_rfc3339(&self.expires)?;
        for (path, entry) in &self.targets {
            validate_target_path(path)?;
            if entry.length > MAX_SAFE_INT || !valid_sha(&entry.sha256) {
                return Err(tuf_error("Invalid target entry hash or length"));
            }
            if entry.app_id.is_empty() || entry.app_version.is_empty() {
                return Err(tuf_error("Target entry missing appId or appVersion"));
            }
            validate_tier(&entry.tier)?;
        }
        if let Some(delegations) = &self.delegations {
            let mut decoded = BTreeMap::new();
            for (id, pk_hex) in &delegations.keys {
                if id.is_empty() {
                    return Err(tuf_error("Empty delegated keyId"));
                }
                decoded.insert(id.as_str(), decode_pubkey_hex(pk_hex)?);
            }
            let mut seen_roles = HashSet::new();
            for role in &delegations.roles {
                if role.name.is_empty()
                    || role.name == "targets"
                    || role.name == "root"
                    || role.name == "snapshot"
                    || role.name == "timestamp"
                    || !seen_roles.insert(role.name.as_str())
                {
                    return Err(tuf_error("Invalid or duplicate delegated role name"));
                }
                if role.prefixes.is_empty() {
                    return Err(tuf_error("Delegated role must specify at least one prefix"));
                }
                for prefix in &role.prefixes {
                    if prefix.is_empty()
                        || prefix.starts_with('/')
                        || prefix.contains('\\')
                        || prefix.contains("..")
                        || prefix.chars().any(char::is_control)
                    {
                        return Err(tuf_error("Unsafe delegation prefix in TUF targets"));
                    }
                }
                let spec = RoleSpec {
                    key_ids: role.key_ids.clone(),
                    threshold: role.threshold,
                };
                validate_role_spec(&spec, &decoded)?;
            }
        }
        for rev in &self.revoked {
            if rev.app_id.is_empty() {
                return Err(tuf_error("Revocation entry missing appId"));
            }
        }
        Ok(())
    }
}

/// Version & SHA-256 hash pinned in `snapshot.json` or `timestamp.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotFileMeta {
    pub version: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
}

impl SnapshotFileMeta {
    fn validate(&self) -> Result<()> {
        check_version(self.version)?;
        if !valid_sha(&self.sha256) {
            return Err(tuf_error("Invalid SHA-256 in snapshot/timestamp metadata"));
        }
        if let Some(len) = self.length
            && len > MAX_SAFE_INT
        {
            return Err(tuf_error("Invalid length in snapshot/timestamp metadata"));
        }
        Ok(())
    }

    fn verify_bytes(&self, bytes: &[u8], actual_version: u64, msg: &'static str) -> Result<()> {
        if actual_version != self.version {
            return Err(tuf_error(msg));
        }
        if let Some(expected_len) = self.length
            && bytes.len() as u64 != expected_len
        {
            return Err(tuf_error(msg));
        }
        if sha256_hex(bytes) != self.sha256 {
            return Err(tuf_error(msg));
        }
        Ok(())
    }
}

/// TUF `snapshot.json` signed payload (mix-and-match protection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotMetadata {
    pub spec_version: String,
    pub role: String,
    pub version: u64,
    pub expires: String,
    /// Exact pinned versions & SHA-256 digests (`"targets.json"` + optional `"<role>.json"`).
    pub meta: BTreeMap<String, SnapshotFileMeta>,
}

impl SnapshotMetadata {
    fn validate(&self) -> Result<()> {
        if self.spec_version != OSI_TUF_SPEC_VERSION {
            return Err(tuf_error("Unsupported TUF specVersion in snapshot metadata"));
        }
        if self.role != "snapshot" {
            return Err(tuf_error("Snapshot metadata must declare role \"snapshot\""));
        }
        check_version(self.version)?;
        parse_rfc3339(&self.expires)?;
        if !self.meta.contains_key("targets.json") {
            return Err(tuf_error("Snapshot metadata must pin targets.json"));
        }
        for file_meta in self.meta.values() {
            file_meta.validate()?;
        }
        Ok(())
    }
}

/// TUF `timestamp.json` signed payload (24h TTL freeze-attack protection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimestampMetadata {
    pub spec_version: String,
    pub role: String,
    pub version: u64,
    pub expires: String,
    /// Exact pinned `snapshot.json` version and SHA-256.
    pub snapshot: SnapshotFileMeta,
}

impl TimestampMetadata {
    fn validate(&self) -> Result<()> {
        if self.spec_version != OSI_TUF_SPEC_VERSION {
            return Err(tuf_error("Unsupported TUF specVersion in timestamp metadata"));
        }
        if self.role != "timestamp" {
            return Err(tuf_error("Timestamp metadata must declare role \"timestamp\""));
        }
        check_version(self.version)?;
        parse_rfc3339(&self.expires)?;
        self.snapshot.validate()
    }
}

// -------------------------------------------------------------------------------------------------
// Persisted Rollback Checkpoint & Institutional Update Site Config
// -------------------------------------------------------------------------------------------------

/// Persisted local TUF verification state preventing rollback and version equivocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TufCheckpoint {
    pub root_version: u64,
    pub root_fingerprint: String,
    pub timestamp_version: u64,
    pub timestamp_sha256: String,
    pub snapshot_version: u64,
    pub snapshot_sha256: String,
    pub targets_version: u64,
    pub targets_sha256: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub delegated_versions: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub delegated_sha256: BTreeMap<String, String>,
}

impl TufCheckpoint {
    /// Validate that a loaded checkpoint is well-formed (defending against tampered state files).
    pub fn validate(&self) -> Result<()> {
        check_version(self.root_version)?;
        check_version(self.timestamp_version)?;
        check_version(self.snapshot_version)?;
        check_version(self.targets_version)?;
        if !valid_sha(&self.root_fingerprint)
            || !valid_sha(&self.timestamp_sha256)
            || !valid_sha(&self.snapshot_sha256)
            || !valid_sha(&self.targets_sha256)
        {
            return Err(tuf_error("Malformed TUF checkpoint state"));
        }
        for (role, &ver) in &self.delegated_versions {
            if role.is_empty() {
                return Err(tuf_error("Malformed delegated role in TUF checkpoint"));
            }
            check_version(ver)?;
        }
        for (role, sha) in &self.delegated_sha256 {
            if role.is_empty() || !valid_sha(sha) || !self.delegated_versions.contains_key(role) {
                return Err(tuf_error("Malformed delegated SHA-256 in TUF checkpoint"));
            }
        }
        Ok(())
    }
}

/// Configuration for an official or institutional / private OSI Update Site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSiteConfig {
    /// Base HTTPS URL of the update site (e.g. `https://registry.lab.edu/osi`).
    pub url: String,
    /// Pinned SHA-256 fingerprint of the site's initial canonical [`RootMetadata`].
    pub pinned_root_fingerprint: String,
    /// App tiers permitted from this update site (subset of `["A", "B", "C"]`).
    pub allow_tiers: Vec<String>,
}

impl UpdateSiteConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.url.starts_with("https://") || self.url.len() <= "https://".len() {
            return Err(tuf_error("UpdateSiteConfig URL must use https://"));
        }
        if !valid_sha(&self.pinned_root_fingerprint) {
            return Err(tuf_error(
                "UpdateSiteConfig pinnedRootFingerprint must be a 64-char lowercase SHA-256 hex",
            ));
        }
        if self.allow_tiers.is_empty() {
            return Err(tuf_error(
                "UpdateSiteConfig must allow at least one tier",
            ));
        }
        for tier in &self.allow_tiers {
            validate_tier(tier)?;
        }
        Ok(())
    }

    pub fn allows_tier(&self, tier: &str) -> bool {
        self.allow_tiers.iter().any(|t| t == tier)
    }
}

// -------------------------------------------------------------------------------------------------
// Threshold Signature Verification & Root Key Rotation
// -------------------------------------------------------------------------------------------------

/// Verify that `signatures` contains at least `role.threshold` valid Ed25519 signatures from
/// **distinct** authorized keys (deduplicating both `keyId` and underlying 32-byte public key).
pub fn verify_threshold_signatures(
    payload_bytes: &[u8],
    signatures: &[TufSignature],
    keys: &BTreeMap<String, String>,
    role: &RoleSpec,
) -> Result<()> {
    if role.threshold == 0 {
        return Err(tuf_error("TUF role threshold must be at least 1"));
    }
    let authorized_ids: HashSet<&str> = role.key_ids.iter().map(String::as_str).collect();
    let mut valid_key_ids: HashSet<&str> = HashSet::new();
    let mut valid_pubkeys: HashSet<[u8; 32]> = HashSet::new();

    for sig in signatures {
        if !authorized_ids.contains(sig.key_id.as_str()) {
            continue;
        }
        if valid_key_ids.contains(sig.key_id.as_str()) {
            // Duplicate keyId never counts twice toward threshold.
            continue;
        }
        let Some(pubkey_hex) = keys.get(&sig.key_id) else {
            continue;
        };
        let Ok(pubkey) = decode_pubkey_hex(pubkey_hex) else {
            continue;
        };
        if valid_pubkeys.contains(&pubkey) {
            // Two distinct keyIds aliasing the same public key cannot bypass threshold.
            continue;
        }
        if verify_ed25519(&pubkey, payload_bytes, &sig.sig_hex).is_ok() {
            valid_key_ids.insert(sig.key_id.as_str());
            valid_pubkeys.insert(pubkey);
        }
    }

    if valid_pubkeys.len() < role.threshold as usize {
        return Err(tuf_error(
            "Insufficient valid distinct signatures to meet TUF role threshold",
        ));
    }
    Ok(())
}

/// Verify a single-step chained TUF root key rotation (`old_root.version + 1`).
///
/// The candidate `new_root` MUST:
/// 1. Have `version == old_root.version + 1` and pass schema/key validation.
/// 2. Satisfy `old_root`'s `root` role threshold (using `old_root.keys`).
/// 3. Satisfy `new_root`'s `root` role threshold (using `new_root.signed.keys`).
/// 4. Not be expired (`now <= new_root.signed.expires`).
pub fn verify_root_rotation(
    old_root: &RootMetadata,
    new_root: &SignedMetadata<RootMetadata>,
    now: OffsetDateTime,
) -> Result<RootMetadata> {
    let rotated = verify_root_rotation_step(old_root, new_root)?;
    check_not_expired(&rotated.expires, now, "Rotated TUF root metadata is expired")?;
    Ok(rotated)
}

/// Verify one root rotation step without checking intermediate expiry (per TUF spec 5.3.10,
/// expiry is checked on the final root after walking the entire chain).
fn verify_root_rotation_step(
    old_root: &RootMetadata,
    new_root: &SignedMetadata<RootMetadata>,
) -> Result<RootMetadata> {
    old_root.validate()?;
    new_root.signed.validate()?;

    let expected_version = old_root
        .version
        .checked_add(1)
        .ok_or_else(|| tuf_error("Root version overflow"))?;
    if new_root.signed.version != expected_version {
        return Err(tuf_error(
            "Chained root rotation must increment version by exactly 1",
        ));
    }

    let payload = new_root.signed_canonical_bytes()?;

    // Must satisfy OLD root threshold.
    verify_threshold_signatures(&payload, &new_root.signatures, &old_root.keys, &old_root.roles.root)?;
    // Must ALSO satisfy NEW root threshold.
    verify_threshold_signatures(
        &payload,
        &new_root.signatures,
        &new_root.signed.keys,
        &new_root.signed.roles.root,
    )?;

    Ok(new_root.signed.clone())
}

/// Check whether a publisher delegation `prefix` authorizes an `app_id` (used for both
/// delegated target entries and delegated revocation entries).
///
/// - Path-namespace prefix (ending with `/`, e.g. `"pub-a/"`): requires `app_id` to equal
///   `"pub-a"`, start with `"pub-a-"`, or start with `"pub-a/"`.
/// - Delimited app-ID prefix (ending with `-`, `.`, or `_`, e.g. `"pub-a-"` or `"org.lab."`):
///   requires `app_id` to start with `prefix` and have a non-empty suffix.
/// - Bare app-ID prefix (no trailing delimiter, e.g. `"pub-a"`): requires `app_id == prefix` OR
///   an immediate namespace delimiter (`-`, `.`, `/`, `_`) after `prefix` so `"pub"` can never
///   match unrelated publishers like `"public-core"` or `"publisher-b"`.
pub fn delegation_prefix_allows_app_id(prefix: &str, app_id: &str) -> bool {
    if prefix.is_empty()
        || prefix.starts_with('/')
        || prefix.contains('\\')
        || prefix.contains("..")
        || prefix.chars().any(char::is_control)
        || app_id.is_empty()
        || app_id.starts_with('/')
        || app_id.contains('\\')
        || app_id.contains("..")
        || app_id.chars().any(char::is_control)
    {
        return false;
    }
    if let Some(stem) = prefix.strip_suffix('/') {
        if stem.is_empty() {
            return false;
        }
        app_id == stem
            || app_id.starts_with(&format!("{stem}-"))
            || app_id.starts_with(prefix)
    } else if prefix.ends_with(['-', '.', '_']) {
        app_id.starts_with(prefix) && app_id.len() > prefix.len()
    } else {
        app_id == prefix
            || app_id
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(['-', '.', '/', '_']))
    }
}

/// Check whether a publisher delegation `prefix` authorizes both `path` and `app_id`.
///
/// - Path-namespace prefix (ending with `/`, e.g. `"pub-a/"`): requires `path` to start with
///   `"pub-a/"` AND `app_id` to satisfy [`delegation_prefix_allows_app_id`].
/// - App-ID prefix (no trailing `/`): requires BOTH `app_id` and `path` to match `prefix` on a
///   delimiter boundary (`-`, `.`, `/`, `_`) or exact match.
pub fn delegation_prefix_allows(prefix: &str, path: &str, app_id: &str) -> bool {
    if validate_target_path(path).is_err() || !delegation_prefix_allows_app_id(prefix, app_id) {
        return false;
    }
    if prefix.ends_with(['/', '-', '.', '_']) {
        path.starts_with(prefix) && path.len() > prefix.len()
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(['-', '.', '/', '_']))
    }
}

// -------------------------------------------------------------------------------------------------
// TUF Verifier & Verified Repository
// -------------------------------------------------------------------------------------------------

/// Raw metadata documents fetched from a TUF repository or local bundle directory.
#[derive(Debug, Clone)]
pub struct TufRawBundle<'a> {
    /// Optional ordered root rotation chain `[v_{n+1}, v_{n+2}, ...]`. May be empty if root did not rotate.
    pub root_chain: Vec<&'a [u8]>,
    pub timestamp: &'a [u8],
    pub snapshot: &'a [u8],
    pub targets: &'a [u8],
    /// Optional delegated publisher targets keyed by delegated role name.
    pub delegated_targets: BTreeMap<String, &'a [u8]>,
}

impl<'a> TufRawBundle<'a> {
    /// Construct a bundle with no root rotation and no delegated targets.
    pub fn new(timestamp: &'a [u8], snapshot: &'a [u8], targets: &'a [u8]) -> Self {
        Self {
            root_chain: Vec::new(),
            timestamp,
            snapshot,
            targets,
            delegated_targets: BTreeMap::new(),
        }
    }

    /// Attach a root rotation chain `[root_{n+1}, ..., root_m]`.
    pub fn with_root_chain(mut self, chain: Vec<&'a [u8]>) -> Self {
        self.root_chain = chain;
        self
    }

    /// Attach a delegated publisher targets document for `role_name`.
    pub fn with_delegated(mut self, role_name: impl Into<String>, raw_json: &'a [u8]) -> Self {
        self.delegated_targets.insert(role_name.into(), raw_json);
        self
    }
}

/// Policy options for [`TufVerifier`] bundle verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufVerifyOptions {
    /// Maximum allowed lifetime (`timestamp.expires - now`) in seconds.
    /// Defaults to `Some(DEFAULT_TIMESTAMP_TTL_SECS)` (86,400 s = 24 h) so excessively
    /// long-lived timestamps (freeze attacks) fail closed by default. Callers may explicitly
    /// tighten or relax (`None` / larger value) this limit.
    pub max_timestamp_ttl_secs: Option<i64>,
}

impl Default for TufVerifyOptions {
    fn default() -> Self {
        Self {
            max_timestamp_ttl_secs: Some(DEFAULT_TIMESTAMP_TTL_SECS),
        }
    }
}

/// Stateful TUF verifier anchored on a trusted root (and optional institutional Update Site).
#[derive(Debug, Clone)]
pub struct TufVerifier {
    root: RootMetadata,
    update_site: Option<UpdateSiteConfig>,
    options: TufVerifyOptions,
}

impl TufVerifier {
    /// Initialize from a trusted signed `root.json` envelope (verifying schema & self-signatures).
    pub fn new(trusted_root: SignedMetadata<RootMetadata>) -> Result<Self> {
        trusted_root.signed.validate()?;
        let payload = trusted_root.signed_canonical_bytes()?;
        verify_threshold_signatures(
            &payload,
            &trusted_root.signatures,
            &trusted_root.signed.keys,
            &trusted_root.signed.roles.root,
        )?;
        Ok(Self {
            root: trusted_root.signed,
            update_site: None,
            options: TufVerifyOptions::default(),
        })
    }

    /// Parse and initialize from raw `root.json` bytes.
    pub fn from_root_bytes(root_bytes: &[u8]) -> Result<Self> {
        let signed: SignedMetadata<RootMetadata> =
            serde_json::from_slice(root_bytes).map_err(|_| tuf_error("Malformed root.json"))?;
        Self::new(signed)
    }

    /// Initialize for an institutional or private Update Site, verifying that `initial_root`
    /// matches [`UpdateSiteConfig::pinned_root_fingerprint`].
    pub fn for_update_site(
        site: UpdateSiteConfig,
        initial_root: SignedMetadata<RootMetadata>,
    ) -> Result<Self> {
        site.validate()?;
        let verifier = Self::new(initial_root)?;
        let actual_fp = verifier.root.fingerprint()?;
        if actual_fp != site.pinned_root_fingerprint {
            return Err(tuf_error(
                "Root metadata fingerprint does not match UpdateSiteConfig pin",
            ));
        }
        Ok(Self {
            update_site: Some(site),
            ..verifier
        })
    }

    /// Replace verification policy options (e.g. to tighten or relax `max_timestamp_ttl_secs`).
    pub fn with_options(mut self, options: TufVerifyOptions) -> Self {
        self.options = options;
        self
    }

    /// Current verification policy options.
    pub fn options(&self) -> &TufVerifyOptions {
        &self.options
    }

    /// Enforce an upper bound on `timestamp.expires - now` (e.g. [`DEFAULT_TIMESTAMP_TTL_SECS`]).
    pub fn with_max_timestamp_ttl_secs(mut self, max_ttl_secs: i64) -> Self {
        self.options.max_timestamp_ttl_secs = Some(max_ttl_secs);
        self
    }

    /// Current trusted root metadata.
    pub fn root(&self) -> &RootMetadata {
        &self.root
    }

    /// Associated Update Site policy, if configured.
    pub fn update_site(&self) -> Option<&UpdateSiteConfig> {
        self.update_site.as_ref()
    }

    /// Export the active `targets` role public keys as `keyId -> [u8; 32]` for interoperability
    /// with [`crate::manifest::Registry::verify`].
    pub fn targets_trusted_keys(&self) -> Result<crate::manifest::TrustedKeys> {
        let all = self.root.decoded_keys()?;
        let mut out = BTreeMap::new();
        for key_id in &self.root.roles.targets.key_ids {
            if let Some(pk) = all.get(key_id) {
                out.insert(key_id.clone(), *pk);
            }
        }
        Ok(out)
    }

    /// Rotate the trusted root by one version (`old + 1`), verifying BOTH old and new thresholds.
    pub fn rotate_root(
        &mut self,
        new_root: &SignedMetadata<RootMetadata>,
        now: OffsetDateTime,
    ) -> Result<()> {
        let rotated = verify_root_rotation(&self.root, new_root, now)?;
        self.root = rotated;
        Ok(())
    }

    /// Walk a sequential root rotation chain `[v_{n+1}, ..., v_m]` atomically (no partial mutation
    /// on failure).
    pub fn verify_root_chain(
        &mut self,
        chain: &[SignedMetadata<RootMetadata>],
        now: OffsetDateTime,
    ) -> Result<()> {
        let mut current = self.root.clone();
        for next in chain {
            current = verify_root_rotation_step(&current, next)?;
        }
        check_not_expired(&current.expires, now, "TUF root metadata is expired")?;
        self.root = current;
        Ok(())
    }

    /// Verify a detached signature file (e.g. `registry.json.sig`) against the active `targets`
    /// threshold keys.
    pub fn verify_detached_signature(
        &self,
        data: &[u8],
        detached: &DetachedSignature,
    ) -> Result<()> {
        if detached.schema_version != OSI_DETACHED_SIG_SCHEMA {
            return Err(tuf_error("Unsupported detached signature schemaVersion"));
        }
        if detached.file.is_empty() {
            return Err(tuf_error("Detached signature missing file name"));
        }
        if data.len() as u64 != detached.length || sha256_hex(data) != detached.sha256 {
            return Err(tuf_error(
                "Detached signature digest or length does not match payload",
            ));
        }
        verify_threshold_signatures(
            data,
            &detached.signatures,
            &self.root.keys,
            &self.root.roles.targets,
        )
    }

    /// Verify a complete TUF metadata bundle using the current UTC clock against an optional
    /// prior [`TufCheckpoint`].
    pub fn verify_bundle(
        &mut self,
        bundle: &TufRawBundle<'_>,
        previous: Option<&TufCheckpoint>,
    ) -> Result<(VerifiedTufRepository, TufCheckpoint)> {
        self.verify_bundle_at(bundle, previous, OffsetDateTime::now_utc())
    }

    /// Verify a complete TUF metadata bundle at explicit UTC timestamp `now` against an optional
    /// prior [`TufCheckpoint`]. Returns the verified repository and the updated checkpoint.
    ///
    /// On any failure, `self.root` is left unchanged.
    pub fn verify_bundle_at(
        &mut self,
        bundle: &TufRawBundle<'_>,
        previous: Option<&TufCheckpoint>,
        now: OffsetDateTime,
    ) -> Result<(VerifiedTufRepository, TufCheckpoint)> {
        if let Some(prev) = previous {
            prev.validate()?;
        }

        // 1. Walk optional root rotation chain without mutating `self.root` until fully verified.
        let mut candidate_root = self.root.clone();
        for raw_root in &bundle.root_chain {
            let signed_root: SignedMetadata<RootMetadata> = serde_json::from_slice(raw_root)
                .map_err(|_| tuf_error("Malformed rotated root.json"))?;
            candidate_root = verify_root_rotation_step(&candidate_root, &signed_root)?;
        }
        check_not_expired(&candidate_root.expires, now, "TUF root metadata is expired")?;
        let root_fingerprint = candidate_root.fingerprint()?;

        if let Some(prev) = previous {
            if candidate_root.version < prev.root_version {
                return Err(tuf_error("TUF root version rollback rejected"));
            }
            if candidate_root.version == prev.root_version
                && root_fingerprint != prev.root_fingerprint
            {
                return Err(tuf_error(
                    "TUF root equivocation detected at same version",
                ));
            }
        }

        // 2. Verify timestamp.json (threshold, expiry, TTL cap, rollback & equivocation).
        let timestamp_env: SignedMetadata<TimestampMetadata> =
            serde_json::from_slice(bundle.timestamp)
                .map_err(|_| tuf_error("Malformed timestamp.json"))?;
        timestamp_env.signed.validate()?;
        verify_threshold_signatures(
            &timestamp_env.signed_canonical_bytes()?,
            &timestamp_env.signatures,
            &candidate_root.keys,
            &candidate_root.roles.timestamp,
        )?;
        let ts_expires = check_not_expired(
            &timestamp_env.signed.expires,
            now,
            "TUF timestamp metadata is expired",
        )?;
        if let Some(max_ttl) = self.options.max_timestamp_ttl_secs
            && ts_expires - now > time::Duration::seconds(max_ttl)
        {
            return Err(tuf_error(
                "TUF timestamp expiry exceeds maximum allowed TTL",
            ));
        }
        let timestamp_sha256 = sha256_hex(&timestamp_env.canonical_bytes()?);
        if let Some(prev) = previous {
            if timestamp_env.signed.version < prev.timestamp_version {
                return Err(tuf_error("TUF timestamp version rollback rejected"));
            }
            if timestamp_env.signed.version == prev.timestamp_version
                && timestamp_sha256 != prev.timestamp_sha256
            {
                return Err(tuf_error(
                    "TUF timestamp equivocation detected at same version",
                ));
            }
        }

        // 3. Verify snapshot.json (pinned by timestamp, threshold, expiry, rollback).
        let snapshot_env: SignedMetadata<SnapshotMetadata> =
            serde_json::from_slice(bundle.snapshot)
                .map_err(|_| tuf_error("Malformed snapshot.json"))?;
        snapshot_env.signed.validate()?;
        timestamp_env.signed.snapshot.verify_bytes(
            bundle.snapshot,
            snapshot_env.signed.version,
            "Snapshot metadata does not match timestamp pin",
        )?;
        verify_threshold_signatures(
            &snapshot_env.signed_canonical_bytes()?,
            &snapshot_env.signatures,
            &candidate_root.keys,
            &candidate_root.roles.snapshot,
        )?;
        check_not_expired(
            &snapshot_env.signed.expires,
            now,
            "TUF snapshot metadata is expired",
        )?;
        let snapshot_sha256 = sha256_hex(bundle.snapshot);
        if let Some(prev) = previous {
            if snapshot_env.signed.version < prev.snapshot_version {
                return Err(tuf_error("TUF snapshot version rollback rejected"));
            }
            if snapshot_env.signed.version == prev.snapshot_version
                && snapshot_sha256 != prev.snapshot_sha256
            {
                return Err(tuf_error(
                    "TUF snapshot equivocation detected at same version",
                ));
            }
        }

        // 4. Verify targets.json (pinned by snapshot, threshold, expiry, rollback).
        let targets_env: SignedMetadata<TargetsMetadata> =
            serde_json::from_slice(bundle.targets)
                .map_err(|_| tuf_error("Malformed targets.json"))?;
        targets_env.signed.validate("targets")?;
        let targets_pin = snapshot_env
            .signed
            .meta
            .get("targets.json")
            .ok_or_else(|| tuf_error("Snapshot metadata missing targets.json pin"))?;
        targets_pin.verify_bytes(
            bundle.targets,
            targets_env.signed.version,
            "Targets metadata does not match snapshot pin",
        )?;
        verify_threshold_signatures(
            &targets_env.signed_canonical_bytes()?,
            &targets_env.signatures,
            &candidate_root.keys,
            &candidate_root.roles.targets,
        )?;
        check_not_expired(
            &targets_env.signed.expires,
            now,
            "TUF targets metadata is expired",
        )?;
        let targets_sha256 = sha256_hex(bundle.targets);
        if let Some(prev) = previous {
            if targets_env.signed.version < prev.targets_version {
                return Err(tuf_error("TUF targets version rollback rejected"));
            }
            if targets_env.signed.version == prev.targets_version
                && targets_sha256 != prev.targets_sha256
            {
                return Err(tuf_error(
                    "TUF targets equivocation detected at same version",
                ));
            }
        }

        // 5. Verify EVERY delegated metadata file pinned in `snapshot.meta` AND enforce that
        //    EVERY delegated role declared in `targets.delegations.roles` is pinned in
        //    `snapshot.meta` (so a compromised online 1-of-1 `snapshot` key can NEVER omit a
        //    declared delegated role to suppress its revocations), plus verify every supplied
        //    entry in `bundle.delegated_targets`.
        let mut delegated_verified = BTreeMap::new();
        let mut delegated_versions = previous
            .map(|p| p.delegated_versions.clone())
            .unwrap_or_default();
        let mut delegated_sha256 = previous
            .map(|p| p.delegated_sha256.clone())
            .unwrap_or_default();
        let mut verified_bundle_keys: HashSet<String> = HashSet::new();

        for (meta_path, pin) in &snapshot_env.signed.meta {
            if meta_path == "targets.json" {
                continue;
            }
            let role_name = parse_delegated_snapshot_meta_path(meta_path)?;
            let (bundle_key, raw_delegated) = if let Some(raw) = bundle.delegated_targets.get(role_name) {
                (role_name.to_owned(), *raw)
            } else if let Some(raw) = bundle.delegated_targets.get(meta_path.as_str()) {
                (meta_path.clone(), *raw)
            } else {
                return Err(tuf_error(
                    "Snapshot-pinned delegated targets metadata is missing from bundle",
                ));
            };
            let delegated_meta = verify_delegated_role_bytes(
                &targets_env.signed,
                pin,
                role_name,
                raw_delegated,
                previous.and_then(|p| p.delegated_versions.get(role_name).copied()),
                previous.and_then(|p| p.delegated_sha256.get(role_name).map(String::as_str)),
                now,
            )?;
            if delegated_verified.contains_key(role_name) {
                return Err(tuf_error(
                    "Duplicate delegated role entry pinned in snapshot metadata",
                ));
            }
            verified_bundle_keys.insert(bundle_key);
            delegated_versions.insert(role_name.to_owned(), delegated_meta.version);
            delegated_sha256.insert(role_name.to_owned(), sha256_hex(raw_delegated));
            delegated_verified.insert(role_name.to_owned(), delegated_meta);
        }

        // Enforce completeness against `targets.delegations`: a 1-of-1 `snapshot` key must not
        // drop any delegated role declared by 2-of-3 `targets.json`.
        if let Some(delegations) = &targets_env.signed.delegations {
            for role in &delegations.roles {
                if !delegated_verified.contains_key(&role.name) {
                    return Err(tuf_error(
                        "Declared delegated role is missing from snapshot metadata",
                    ));
                }
            }
        }

        // Reject any extra unpinned delegated targets documents supplied in `bundle.delegated_targets`.
        for supplied_key in bundle.delegated_targets.keys() {
            if !verified_bundle_keys.contains(supplied_key) {
                return Err(tuf_error(
                    "Delegated targets file is not pinned in snapshot metadata",
                ));
            }
        }

        // Commit root update only after the entire TUF bundle verified cleanly.
        self.root = candidate_root.clone();

        let checkpoint = TufCheckpoint {
            root_version: candidate_root.version,
            root_fingerprint,
            timestamp_version: timestamp_env.signed.version,
            timestamp_sha256,
            snapshot_version: snapshot_env.signed.version,
            snapshot_sha256,
            targets_version: targets_env.signed.version,
            targets_sha256,
            delegated_versions,
            delegated_sha256,
        };

        let verified = VerifiedTufRepository {
            root: candidate_root,
            timestamp: timestamp_env.signed,
            snapshot: snapshot_env.signed,
            targets: targets_env.signed,
            delegated_targets: delegated_verified,
            update_site: self.update_site.clone(),
        };

        Ok((verified, checkpoint))
    }

    /// Verify a TUF bundle against a file-locked persistent checkpoint on disk.
    pub fn verify_bundle_with_state_at(
        &mut self,
        bundle: &TufRawBundle<'_>,
        state_path: &Path,
        now: OffsetDateTime,
    ) -> Result<VerifiedTufRepository> {
        let parent = state_path.parent().ok_or_else(OsiError::path)?;
        reject_link(parent)?;
        fs::create_dir_all(parent)?;
        reject_link(parent)?;
        let lock_path = state_path.with_extension("lock");
        let guard = crate::vault::open_lock_nofollow(&lock_path)?;
        FileExt::lock_exclusive(&guard)?;

        let previous = if let Some(raw_state) =
            crate::vault::read_regular_nofollow(state_path, 512 * 1024)?
        {
            let loaded: TufCheckpoint = serde_json::from_slice(&raw_state)
                .map_err(|_| tuf_error("Malformed TUF checkpoint state file"))?;
            loaded.validate()?;
            Some(loaded)
        } else {
            None
        };

        let (verified, next_checkpoint) = self.verify_bundle_at(bundle, previous.as_ref(), now)?;
        atomic_write(state_path, canonical_json(&next_checkpoint)?.as_bytes())?;
        Ok(verified)
    }

    /// Verify a TUF bundle using the current UTC clock and a persistent checkpoint file.
    pub fn verify_bundle_with_state(
        &mut self,
        bundle: &TufRawBundle<'_>,
        state_path: &Path,
    ) -> Result<VerifiedTufRepository> {
        self.verify_bundle_with_state_at(bundle, state_path, OffsetDateTime::now_utc())
    }
}

fn parse_delegated_snapshot_meta_path(meta_path: &str) -> Result<&str> {
    if meta_path.is_empty()
        || meta_path.starts_with('/')
        || meta_path.contains('\\')
        || meta_path.contains("..")
        || meta_path.chars().any(char::is_control)
    {
        return Err(tuf_error("Unsafe delegated metadata path in snapshot.meta"));
    }
    let stripped = meta_path.strip_prefix("delegations/").unwrap_or(meta_path);
    let role_name = stripped
        .strip_suffix(".json")
        .ok_or_else(|| tuf_error("Delegated metadata path in snapshot.meta must end with .json"))?;
    if role_name.is_empty()
        || role_name.contains('/')
        || role_name == "targets"
        || role_name == "root"
        || role_name == "snapshot"
        || role_name == "timestamp"
    {
        return Err(tuf_error("Invalid delegated role path in snapshot.meta"));
    }
    Ok(role_name)
}

fn verify_delegated_role_bytes(
    parent_targets: &TargetsMetadata,
    pin: &SnapshotFileMeta,
    role_name: &str,
    raw_bytes: &[u8],
    previous_version: Option<u64>,
    previous_sha256: Option<&str>,
    now: OffsetDateTime,
) -> Result<TargetsMetadata> {
    let delegations = parent_targets
        .delegations
        .as_ref()
        .ok_or_else(|| tuf_error("Top-level targets metadata defines no delegations"))?;
    let role = delegations
        .roles
        .iter()
        .find(|r| r.name == role_name)
        .ok_or_else(|| tuf_error("Delegated publisher role not declared in targets metadata"))?;

    let env: SignedMetadata<TargetsMetadata> = serde_json::from_slice(raw_bytes)
        .map_err(|_| tuf_error("Malformed delegated targets metadata"))?;
    env.signed.validate(role_name)?;

    pin.verify_bytes(
        raw_bytes,
        env.signed.version,
        "Delegated targets metadata does not match snapshot pin",
    )?;

    let role_spec = RoleSpec {
        key_ids: role.key_ids.clone(),
        threshold: role.threshold,
    };
    verify_threshold_signatures(
        &env.signed_canonical_bytes()?,
        &env.signatures,
        &delegations.keys,
        &role_spec,
    )?;

    check_not_expired(
        &env.signed.expires,
        now,
        "Delegated publisher targets metadata is expired",
    )?;

    if let Some(prev_ver) = previous_version {
        if env.signed.version < prev_ver {
            return Err(tuf_error("Delegated targets version rollback rejected"));
        }
        if env.signed.version == prev_ver
            && previous_sha256.is_some_and(|prev_sha| prev_sha != sha256_hex(raw_bytes))
        {
            return Err(tuf_error(
                "Delegated targets equivocation detected at same version",
            ));
        }
    }

    // Enforce publisher prefix restriction on EVERY target in the delegated metadata.
    for (path, entry) in &env.signed.targets {
        let allowed = role
            .prefixes
            .iter()
            .any(|prefix| delegation_prefix_allows(prefix, path, &entry.app_id));
        if !allowed {
            return Err(tuf_error(
                "Delegated publisher target violates authorized prefix restriction",
            ));
        }
    }

    // Enforce publisher prefix restriction on EVERY revocation entry in the delegated metadata.
    for rev in &env.signed.revoked {
        let allowed = role
            .prefixes
            .iter()
            .any(|prefix| delegation_prefix_allows_app_id(prefix, &rev.app_id));
        if !allowed {
            return Err(tuf_error(
                "Delegated publisher revocation violates authorized prefix restriction",
            ));
        }
    }

    Ok(env.signed)
}

/// Verified snapshot of a TUF repository ready for target resolution, revocation checks, and
/// artifact integrity verification.
#[derive(Debug, Clone)]
pub struct VerifiedTufRepository {
    pub root: RootMetadata,
    pub timestamp: TimestampMetadata,
    pub snapshot: SnapshotMetadata,
    pub targets: TargetsMetadata,
    pub delegated_targets: BTreeMap<String, TargetsMetadata>,
    pub update_site: Option<UpdateSiteConfig>,
}

impl VerifiedTufRepository {
    /// Returns `true` if `(app_id, app_version)` is revoked in top-level targets OR any verified
    /// delegated publisher targets metadata.
    pub fn is_revoked(&self, app_id: &str, app_version: &str) -> bool {
        if self
            .targets
            .revoked
            .iter()
            .any(|r| r.matches(app_id, app_version))
        {
            return true;
        }
        self.delegated_targets
            .values()
            .any(|dt| dt.revoked.iter().any(|r| r.matches(app_id, app_version)))
    }

    /// Gate app launch against the TUF revocation list.
    pub fn check_launch_allowed(&self, app_id: &str, app_version: &str) -> Result<()> {
        if self.is_revoked(app_id, app_version) {
            return Err(tuf_error(
                "App version is revoked by TUF targets metadata",
            ));
        }
        Ok(())
    }

    /// Look up a target entry by path across top-level targets and verified delegations.
    pub fn find_target(&self, path: &str) -> Option<&TargetEntry> {
        if let Some(entry) = self.targets.targets.get(path) {
            return Some(entry);
        }
        if let Some(delegations) = &self.targets.delegations {
            for role in &delegations.roles {
                if let Some(delegated) = self.delegated_targets.get(&role.name)
                    && let Some(entry) = delegated.targets.get(path)
                {
                    return Some(entry);
                }
                if role.terminating
                    && role
                        .prefixes
                        .iter()
                        .any(|p| path.starts_with(p.as_str()))
                {
                    break;
                }
            }
        }
        None
    }

    /// Verify a downloaded target artifact's revocation status, tier policy, length, and SHA-256.
    pub fn verify_target(&self, path: &str, data: &[u8]) -> Result<&TargetEntry> {
        let entry = self
            .find_target(path)
            .ok_or_else(|| tuf_error("Target path not found in verified TUF metadata"))?;
        self.check_launch_allowed(&entry.app_id, &entry.app_version)?;
        if let Some(site) = &self.update_site
            && !site.allows_tier(&entry.tier)
        {
            return Err(tuf_error(
                "Target app tier is not permitted by UpdateSiteConfig",
            ));
        }
        if data.len() as u64 != entry.length || sha256_hex(data) != entry.sha256 {
            return Err(tuf_error(
                "Target artifact length or SHA-256 does not match TUF metadata",
            ));
        }
        Ok(entry)
    }

    /// Verify an app bundle for installation: checks revocation, matching `app_id` & `app_version`,
    /// UpdateSite tier policy, length, and SHA-256.
    pub fn verify_app_install(
        &self,
        app_id: &str,
        app_version: &str,
        path: &str,
        data: &[u8],
    ) -> Result<&TargetEntry> {
        self.check_launch_allowed(app_id, app_version)?;
        let entry = self.verify_target(path, data)?;
        if entry.app_id != app_id || entry.app_version != app_version {
            return Err(tuf_error(
                "Target metadata appId or appVersion does not match requested app",
            ));
        }
        Ok(entry)
    }
}
