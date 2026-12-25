//! Registry targets are signed as the exact apps array plus version and expiry.
//! Keep optional fields absent while computing the signature.
use crate::{
    ErrorCode, OsiError, Result,
    canonical::{canonical_json, sha256_hex, valid_sha},
    schema_gate::{APP, REGISTRY, closed_schema, validate_contract},
    vault::{atomic_write, open_lock_nofollow, read_regular_nofollow, reject_link},
};
use ed25519_dalek::{Signature, VerifyingKey};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppManifest {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub tier: String,
    pub discipline: String,
    pub engine_owner: String,
    pub runtime: String,
    pub entrypoint: Value,
    pub consumes: Vec<Value>,
    pub produces: Vec<String>,
    pub capabilities: Vec<Capability>,
    pub permissions: Value,
    pub privacy_floor: String,
    pub supported_extensions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skill_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lessons_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conformance_fixtures: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v1_compat: Option<Value>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Capability {
    pub id: String,
    pub tool: String,
    pub description: String,
    pub effect: String,
    pub batch_mode: String,
    pub input_schema: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replays_native: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_map: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
}
pub fn parse_manifest(input: impl AsRef<[u8]>) -> Result<AppManifest> {
    let value: Value = serde_json::from_slice(input.as_ref())?;
    validate_manifest(&value)?;
    Ok(serde_json::from_value(value)?)
}
pub fn validate_manifest(value: &Value) -> Result<()> {
    validate_contract(&APP, value)?;
    let mut ids = HashSet::new();
    let mut tools = HashSet::new();
    for cap in value["capabilities"].as_array().unwrap() {
        if !ids.insert(&cap["id"]) || !tools.insert(&cap["tool"]) {
            return Err(OsiError::invalid("Ambiguous capability"));
        }
        closed_schema(&cap["inputSchema"])?;
        if let Some(output) = cap.get("outputSchema") {
            crate::schema_gate::compile(output)?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Registry {
    document: Value,
    version: u64,
    expires: OffsetDateTime,
}
pub fn parse_registry(input: impl AsRef<[u8]>) -> Result<Registry> {
    let document: Value = serde_json::from_slice(input.as_ref())?;
    validate_contract(&REGISTRY, &document)?;
    let signing = &document["signing"];
    let version = signing["targetsVersion"]
        .as_u64()
        .filter(|&v| v <= 9_007_199_254_740_991)
        .ok_or_else(untrusted)?;
    let expires = OffsetDateTime::parse(
        signing["expiresIso"].as_str().ok_or_else(untrusted)?,
        &Rfc3339,
    )
    .map_err(|_| untrusted())?;
    let mut seen = HashSet::new();
    for app in document["apps"].as_array().unwrap() {
        if !seen.insert((&app["id"], &app["version"])) {
            return Err(untrusted());
        }
        for target in app["platforms"].as_object().unwrap().values() {
            target["sizeBytes"]
                .as_u64()
                .filter(|&v| v <= 9_007_199_254_740_991)
                .ok_or_else(untrusted)?;
        }
    }
    Ok(Registry {
        document,
        version,
        expires,
    })
}
fn untrusted() -> OsiError {
    OsiError::new(
        ErrorCode::SignatureVerificationFailed,
        "Untrusted, expired or stale registry target",
    )
}
fn bad_signature() -> OsiError {
    OsiError::new(
        ErrorCode::SignatureVerificationFailed,
        "Signature verification failed",
    )
}

pub fn verify_ed25519(key: &[u8; 32], bytes: &[u8], sig_hex: &str) -> Result<()> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| bad_signature())?;
    let signature = Signature::from_slice(&hex::decode(sig_hex).map_err(|_| bad_signature())?)
        .map_err(|_| bad_signature())?;
    key.verify_strict(bytes, &signature)
        .map_err(|_| bad_signature())
}
pub fn verify_artifact(data: &[u8], expected_sha256: &str, size_bytes: u64) -> Result<()> {
    if data.len() as u64 != size_bytes || sha256_hex(data) != expected_sha256 {
        return Err(untrusted());
    }
    Ok(())
}
pub type TrustedKeys = BTreeMap<String, [u8; 32]>;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegistryCheckpoint {
    targets_version: u64,
    targets_sha256: String,
}

#[derive(Debug)]
pub struct VerifiedRegistry<'a>(&'a Registry);
impl Registry {
    pub fn targets_version(&self) -> u64 {
        self.version
    }
    pub fn targets_bytes(&self) -> Result<Vec<u8>> {
        Ok(canonical_json(&json!({"targetsVersion":self.version,"expiresIso":self.document["signing"]["expiresIso"],"apps":self.document["apps"]}))?.into_bytes())
    }
    /// Explicit state path lets the host supply ~/.osi/registry.state.json or a sandbox.
    /// Enforces a 2-of-N distinct-key threshold whenever `keys.len() >= 2` (matching TUF 2-of-3
    /// `targets` threshold security) and 1-of-1 when a single key is configured.
    pub fn verify(&self, keys: &TrustedKeys, state: &Path) -> Result<VerifiedRegistry<'_>> {
        let default_threshold = if keys.len() >= 2 { 2 } else { 1 };
        self.verify_with_threshold(keys, default_threshold, state)
    }

    /// Verify registry signatures against an explicit `threshold` of distinct `(keyId, pubkey)`
    /// signers, check expiry, and advance the monotonic rollback checkpoint atomically.
    pub fn verify_with_threshold(
        &self,
        keys: &TrustedKeys,
        threshold: usize,
        state: &Path,
    ) -> Result<VerifiedRegistry<'_>> {
        if threshold == 0 || keys.is_empty() || threshold > keys.len() {
            return Err(bad_signature());
        }
        let bytes = self.targets_bytes()?;
        let mut seen_key_ids: HashSet<&str> = HashSet::new();
        let mut seen_pubkeys: HashSet<[u8; 32]> = HashSet::new();
        for s in self.document["signing"]["signatures"]
            .as_array()
            .ok_or_else(bad_signature)?
        {
            let Some(key_id) = s["keyId"].as_str() else {
                continue;
            };
            let Some(sig_hex) = s["sigHex"].as_str() else {
                continue;
            };
            if seen_key_ids.contains(key_id) {
                continue;
            }
            let Some(pubkey) = keys.get(key_id) else {
                continue;
            };
            if seen_pubkeys.contains(pubkey) {
                continue;
            }
            if verify_ed25519(pubkey, &bytes, sig_hex).is_ok() {
                seen_key_ids.insert(key_id);
                seen_pubkeys.insert(*pubkey);
            }
        }
        if seen_pubkeys.len() < threshold {
            return Err(bad_signature());
        }
        let parent = state.parent().ok_or_else(OsiError::path)?;
        reject_link(parent)?;
        fs::create_dir_all(parent)?;
        reject_link(parent)?;
        let lock = state.with_extension("lock");
        let guard = open_lock_nofollow(&lock)?;
        FileExt::lock_exclusive(&guard)?;
        if self.expires <= OffsetDateTime::now_utc() {
            return Err(untrusted());
        }
        let checkpoint = RegistryCheckpoint {
            targets_version: self.version,
            targets_sha256: sha256_hex(&bytes),
        };
        if let Some(raw_state) = read_regular_nofollow(state, 256 * 1024)? {
            let previous: RegistryCheckpoint =
                serde_json::from_slice(&raw_state).map_err(|_| untrusted())?;
            if previous.targets_version == 0
                || !valid_sha(&previous.targets_sha256)
                || self.version < previous.targets_version
                || (self.version == previous.targets_version
                    && previous.targets_sha256 != checkpoint.targets_sha256)
            {
                return Err(untrusted());
            }
        }
        atomic_write(state, canonical_json(&checkpoint)?.as_bytes())?;
        Ok(VerifiedRegistry(self))
    }
}
impl VerifiedRegistry<'_> {
    pub fn apps(&self) -> &[Value] {
        self.0.document["apps"].as_array().unwrap()
    }
    pub fn target(&self, id: &str, version: &str) -> Result<&Value> {
        self.apps()
            .iter()
            .find(|app| app["id"] == id && app["version"] == version && app["revoked"] != true)
            .ok_or_else(untrusted)
    }
    pub fn verify_bundle(
        &self,
        id: &str,
        version: &str,
        platform: &str,
        bytes: &[u8],
    ) -> Result<()> {
        let target = &self.target(id, version)?["platforms"][platform];
        verify_artifact(
            bytes,
            target["sha256"].as_str().ok_or_else(untrusted)?,
            target["sizeBytes"].as_u64().ok_or_else(untrusted)?,
        )
    }
    pub fn verify_manifests(
        &self,
        id: &str,
        version: &str,
        manifest: &[u8],
        tools: &[u8],
    ) -> Result<AppManifest> {
        let target = self.target(id, version)?;
        if target["manifestSha256"] != sha256_hex(manifest)
            || target["toolManifestSha256"] != sha256_hex(tools)
        {
            return Err(untrusted());
        }
        let app = parse_manifest(manifest)?;
        if app.id != id || app.version != version {
            return Err(untrusted());
        }
        Ok(app)
    }
}
