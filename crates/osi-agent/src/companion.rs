//! Opt-in Ed25519 Mobile Companion Pairing & Remote Approval Verification.
//!
//! Security invariants:
//! - Disabled by default and **hard-blocked whenever `StrictOffline` is active**.
//! - Never exposes raw Vault files or image pixels: only opaque approval summaries and Ed25519
//!   signed approve/deny decisions bound to `(approval_id, approved, payload_sha256, nonce)`.
//! - Single-use pairing codes (10-minute expiry) and anti-replay nonce tracking.

use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use osi_core::canonical::{now_iso, sha256_hex, uuid_v7};
use osi_core::{ErrorCode, OsiError, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use time::{Duration as TimeDuration, OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedDevice {
    pub device_id: String,
    pub device_name: String,
    pub public_key_hex: String,
    pub paired_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActivePairingCode {
    code_sha256: String,
    endpoint_hint: String,
    expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompanionStateFile {
    host_secret_hex: String,
    host_public_hex: String,
    devices: Vec<PairedDevice>,
    pending_code: Option<ActivePairingCode>,
    used_nonces: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionStatus {
    pub enabled: bool,
    pub blocked_by_strict_offline: bool,
    pub host_fingerprint: String,
    pub host_public_key_hex: String,
    pub paired_devices: Vec<PairedDevice>,
    pub has_pending_pairing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingChallenge {
    pub pairing_uri: String,
    pub pairing_code: String,
    pub host_fingerprint: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedRemoteApproval {
    pub device_id: String,
    pub approval_id: String,
    pub approved: bool,
    pub payload_sha256: String,
    pub nonce: String,
    pub signature_hex: String,
}

fn state_path(osi_home: &Path) -> PathBuf {
    osi_home.join("companion-pairing.json")
}

fn canonical_approval_message(
    approval_id: &str,
    approved: bool,
    payload_sha256: &str,
    nonce: &str,
) -> Vec<u8> {
    format!("osi.companion.approval/1\n{approval_id}\n{approved}\n{payload_sha256}\n{nonce}")
        .into_bytes()
}

/// Helper used by mobile companion clients and tests to sign an approval decision with Ed25519.
pub fn sign_remote_approval_for_key(
    signing_key: &SigningKey,
    device_id: impl Into<String>,
    approval_id: impl Into<String>,
    approved: bool,
    payload_sha256: impl Into<String>,
    nonce: impl Into<String>,
) -> SignedRemoteApproval {
    use ed25519_dalek::Signer;
    let approval_id = approval_id.into();
    let payload_sha256 = payload_sha256.into();
    let nonce = nonce.into();
    let msg = canonical_approval_message(&approval_id, approved, &payload_sha256, &nonce);
    let sig = signing_key.sign(&msg);
    SignedRemoteApproval {
        device_id: device_id.into(),
        approval_id,
        approved,
        payload_sha256,
        nonce,
        signature_hex: hex::encode(sig.to_bytes()),
    }
}

fn load_or_init_state(osi_home: &Path) -> Result<CompanionStateFile> {
    let path = state_path(osi_home);
    if let Some(bytes) = osi_core::vault::read_regular_nofollow(&path, 512 * 1024)? {
        return Ok(serde_json::from_slice(&bytes)?);
    }
    let mut secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret);
    let sk = SigningKey::from_bytes(&secret);
    let vk = sk.verifying_key();
    let state = CompanionStateFile {
        host_secret_hex: hex::encode(secret),
        host_public_hex: hex::encode(vk.to_bytes()),
        devices: Vec::new(),
        pending_code: None,
        used_nonces: Vec::new(),
    };
    save_state(osi_home, &state)?;
    Ok(state)
}

fn save_state(osi_home: &Path, state: &CompanionStateFile) -> Result<()> {
    let path = state_path(osi_home);
    if let Ok(m) = fs::symlink_metadata(&path) {
        if m.file_type().is_symlink() {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Refusing to overwrite symlinked companion state",
            ));
        }
    }
    fs::create_dir_all(osi_home)?;
    let tmp = osi_home.join(format!(".companion-{}.tmp", uuid_v7()));
    let bytes = serde_json::to_vec_pretty(state)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn host_fingerprint(pub_hex: &str) -> String {
    sha256_hex(pub_hex)[..16].to_owned()
}

pub fn companion_status(osi_home: &Path, strict_offline: bool) -> Result<CompanionStatus> {
    let state = load_or_init_state(osi_home)?;
    Ok(CompanionStatus {
        enabled: !strict_offline && !state.devices.is_empty(),
        blocked_by_strict_offline: strict_offline,
        host_fingerprint: host_fingerprint(&state.host_public_hex),
        host_public_key_hex: state.host_public_hex,
        paired_devices: state.devices,
        has_pending_pairing: !strict_offline && state.pending_code.is_some(),
    })
}

pub fn create_pairing_challenge(
    osi_home: &Path,
    endpoint_hint: &str,
    strict_offline: bool,
) -> Result<PairingChallenge> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode disables mobile companion pairing",
        ));
    }
    let clean_endpoint = endpoint_hint.trim();
    if clean_endpoint.is_empty()
        || clean_endpoint.len() > 256
        || clean_endpoint.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(OsiError::invalid("Invalid companion endpoint hint"));
    }

    let mut state = load_or_init_state(osi_home)?;
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    let pairing_code = hex::encode(raw);
    let expires_at = (OffsetDateTime::now_utc() + TimeDuration::minutes(10))
        .format(&Rfc3339)
        .unwrap_or_else(|_| now_iso());

    state.pending_code = Some(ActivePairingCode {
        code_sha256: sha256_hex(&pairing_code),
        endpoint_hint: clean_endpoint.to_owned(),
        expires_at: expires_at.clone(),
    });
    save_state(osi_home, &state)?;

    let fp = host_fingerprint(&state.host_public_hex);
    let pairing_uri = format!(
        "osi-pair://v1?endpoint={}&hostFp={fp}&code={pairing_code}",
        clean_endpoint
    );
    Ok(PairingChallenge {
        pairing_uri,
        pairing_code,
        host_fingerprint: fp,
        expires_at,
    })
}

pub fn complete_pairing(
    osi_home: &Path,
    pairing_code: &str,
    device_name: &str,
    device_public_key_hex: &str,
    strict_offline: bool,
) -> Result<PairedDevice> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode disables mobile companion pairing",
        ));
    }
    let pub_bytes = hex::decode(device_public_key_hex.trim())
        .map_err(|_| OsiError::invalid("Invalid Ed25519 device public key hex"))?;
    let key_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| OsiError::invalid("Ed25519 device public key must be 32 bytes"))?;
    let _ = VerifyingKey::from_bytes(&key_arr)
        .map_err(|_| OsiError::invalid("Malformed Ed25519 device public key"))?;

    let mut state = load_or_init_state(osi_home)?;
    let Some(pending) = state.pending_code.take() else {
        return Err(OsiError::new(
            ErrorCode::PrivacyDenied,
            "No active pairing challenge",
        ));
    };
    if let Ok(exp) = OffsetDateTime::parse(&pending.expires_at, &Rfc3339) {
        if OffsetDateTime::now_utc() > exp {
            save_state(osi_home, &state)?;
            return Err(OsiError::new(
                ErrorCode::PrivacyDenied,
                "Pairing challenge expired",
            ));
        }
    }
    if sha256_hex(pairing_code.trim()) != pending.code_sha256 {
        return Err(OsiError::new(
            ErrorCode::PrivacyDenied,
            "Pairing code does not match",
        ));
    }

    let clean_name: String = device_name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if clean_name.is_empty() {
        return Err(OsiError::invalid("Device name cannot be empty"));
    }

    let device = PairedDevice {
        device_id: format!("dev_{}", uuid_v7()),
        device_name: clean_name,
        public_key_hex: device_public_key_hex.trim().to_ascii_lowercase(),
        paired_at: now_iso(),
    };
    state.devices.push(device.clone());
    save_state(osi_home, &state)?;
    Ok(device)
}

pub fn revoke_device(osi_home: &Path, device_id: &str) -> Result<CompanionStatus> {
    let mut state = load_or_init_state(osi_home)?;
    state.devices.retain(|d| d.device_id != device_id);
    save_state(osi_home, &state)?;
    companion_status(osi_home, false)
}

/// Verify an Ed25519-signed remote approval from a paired iOS companion device.
/// Rejects replays (`used_nonces`), unknown devices, invalid signatures, and `StrictOffline`.
pub fn verify_remote_approval(
    osi_home: &Path,
    signed: &SignedRemoteApproval,
    strict_offline: bool,
) -> Result<()> {
    if strict_offline {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict Offline Mode blocks remote companion approvals",
        ));
    }
    if signed.nonce.trim().len() < 8 || signed.nonce.len() > 128 {
        return Err(OsiError::invalid("Invalid approval nonce"));
    }

    let mut state = load_or_init_state(osi_home)?;
    let seen: BTreeSet<&str> = state.used_nonces.iter().map(String::as_str).collect();
    if seen.contains(signed.nonce.as_str()) {
        return Err(OsiError::new(
            ErrorCode::PrivacyDenied,
            "Replayed companion approval nonce rejected",
        ));
    }

    let device = state
        .devices
        .iter()
        .find(|d| d.device_id == signed.device_id)
        .ok_or_else(|| {
            OsiError::new(
                ErrorCode::PrivacyDenied,
                "Companion device is not paired",
            )
        })?;

    let pub_bytes: [u8; 32] = hex::decode(&device.public_key_hex)
        .map_err(|_| OsiError::invalid("Stored device key corrupted"))?
        .try_into()
        .map_err(|_| OsiError::invalid("Stored device key length invalid"))?;
    let vk = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|_| OsiError::invalid("Stored device key invalid"))?;

    let sig_bytes: [u8; 64] = hex::decode(signed.signature_hex.trim())
        .map_err(|_| OsiError::new(ErrorCode::PrivacyDenied, "Invalid signature hex"))?
        .try_into()
        .map_err(|_| OsiError::new(ErrorCode::PrivacyDenied, "Invalid Ed25519 signature length"))?;
    let sig = Signature::from_bytes(&sig_bytes);

    let msg = canonical_approval_message(
        &signed.approval_id,
        signed.approved,
        &signed.payload_sha256,
        &signed.nonce,
    );
    vk.verify(&msg, &sig).map_err(|_| {
        OsiError::new(
            ErrorCode::PrivacyDenied,
            "Companion Ed25519 approval signature verification failed",
        )
    })?;

    state.used_nonces.push(signed.nonce.clone());
    if state.used_nonces.len() > 1000 {
        let drain_n = state.used_nonces.len() - 1000;
        state.used_nonces.drain(0..drain_n);
    }
    save_state(osi_home, &state)?;
    Ok(())
}
