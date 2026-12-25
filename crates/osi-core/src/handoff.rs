use crate::{
    ErrorCode, OsiError, Result,
    canonical::{canonical_json, now_iso, sha256_hex, uuid_v7},
    schema_gate::{HANDOFF, validate_contract},
    svg_firewall::{SanitizedSvg, sanitize_png, sanitize_svg},
    vault::{self, Vault, component},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
use unicode_normalization::is_nfc;
use uuid::Uuid;

pub const MAX_HANDOFF_BYTES: u64 = 512 * 1024 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HandoffEnvelope {
    pub schema_version: String,
    pub handoff_id: String,
    pub from_app: String,
    pub to_app: String,
    pub payload_contract: String,
    pub mime_type: String,
    pub label: String,
    pub artifact_id: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub raw_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clean_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calibration: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub style_contract: Option<Value>,
    pub provenance: Value,
    pub created_at_iso: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_at_iso: Option<String>,
}
impl HandoffEnvelope {
    /// Fill in identifiers, hashes and time for `bytes`. `source_sha256` is the artifact this
    /// payload was derived from. Set the optional fields before publishing.
    pub fn new(
        from_app: &str,
        to_app: &str,
        payload_contract: &str,
        mime_type: &str,
        file_name: &str,
        source_sha256: &str,
        bytes: &[u8],
    ) -> Result<Self> {
        let clean_sha256 = if payload_contract.starts_with("osi.panel.svg") {
            Some(checked_svg(bytes)?.clean_sha256)
        } else if payload_contract == "osi.panel.png/1" {
            let clean = sanitize_png(bytes, 64 * 1024 * 1024)?;
            Some(sha256_hex(&clean))
        } else {
            None
        };
        Ok(Self {
            schema_version: "osi-handoff-v2".into(),
            handoff_id: Uuid::new_v4().to_string(),
            from_app: from_app.into(),
            to_app: to_app.into(),
            payload_contract: payload_contract.into(),
            mime_type: mime_type.into(),
            label: String::new(),
            artifact_id: uuid_v7(),
            file_name: file_name.into(),
            size_bytes: bytes.len() as u64,
            raw_sha256: sha256_hex(bytes),
            clean_sha256,
            calibration: None,
            style_contract: None,
            provenance: json!({"sourceSha256": source_sha256, "rawInputSha256s": []}),
            created_at_iso: now_iso(),
            consumed_at_iso: None,
        })
    }
}
#[derive(Debug)]
pub struct AcceptedHandoff {
    /// The v1 document is kept as legacy JSON. Its original bytes are never canonicalized.
    pub manifest: Value,
    pub payload: Vec<u8>,
    pub legacy: bool,
}
fn check_id(id: &str) -> Result<()> {
    if Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id) {
        Ok(())
    } else {
        Err(OsiError::path())
    }
}
fn check_name(name: &str) -> Result<()> {
    component(name)?;
    if ["handoff.json", "envelope.json"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
    {
        return Err(OsiError::path());
    }
    Ok(())
}
fn has_absolute(value: &Value) -> bool {
    const ROOT_PREFIXES: &[&str] = &[
        "/users/",
        "/home/",
        "/var/",
        "/private/",
        "/tmp/",
        "/etc/",
        "/opt/",
        "/mnt/",
        "/volumes/",
        "/gpfs/",
        "/scratch/",
        "/library/",
        "/root/",
    ];
    match value {
        Value::Object(map) => map.values().any(has_absolute),
        Value::Array(items) => items.iter().any(has_absolute),
        Value::String(s) => {
            if s.contains('\\') {
                return true;
            }
            let lower = s.to_ascii_lowercase();
            if lower.contains("file://")
                || ROOT_PREFIXES.iter().any(|p| lower.contains(p))
            {
                return true;
            }
            s.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '=' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';' | '|' | '<' | '>' | '{' | '}'
                    )
            })
            .any(|w| {
                let w = w.strip_prefix("path:").unwrap_or(w);
                w.starts_with('/')
                    || w.starts_with("~/")
                    || (w.len() >= 3
                        && w.as_bytes()[0].is_ascii_alphabetic()
                        && w.get(1..3) == Some(":/"))
                    || w.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:"))
            })
        }
        _ => false,
    }
}
fn mismatch() -> OsiError {
    OsiError::new(
        ErrorCode::CountMismatch,
        "Handoff payload differs from the manifest",
    )
}
fn check_v2(value: &Value) -> Result<HandoffEnvelope> {
    validate_contract(&HANDOFF, value)?;
    let e: HandoffEnvelope = serde_json::from_value(value.clone())?;
    check_id(&e.handoff_id)?;
    check_name(&e.file_name)?;
    if has_absolute(value) || !is_nfc(&e.label) || e.label.chars().any(char::is_control) {
        return Err(OsiError::path());
    }
    let svg = e.payload_contract.starts_with("osi.panel.svg");
    let png = e.payload_contract == "osi.panel.png/1";
    let mime = e.mime_type.split(';').next().unwrap_or_default().trim();
    if svg != mime.eq_ignore_ascii_case("image/svg+xml")
        || (!svg && e.file_name.to_ascii_lowercase().ends_with(".svg"))
    {
        return Err(OsiError::invalid(
            "SVG requires an SVG contract and media type",
        ));
    }
    if png != mime.eq_ignore_ascii_case("image/png")
        || (!png && e.file_name.to_ascii_lowercase().ends_with(".png"))
    {
        return Err(OsiError::invalid(
            "PNG requires osi.panel.png/1 contract and image/png media type",
        ));
    }
    Ok(e)
}
/// A figure must arrive looking the way it was sent, so lossy sanitizing is a refusal.
fn checked_svg(bytes: &[u8]) -> Result<SanitizedSvg> {
    let clean = sanitize_svg(bytes)?;
    if clean.dropped_visuals.is_empty() {
        return Ok(clean);
    }
    let mut e = OsiError::invalid("SVG uses features the firewall cannot keep");
    e.message = format!("{}: {}", e.message, clean.dropped_visuals.join(", "));
    Err(e)
}
fn checked_payload(e: &HandoffEnvelope, bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    if e.size_bytes > MAX_HANDOFF_BYTES
        || e.size_bytes != bytes.len() as u64
        || e.raw_sha256 != sha256_hex(bytes)
    {
        return Err(mismatch());
    }
    if e.payload_contract.starts_with("osi.panel.svg") {
        let clean = checked_svg(bytes)?;
        if clean.has_raster && e.payload_contract == "osi.panel.svg/1" {
            return Err(OsiError::invalid(
                "SVG embeds pixels; use osi.panel.svg-raster/1",
            ));
        }
        if e.clean_sha256.as_ref() != Some(&clean.clean_sha256) {
            return Err(mismatch());
        }
        return Ok(Some(clean.clean.into_bytes()));
    }
    if e.payload_contract == "osi.panel.png/1" {
        let clean_png = sanitize_png(bytes, 64 * 1024 * 1024)?;
        let clean_hash = sha256_hex(&clean_png);
        match e.clean_sha256.as_ref() {
            Some(expected) if expected == &clean_hash => {}
            None if clean_hash == e.raw_sha256 => {}
            _ => return Err(mismatch()),
        }
        if let Some(cal) = e.calibration.as_ref().and_then(Value::as_object) {
            let png_w = u32::from_be_bytes(clean_png[16..20].try_into().unwrap()) as u64;
            let png_h = u32::from_be_bytes(clean_png[20..24].try_into().unwrap()) as u64;
            if cal
                .get("renderedWidthPx")
                .and_then(Value::as_u64)
                .is_some_and(|w| w != png_w)
                || cal
                    .get("renderedHeightPx")
                    .and_then(Value::as_u64)
                    .is_some_and(|h| h != png_h)
            {
                return Err(mismatch());
            }
        }
        return Ok(Some(clean_png));
    }
    if e.clean_sha256.as_ref().is_some_and(|x| x != &e.raw_sha256) {
        return Err(mismatch());
    }
    Ok(None)
}
pub fn publish_handoff(vault: &Vault, e: &HandoffEnvelope, bytes: &[u8]) -> Result<()> {
    check_v2(&serde_json::to_value(e)?)?;
    checked_payload(e, bytes)?;
    let root = vault.studio_folder("handoff")?;
    fs::create_dir_all(&root)?;
    let lock_dir = vault.root().join(".osi");
    vault::publish_directory(&lock_dir, &root, &e.handoff_id, |stage| {
        let payload = stage.join("payload");
        fs::create_dir(&payload)?;
        fs::create_dir(stage.join("receipts"))?;
        vault::atomic_write(&payload.join(&e.file_name), bytes)?;
        vault::atomic_write(&stage.join("envelope.json"), canonical_json(e)?.as_bytes())
    })?;
    Ok(())
}
fn read_payload(path: &Path, size: u64) -> Result<Vec<u8>> {
    if size > MAX_HANDOFF_BYTES {
        return Err(mismatch());
    }
    let Some(bytes) = vault::read_regular_nofollow(path, MAX_HANDOFF_BYTES)? else {
        return Err(mismatch());
    };
    if bytes.len() as u64 != size {
        return Err(mismatch());
    }
    Ok(bytes)
}
/// Only absence permits fallback. A corrupt or linked v2 envelope is a hard failure.
pub fn accept_handoff(vault: &Vault, id: &str, consumer: &str) -> Result<AcceptedHandoff> {
    check_id(id)?;
    component(consumer)?;
    let dir = format!("Handoff/{id}");
    let v2 = vault.resolve_for_write(&format!("{dir}/envelope.json"))?;
    let legacy = match fs::symlink_metadata(&v2) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(e.into()),
    };
    let path = if legacy {
        vault.resolve_existing(&format!("{dir}/handoff.json"))?
    } else {
        v2
    };
    let raw = vault::read_regular_nofollow(&path, 8 * 1024 * 1024)?
        .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Handoff manifest not found"))?;
    let manifest: Value = serde_json::from_slice(&raw)?;
    if manifest["handoffId"] != id {
        return Err(mismatch());
    }
    let unauthorized = || {
        OsiError::new(
            ErrorCode::PrivacyDenied,
            "Handoff addressed to another consumer",
        )
    };
    let payload = if legacy {
        if manifest["schemaVersion"] != 1 || manifest["toStudio"] != consumer {
            return Err(unauthorized());
        }
        let name = manifest["fileName"].as_str().ok_or_else(OsiError::path)?;
        check_name(name)?;
        let size = manifest["sizeBytes"].as_u64().ok_or_else(mismatch)?;
        let bytes = read_payload(&vault.resolve_existing(&format!("{dir}/{name}"))?, size)?;
        if name.to_ascii_lowercase().ends_with(".svg")
            || manifest["mimeType"]
                .as_str()
                .is_some_and(|m| m.to_ascii_lowercase().starts_with("image/svg+xml"))
        {
            checked_svg(&bytes)?.clean.into_bytes()
        } else if name.to_ascii_lowercase().ends_with(".png")
            || manifest["mimeType"]
                .as_str()
                .is_some_and(|m| m.to_ascii_lowercase().starts_with("image/png"))
        {
            sanitize_png(&bytes, 64 * 1024 * 1024)?
        } else {
            bytes
        }
    } else {
        let e = check_v2(&manifest)?;
        if e.to_app != consumer {
            return Err(unauthorized());
        }
        if canonical_json(&manifest)?.as_bytes() != raw {
            return Err(OsiError::invalid("Noncanonical v2 manifest"));
        }
        let bytes = read_payload(
            &vault.resolve_existing(&format!("{dir}/payload/{}", e.file_name))?,
            e.size_bytes,
        )?;
        checked_payload(&e, &bytes)?.unwrap_or(bytes)
    };
    Ok(AcceptedHandoff {
        manifest,
        payload,
        legacy,
    })
}

/// Record that `consumer` took the handoff, in `receipts/<consumer>.json`. The envelope itself is
/// immutable. A repeated or concurrent call atomically keeps the first receipt.
pub fn record_receipt(vault: &Vault, id: &str, consumer: &str) -> Result<PathBuf> {
    accept_handoff(vault, id, consumer)?;
    let name = format!("Handoff/{id}/receipts/{consumer}.json");
    let path = vault.resolve_for_write(&name)?;
    if path.try_exists()? {
        return Ok(path);
    }
    let parent = path.parent().ok_or_else(OsiError::path)?;
    fs::create_dir_all(parent)?;
    let receipt = json!({"handoffId": id, "consumer": consumer, "consumedAtIso": now_iso()});
    let data = canonical_json(&receipt)?;
    let tmp = parent.join(format!(".{}.tmp", crate::canonical::uuid_v7()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    use std::io::Write;
    let res: Result<()> = (|| {
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        drop(f);
        match fs::hard_link(&tmp, &path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                crate::vault::sync_dir(parent)?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map(|()| path)
}
