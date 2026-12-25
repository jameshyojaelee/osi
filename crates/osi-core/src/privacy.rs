use crate::{ErrorCode, OsiError, Result, canonical::sha256_hex};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Cursor, path::Path, sync::LazyLock};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyTier {
    OpenLocalDefault,
    #[default]
    SummaryOnly,
    StrictOffline,
}
use PrivacyTier::*;
#[derive(Clone, Copy, Debug, Default)]
pub struct PrivacyShield {
    pub tier: PrivacyTier,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    tier: PrivacyTier,
}

fn denied() -> OsiError {
    OsiError::new(ErrorCode::PrivacyDenied, "Privacy policy denied release")
}
fn offline() -> OsiError {
    OsiError::new(
        ErrorCode::StrictOfflineBlocked,
        "Strict offline policy blocks this operation",
    )
}
fn approval() -> OsiError {
    OsiError::new(
        ErrorCode::ApprovalRequired,
        "Approve this specific stripped preview locally",
    )
}

impl PrivacyShield {
    pub fn new(tier: PrivacyTier) -> Self {
        Self { tier }
    }
    pub fn from_policy(path: &Path) -> Self {
        let tier = crate::vault::read_regular_nofollow(path, 1024 * 1024)
            .ok()
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|s| serde_yaml_ng::from_str::<Policy>(&s).ok())
            .map_or(StrictOffline, |p| p.tier);
        Self::new(tier)
    }
    pub fn effective(tiers: &[PrivacyTier], path: Option<&Path>) -> Self {
        let tier = tiers.iter().copied().max().unwrap_or_default();
        let clinical = path.and_then(Path::extension).is_some_and(|ext| {
            matches!(
                ext.to_string_lossy().to_ascii_lowercase().as_str(),
                "svs" | "scn" | "ndpi" | "mrxs" | "dcm" | "qptiff" | "bif" | "vms" | "vmu"
            )
        });
        Self::new(if clinical { StrictOffline } else { tier })
    }
    pub fn check_client(&self, host_launched: bool, attested_local_model: bool) -> Result<()> {
        if self.tier == StrictOffline && !(host_launched && attested_local_model) {
            return Err(offline());
        }
        Ok(())
    }
    pub fn check_egress(&self) -> Result<()> {
        if self.tier == StrictOffline {
            return Err(offline());
        }
        Ok(())
    }
    /// Defense in depth for cleared child environments. The launcher must also enforce isolation.
    pub fn child_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        if self.tier == StrictOffline {
            for proxy in [
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
            ] {
                env.insert(proxy.into(), "http://127.0.0.1:0".into());
            }
            for key in ["no_proxy", "NO_PROXY"] {
                env.insert(key.into(), String::new());
            }
            env.insert("RES_OPTIONS".into(), "attempts:0 timeout:1".into());
            env.insert("OSI_STRICT_OFFLINE".into(), "1".into());
        }
        env
    }
    /// Only typed numeric content enters summaries. Never forward worker-controlled field names.
    pub fn summary(&self, metadata: &Value, rows: &[Vec<Option<f64>>]) -> Result<Value> {
        let width = rows.first().map_or(0, Vec::len);
        if rows
            .iter()
            .any(|r| r.len() != width || r.iter().flatten().any(|x| !x.is_finite()))
        {
            return Err(denied());
        }
        let columns: Vec<_> = (1..=width).map(|n| format!("ch_{n:02}")).collect();
        Ok(
            json!({"asset_id":asset_id(),"metadata":filter_metadata(metadata),"columns":columns,"rows":rows}),
        )
    }
    pub fn read_untrusted_text(&self, text: &str, approved: bool) -> Result<String> {
        if self.tier == StrictOffline {
            return Err(offline());
        }
        if self.tier != OpenLocalDefault && !approved {
            return Err(approval());
        }
        Ok(text
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(
                        *c,
                        '\u{061c}'
                            | '\u{200e}'..='\u{200f}'
                            | '\u{202a}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{feff}'
                            | '\u{e0000}'..='\u{e007f}'
                    )
            })
            .take(256)
            .collect())
    }
    /// Invoke a trusted local scanner on the actual stripped preview. Missing scan results block.
    pub fn prepare_preview(
        &self,
        png: &[u8],
        geometry: Geometry,
        scan: impl FnOnce(&[u8]) -> Result<ScanResult>,
    ) -> Result<Preview> {
        if self.tier == StrictOffline {
            return Err(offline());
        }
        let stripped = strip_png(png, geometry)?;
        let result = scan(&stripped)?;
        if result.ocr_text != Some(false)
            || result.barcode != Some(false)
            || result.burned_in != Some(false)
        {
            return Err(denied());
        }
        Ok(Preview {
            image_sha256: sha256_hex(&stripped),
            bytes: stripped,
        })
    }
    pub fn release_thumbnail(
        &self,
        preview: Preview,
        token: Option<ApprovalToken>,
    ) -> Result<Vec<u8>> {
        if self.tier == StrictOffline {
            return Err(offline());
        }
        let token = token.ok_or_else(approval)?;
        if token.image_sha256 != preview.image_sha256
            || token.image_sha256 != sha256_hex(&preview.bytes)
        {
            return Err(approval());
        }
        Ok(preview.bytes)
    }
}

pub fn asset_id() -> String {
    format!("a_{}", Uuid::new_v4().simple())
}
pub fn filter_metadata(metadata: &Value) -> Value {
    let mut out = json!({});
    for k in [
        "width",
        "height",
        "width_px",
        "height_px",
        "bit_depth",
        "channel_count",
    ] {
        if metadata[k]
            .as_u64()
            .is_some_and(|v| v > 0 && v <= u32::MAX as u64)
        {
            out[k] = metadata[k].clone()
        }
    }
    for k in ["um_per_px", "objective", "wavelength", "wavelength_nm"] {
        if metadata[k]
            .as_f64()
            .is_some_and(|v| v.is_finite() && v > 0.)
        {
            out[k] = metadata[k].clone()
        }
    }
    out
}
pub fn untrusted_text(field: &str, text: &str) -> Value {
    let field = match field {
        "label" | "description" | "comment" | "title" => field,
        _ => "text",
    };
    json!({"ref":asset_id(),"field":field,"chars":text.chars().count(),"flags":["untrusted"],"text":null})
}
pub fn neutralize_csv(value: &str) -> String {
    static NUMBER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$").unwrap());
    let first_control = value.chars().next().is_some_and(char::is_control);
    let trimmed = value.trim_start_matches(|c: char| {
        c.is_whitespace() || c.is_control() || c == '\u{feff}'
    });
    if first_control
        || (trimmed.starts_with(['=', '+', '-', '@', '|']) && !NUMBER.is_match(value))
    {
        format!("'{value}")
    } else {
        value.to_owned()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageKind {
    PyramidLevel,
    Label,
    Macro,
    Overview,
    Unclassified,
}
#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub kind: ImageKind,
    pub level_zero: [u32; 2],
    pub downsample: f64,
}
#[derive(Default, Clone, Copy, Debug)]
pub struct ScanResult {
    pub ocr_text: Option<bool>,
    pub barcode: Option<bool>,
    pub burned_in: Option<bool>,
}
#[derive(Debug)]
pub struct Preview {
    bytes: Vec<u8>,
    image_sha256: String,
}
impl Preview {
    pub fn image_sha256(&self) -> &str {
        &self.image_sha256
    }
    /// Only the native human-review UI may display these bytes before release.
    pub fn local_preview(&self) -> &[u8] {
        &self.bytes
    }
    /// Called by the trusted host after explicit approval. Never deserialize a caller assertion.
    pub fn approve_locally(&self) -> ApprovalToken {
        ApprovalToken {
            image_sha256: self.image_sha256.clone(),
            nonce: Uuid::new_v4(),
        }
    }
}
#[derive(Debug)]
pub struct ApprovalToken {
    image_sha256: String,
    nonce: Uuid,
}
impl ApprovalToken {
    pub fn id(&self) -> Uuid {
        self.nonce
    }
    pub fn image_sha256(&self) -> &str {
        &self.image_sha256
    }
}
fn strip_png(bytes: &[u8], g: Geometry) -> Result<Vec<u8>> {
    if g.kind != ImageKind::PyramidLevel
        || g.level_zero.contains(&0)
        || g.downsample < 1.
        || !g.downsample.is_finite()
        || bytes.len() > 8 * 1024 * 1024
    {
        return Err(denied());
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_limits(png::Limits {
        bytes: 8 * 1024 * 1024,
    });
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let mut reader = decoder.read_info().map_err(|_| denied())?;
    let info = reader.info();
    if info.animation_control.is_some() || info.width > 512 || info.height > 512 {
        return Err(denied());
    }
    for (dim, original) in [info.width, info.height].into_iter().zip(g.level_zero) {
        if (original as f64 / g.downsample - dim as f64).abs() > 0.5 {
            return Err(denied());
        }
    }
    let mut buf = vec![0; reader.output_buffer_size().ok_or_else(denied)?];
    let frame = reader.next_frame(&mut buf).map_err(|_| denied())?;
    reader.finish().map_err(|_| denied())?;
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, frame.width, frame.height);
    encoder.set_color(frame.color_type);
    encoder.set_depth(frame.bit_depth);
    let mut writer = encoder.write_header().map_err(|_| denied())?;
    writer
        .write_image_data(&buf[..frame.buffer_size()])
        .map_err(|_| denied())?;
    writer.finish().map_err(|_| denied())?;
    Ok(out)
}
