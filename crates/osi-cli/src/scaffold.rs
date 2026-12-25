//! WF5 App Factory scaffolder (`openscienceinfra new` / `scaffold`) and standalone
//! external app verifier (`openscienceinfra verify --app <dir>`).

use osi_core::canonical::canonical_json;
use osi_core::manifest::{AppManifest, parse_manifest};
use osi_core::schema_gate::closed_schema;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

// Embedded canonical Tier-B Web/JS micro-app template files.
const TIER_B_MANIFEST: &str = include_str!("../../../templates/tier-b-web-microapp/osi-app.json");
const TIER_B_SCHEMAS: &str = include_str!("../../../templates/tier-b-web-microapp/schemas.json");
const TIER_B_SKILL_MD: &str = include_str!("../../../templates/tier-b-web-microapp/SKILL.md");
const TIER_B_SKILL_DIGEST: &str =
    include_str!("../../../templates/tier-b-web-microapp/SKILL.digest.json");
const TIER_B_METHOD_MD: &str =
    include_str!("../../../templates/tier-b-web-microapp/references/method.md");
const TIER_B_LESSONS_MD: &str =
    include_str!("../../../templates/tier-b-web-microapp/references/lessons.md");
const TIER_B_ADAPTER: &str = include_str!("../../../templates/tier-b-web-microapp/adapter.mjs");
const TIER_B_FIXTURE: &str =
    include_str!("../../../templates/tier-b-web-microapp/fixtures/synthetic_input.json");
const TIER_B_TEST: &str =
    include_str!("../../../templates/tier-b-web-microapp/tests/synthetic_ground_truth.test.mjs");
const TIER_B_WORKFLOW: &str =
    include_str!("../../../templates/tier-b-web-microapp/.github/workflows/osi-verify.yml");

// Embedded canonical Tier-C uv-python assay template files.
const TIER_C_MANIFEST: &str = include_str!("../../../templates/tier-c-uv-python/osi-app.json");
const TIER_C_SCHEMAS: &str = include_str!("../../../templates/tier-c-uv-python/schemas.json");
const TIER_C_SKILL_MD: &str = include_str!("../../../templates/tier-c-uv-python/SKILL.md");
const TIER_C_SKILL_DIGEST: &str =
    include_str!("../../../templates/tier-c-uv-python/SKILL.digest.json");
const TIER_C_METHOD_MD: &str =
    include_str!("../../../templates/tier-c-uv-python/references/method.md");
const TIER_C_LESSONS_MD: &str =
    include_str!("../../../templates/tier-c-uv-python/references/lessons.md");
const TIER_C_PYPROJECT: &str = include_str!("../../../templates/tier-c-uv-python/pyproject.toml");
const TIER_C_ADAPTER: &str = include_str!("../../../templates/tier-c-uv-python/adapter.py");
const TIER_C_FIXTURE: &str =
    include_str!("../../../templates/tier-c-uv-python/fixtures/synthetic_input.json");
const TIER_C_TEST: &str =
    include_str!("../../../templates/tier-c-uv-python/tests/test_synthetic_ground_truth.py");
const TIER_C_WORKFLOW: &str =
    include_str!("../../../templates/tier-c-uv-python/.github/workflows/osi-verify.yml");

const MAX_VERIFY_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SMOKE_STREAM_BYTES: u64 = 1024 * 1024;
const MAX_TEST_WALK_DEPTH: usize = 6;
const MAX_TEST_WALK_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaffoldOptions {
    pub slug: String,
    pub tier: String,
    pub engine_owner: String,
    pub discipline: String,
    pub runtime: String,
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaffoldResult {
    pub slug: String,
    pub tier: String,
    pub engine_owner: String,
    pub pack_dir: PathBuf,
    pub files: Vec<PathBuf>,
    pub validated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppVerifyCheck {
    pub id: String,
    pub ok: bool,
    pub message: String,
    pub remediation_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppVerifyReport {
    pub ok: bool,
    pub app: String,
    pub version: String,
    pub tier: String,
    pub runtime: String,
    pub app_dir: String,
    pub manifest_valid: bool,
    pub closed_schemas: bool,
    pub required_files_ok: bool,
    pub palette_ok: bool,
    pub auto_ui_widgets_ok: bool,
    pub adapter_smoke_ok: bool,
    pub discovered_tools: Vec<String>,
    pub checks: Vec<AppVerifyCheck>,
    pub remediation_hints: Vec<String>,
    pub errors: Vec<String>,
}

/// Default runtime for a given tier (`B` -> `web-wasm`, `C` -> `uv-python`).
pub fn default_runtime_for_tier(tier: &str) -> &'static str {
    if tier.trim().eq_ignore_ascii_case("C") {
        "uv-python"
    } else {
        "web-wasm"
    }
}

/// Strict App Factory slug validation: lowercase alphanumeric + hyphen, 2..=32 chars,
/// starting with a lowercase ASCII letter (compatible with both `^[a-z0-9][a-z0-9-]{0,31}$`
/// and `schemas/osi-app.v2.schema.json`'s `^[a-z][a-z0-9-]{1,63}$`) with no trailing hyphen
/// and no path separators or traversal segments.
pub fn validate_slug(slug: &str, field: &'static str) -> Result<()> {
    let bytes = slug.as_bytes();
    let max_len = if field == "engine_owner" { 64 } else { 32 };
    if bytes.len() < 2
        || bytes.len() > max_len
        || !bytes[0].is_ascii_lowercase()
        || bytes[bytes.len() - 1] == b'-'
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            match field {
                "engine_owner" => "engine-owner must match ^[a-z][a-z0-9-]{1,63}$",
                _ => "slug must match ^[a-z][a-z0-9-]{1,31}$ (lowercase alphanumeric and hyphens, no path traversal)",
            },
        ));
    }
    Ok(())
}

fn reject_parent_traversal(path: &Path) -> Result<()> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Parent directory traversal ('..') is not permitted in scaffold or app path",
        ));
    }
    Ok(())
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn reject_forbidden_scaffold_paths(out_dir: &Path, pack_dir: &Path) -> Result<()> {
    let norm_out = normalize_lexical_path(out_dir);
    let norm_pack = normalize_lexical_path(pack_dir);

    const FORBIDDEN_OUT_DIRS: &[&str] = &[
        "/",
        "/etc",
        "/private/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
    ];
    for forbidden in FORBIDDEN_OUT_DIRS {
        if norm_out == Path::new(forbidden) {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Refusing to scaffold directly into forbidden system root",
            ));
        }
    }

    const FORBIDDEN_PACK_DIRS: &[&str] = &[
        "/",
        "/tmp",
        "/private/tmp",
        "/var",
        "/private/var",
        "/etc",
        "/private/etc",
        "/Users",
        "/home",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
    ];
    for forbidden in FORBIDDEN_PACK_DIRS {
        if norm_pack == Path::new(forbidden) {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Refusing to use forbidden system root as target pack directory",
            ));
        }
    }

    if let Some(home_os) = std::env::var_os("HOME") {
        if !home_os.is_empty() {
            let norm_home = normalize_lexical_path(Path::new(&home_os));
            if norm_pack == norm_home {
                return Err(OsiError::new(
                    ErrorCode::InvalidArgument,
                    "Refusing to overwrite $HOME directly as a scaffold target pack directory",
                ));
            }
            if let (Ok(canon_pack), Ok(canon_home)) =
                (fs::canonicalize(&norm_pack), fs::canonicalize(&norm_home))
            {
                if canon_pack == canon_home {
                    return Err(OsiError::new(
                        ErrorCode::InvalidArgument,
                        "Refusing to overwrite $HOME directly as a scaffold target pack directory",
                    ));
                }
            }
        }
    }

    Ok(())
}

fn reject_symlink(path: &Path) -> Result<()> {
    let check_path = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut cur = PathBuf::new();
    for comp in check_path.components() {
        cur.push(comp);
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        #[cfg(target_os = "macos")]
        {
            if cur == Path::new("/tmp") || cur == Path::new("/var") || cur == Path::new("/etc") {
                continue;
            }
        }
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Symlinks are not permitted in scaffold or app path",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Remaining components do not exist yet, so no further symlink can exist.
                break;
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
    }
    Ok(())
}

enum BoundedFileRead {
    Missing,
    Rejected(String),
    Bytes(Vec<u8>),
}

/// Symlink-safe (`reject_symlink` first, then `O_NOFOLLOW | O_NONBLOCK`), FIFO-safe, and
/// byte-capped regular file reader for `verify_app_dir`.
fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<BoundedFileRead> {
    reject_symlink(path)?;

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BoundedFileRead::Missing),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Symlinks are not permitted in scaffold or app path",
        ));
    }
    if !meta.file_type().is_file() {
        return Ok(BoundedFileRead::Rejected(format!(
            "{} must be a regular file",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("<file>")
        )));
    }
    if meta.len() > max_bytes {
        return Ok(BoundedFileRead::Rejected(format!(
            "{} exceeds maximum verification file size ({} bytes > {} bytes)",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("<file>"),
            meta.len(),
            max_bytes
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(target_os = "linux", not(any(target_arch = "arm", target_arch = "aarch64"))))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x20000 | 0x0800); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(target_os = "linux", any(target_arch = "arm", target_arch = "aarch64")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x8000 | 0x0800); // O_NOFOLLOW | O_NONBLOCK
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(62) || e.raw_os_error() == Some(40) => {
            // ELOOP on macOS (62) / Linux (40) when O_NOFOLLOW intercepts a symlink swap
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Symlinks are not permitted in scaffold or app path",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BoundedFileRead::Missing),
        Err(e) => {
            return Ok(BoundedFileRead::Rejected(format!(
                "failed opening {}: {e}",
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("<file>")
            )));
        }
    };

    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Ok(BoundedFileRead::Rejected(format!(
            "{} must be a regular file",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("<file>")
        )));
    }
    if fmeta.len() > max_bytes {
        return Ok(BoundedFileRead::Rejected(format!(
            "{} exceeds maximum verification file size ({} bytes > {} bytes)",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("<file>"),
            fmeta.len(),
            max_bytes
        )));
    }

    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Ok(BoundedFileRead::Rejected(format!(
            "{} exceeds maximum verification file size ({} bytes)",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("<file>"),
            max_bytes
        )));
    }
    Ok(BoundedFileRead::Bytes(buf))
}

fn check_existing_target_for_write(path: &Path, force: bool) -> Result<Option<(u64, u64)>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Symlinks are not permitted in scaffold or app path",
                ));
            }
            if !force {
                return Err(OsiError::new(
                    ErrorCode::InvalidArgument,
                    "Refusing to overwrite existing scaffold file; pass --force to overwrite",
                ));
            }
            if !meta.file_type().is_file() {
                return Err(OsiError::new(
                    ErrorCode::InvalidArgument,
                    "Refusing to overwrite non-regular file in scaffold output path",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    return Err(OsiError::new(
                        ErrorCode::PathTraversal,
                        "Refusing to overwrite hardlinked file (nlink > 1) under --force",
                    ));
                }
                Ok(Some((meta.dev(), meta.ino())))
            }
            #[cfg(not(unix))]
            {
                Ok(Some((0, 0)))
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn write_atomic(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        reject_symlink(parent)?;
        fs::create_dir_all(parent)?;
        reject_symlink(parent)?;
    }
    reject_symlink(path)?;
    let pre_id = check_existing_target_for_write(path, force)?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("osi"),
        osi_core::canonical::uuid_v7()
    );
    let tmp = path.with_file_name(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if force {
            reject_symlink(path)?;
            let post_id = check_existing_target_for_write(path, true)?;
            if pre_id.is_some() && post_id != pre_id {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Target file changed concurrently during --force scaffold write",
                ));
            }
            fs::rename(&tmp, path)?;
        } else {
            // Atomic no-clobber link on POSIX/macOS/Windows; fails if target raced into existence.
            match fs::hard_link(&tmp, path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(OsiError::new(
                        ErrorCode::InvalidArgument,
                        "Refusing to overwrite existing scaffold file; pass --force to overwrite",
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Single-pass simultaneous token replacer: matches longest needle at each byte boundary without
/// ever re-scanning replacement text, eliminating chained `.replace()` collisions (e.g. when
/// `engine_owner == "tier-b-microapp"` or `slug` overlaps a template literal).
fn replace_simultaneous(input: &str, pairs: &[(&str, &str)]) -> String {
    let mut ordered: Vec<(&str, &str)> = pairs
        .iter()
        .copied()
        .filter(|(needle, _)| !needle.is_empty())
        .collect();
    ordered.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let mut out = String::with_capacity(input.len() + 64);
    let mut idx = 0;
    while idx < input.len() {
        let tail = &input[idx..];
        let mut matched = false;
        for (needle, replacement) in &ordered {
            if tail.starts_with(needle) {
                out.push_str(replacement);
                idx += needle.len();
                matched = true;
                break;
            }
        }
        if !matched {
            let ch = tail.chars().next().expect("non-empty UTF-8 slice");
            out.push(ch);
            idx += ch.len_utf8();
        }
    }
    out
}

fn display_title(slug: &str) -> String {
    slug.split('-')
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_tier_b_files(
    slug: &str,
    title: &str,
    discipline: &str,
    engine_owner: &str,
    runtime: &str,
) -> Result<Vec<(PathBuf, Vec<u8>)>> {
    let cap_id = format!("{slug}.analyze");
    let description = format!(
        "Deterministically summarize {title} assay observations with um_per_px calibration enforcement, okabe-ito palette contract, and canonical math delegation to {engine_owner}."
    );

    let mut manifest: Value = serde_json::from_str(TIER_B_MANIFEST)?;
    manifest["id"] = json!(slug);
    manifest["name"] = json!(title);
    manifest["tier"] = json!("B");
    manifest["discipline"] = json!(discipline);
    manifest["engineOwner"] = json!(engine_owner);
    manifest["runtime"] = json!(runtime);
    manifest["capabilities"][0]["id"] = json!(cap_id);
    manifest["capabilities"][0]["description"] = json!(description);
    manifest["v1Compat"]["tagline"] = json!(format!(
        "Tier B Web/JS micro-app ({title}) with okabe-ito defaults, um_per_px calibration enforcement, and {engine_owner} math delegation."
    ));

    let mut schemas: Value = serde_json::from_str(TIER_B_SCHEMAS)?;
    schemas["appId"] = json!(slug);
    schemas["defaults"]["engineOwner"] = json!(engine_owner);
    schemas["capabilities"]["analyze"]["id"] = json!(cap_id);
    schemas["capabilities"]["analyze"]["description"] = json!(description);

    let mut digest: Value = serde_json::from_str(TIER_B_SKILL_DIGEST)?;
    digest["appId"] = json!(slug);
    digest["name"] = json!(title);
    digest["engineOwner"] = json!(engine_owner);
    if let Some(rules) = digest["topRules"].as_array_mut() {
        for (idx, rule) in rules.iter_mut().enumerate() {
            rule["id"] = json!(format!("{slug}-{}", idx + 1));
            if let Some(text) = rule["rule"].as_str() {
                rule["rule"] = json!(replace_simultaneous(text, &[("sigcurve", engine_owner)]));
            }
        }
    }
    if let Some(wf) = digest["workflows"].as_array_mut().and_then(|a| a.first_mut()) {
        wf["title"] = json!(format!("Run {title} synthetic ground-truth fixture"));
        wf["example"]["app"] = json!(slug);
    }

    let mut fixture: Value = serde_json::from_str(TIER_B_FIXTURE)?;
    fixture["app"] = json!(slug);
    fixture["engineOwner"] = json!(engine_owner);

    let discipline_line = format!("**Discipline:** {discipline}");
    let app_const = format!("export const APP_ID = '{slug}';");
    let owner_const = format!("export const ENGINE_OWNER = '{engine_owner}';");
    let pairs = [
        ("export const APP_ID = 'tier-b-microapp';", app_const.as_str()),
        ("export const ENGINE_OWNER = 'sigcurve';", owner_const.as_str()),
        ("**Discipline:** biology", discipline_line.as_str()),
        ("Tier B Microapp", title),
        ("tier-b-microapp", slug),
        ("sigcurve", engine_owner),
    ];
    let sub = |tmpl: &str| -> String { replace_simultaneous(tmpl, &pairs) };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    parse_manifest(&manifest_bytes)?;
    closed_schema(&manifest["capabilities"][0]["inputSchema"])?;

    let compat_lessons = format!(
        "# {title} (`{slug}`) Lessons Learned\n\nSee [`references/lessons.md`](references/lessons.md) for the canonical QC guardrails and lessons learned.\n"
    );

    Ok(vec![
        (PathBuf::from("osi-app.json"), manifest_bytes),
        (PathBuf::from("schemas.json"), serde_json::to_vec_pretty(&schemas)?),
        (
            PathBuf::from("SKILL.digest.json"),
            canonical_json(&digest)?.into_bytes(),
        ),
        (PathBuf::from("SKILL.md"), sub(TIER_B_SKILL_MD).into_bytes()),
        (
            PathBuf::from("references/method.md"),
            sub(TIER_B_METHOD_MD).into_bytes(),
        ),
        (
            PathBuf::from("references/lessons.md"),
            sub(TIER_B_LESSONS_MD).into_bytes(),
        ),
        (PathBuf::from("lessons.md"), compat_lessons.into_bytes()),
        (PathBuf::from("adapter.mjs"), sub(TIER_B_ADAPTER).into_bytes()),
        (
            PathBuf::from("fixtures/synthetic_input.json"),
            serde_json::to_vec_pretty(&fixture)?,
        ),
        (
            PathBuf::from("tests/synthetic_ground_truth.test.mjs"),
            sub(TIER_B_TEST).into_bytes(),
        ),
        (
            PathBuf::from(".github/workflows/osi-verify.yml"),
            TIER_B_WORKFLOW.as_bytes().to_vec(),
        ),
    ])
}

fn render_tier_c_files(
    slug: &str,
    title: &str,
    discipline: &str,
    engine_owner: &str,
    runtime: &str,
) -> Result<Vec<(PathBuf, Vec<u8>)>> {
    let cap_id = format!("{slug}.analyze");
    let description = format!(
        "Run deterministic {title} Python QC with closed schemas, valid Auto-UI widget hints, LABSTYLE_STRICT=1, and um_per_px calibration enforcement."
    );

    let mut manifest: Value = serde_json::from_str(TIER_C_MANIFEST)?;
    manifest["id"] = json!(slug);
    manifest["name"] = json!(title);
    manifest["tier"] = json!("C");
    manifest["discipline"] = json!(discipline);
    manifest["engineOwner"] = json!(engine_owner);
    manifest["runtime"] = json!(runtime);
    manifest["capabilities"][0]["id"] = json!(cap_id);
    manifest["capabilities"][0]["description"] = json!(description);
    manifest["v1Compat"]["tagline"] = json!(format!(
        "Tier C uv-python assay pipeline ({title}) with Auto-UI widget hints, okabe-ito palette, and LABSTYLE_STRICT=1 verification."
    ));

    let mut schemas: Value = serde_json::from_str(TIER_C_SCHEMAS)?;
    schemas["appId"] = json!(slug);
    schemas["defaults"]["engineOwner"] = json!(engine_owner);
    schemas["capabilities"]["analyze"]["id"] = json!(cap_id);
    schemas["capabilities"]["analyze"]["description"] = json!(description);

    let mut digest: Value = serde_json::from_str(TIER_C_SKILL_DIGEST)?;
    digest["appId"] = json!(slug);
    digest["name"] = json!(title);
    digest["engineOwner"] = json!(engine_owner);
    if let Some(rules) = digest["topRules"].as_array_mut() {
        for (idx, rule) in rules.iter_mut().enumerate() {
            rule["id"] = json!(format!("{slug}-{}", idx + 1));
            if let Some(text) = rule["rule"].as_str() {
                rule["rule"] =
                    json!(replace_simultaneous(text, &[("tier-c-uv-assay", engine_owner)]));
            }
        }
    }
    if let Some(wf) = digest["workflows"].as_array_mut().and_then(|a| a.first_mut()) {
        wf["title"] = json!(format!("Run {title} synthetic ground-truth fixture"));
        wf["example"]["app"] = json!(slug);
    }

    let mut fixture: Value = serde_json::from_str(TIER_C_FIXTURE)?;
    fixture["app"] = json!(slug);
    fixture["engineOwner"] = json!(engine_owner);

    let owner_md = format!("**Engine Owner:** `{engine_owner}`");
    let discipline_md = format!("**Discipline:** {discipline}");
    let app_py = format!("APP_ID = \"{slug}\"");
    let owner_py = format!("ENGINE_OWNER = \"{engine_owner}\"");
    let pairs = [
        ("**Engine Owner:** `tier-c-uv-assay`", owner_md.as_str()),
        ("**Discipline:** biology", discipline_md.as_str()),
        ("APP_ID = \"tier-c-uv-assay\"", app_py.as_str()),
        ("ENGINE_OWNER = \"tier-c-uv-assay\"", owner_py.as_str()),
        ("Tier C Uv Assay", title),
        ("tier-c-uv-assay", slug),
    ];
    let sub = |tmpl: &str| -> String { replace_simultaneous(tmpl, &pairs) };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    parse_manifest(&manifest_bytes)?;
    closed_schema(&manifest["capabilities"][0]["inputSchema"])?;

    let compat_lessons = format!(
        "# {title} (`{slug}`) Lessons Learned\n\nSee [`references/lessons.md`](references/lessons.md) for the canonical QC guardrails and lessons learned.\n"
    );

    Ok(vec![
        (PathBuf::from("osi-app.json"), manifest_bytes),
        (PathBuf::from("schemas.json"), serde_json::to_vec_pretty(&schemas)?),
        (
            PathBuf::from("SKILL.digest.json"),
            canonical_json(&digest)?.into_bytes(),
        ),
        (PathBuf::from("SKILL.md"), sub(TIER_C_SKILL_MD).into_bytes()),
        (
            PathBuf::from("references/method.md"),
            sub(TIER_C_METHOD_MD).into_bytes(),
        ),
        (
            PathBuf::from("references/lessons.md"),
            sub(TIER_C_LESSONS_MD).into_bytes(),
        ),
        (PathBuf::from("lessons.md"), compat_lessons.into_bytes()),
        (
            PathBuf::from("pyproject.toml"),
            sub(TIER_C_PYPROJECT).into_bytes(),
        ),
        (PathBuf::from("adapter.py"), sub(TIER_C_ADAPTER).into_bytes()),
        (
            PathBuf::from("fixtures/synthetic_input.json"),
            serde_json::to_vec_pretty(&fixture)?,
        ),
        (
            PathBuf::from("tests/test_synthetic_ground_truth.py"),
            sub(TIER_C_TEST).into_bytes(),
        ),
        (
            PathBuf::from(".github/workflows/osi-verify.yml"),
            TIER_C_WORKFLOW.as_bytes().to_vec(),
        ),
    ])
}

/// Scaffold a Tier B or Tier C app into `opts.out_dir/<slug>` (or `opts.out_dir` if its basename
/// already matches `<slug>`), refusing to overwrite existing files.
pub fn scaffold_app(opts: &ScaffoldOptions) -> Result<ScaffoldResult> {
    scaffold_app_with_force(opts, false)
}

/// Like [`scaffold_app`], with explicit `--force` overwrite control.
pub fn scaffold_app_with_force(opts: &ScaffoldOptions, force: bool) -> Result<ScaffoldResult> {
    validate_slug(&opts.slug, "slug")?;
    validate_slug(&opts.engine_owner, "engine_owner")?;

    let tier = opts.tier.trim().to_ascii_uppercase();
    if !matches!(tier.as_str(), "B" | "C") {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "WF5 scaffold tier must be B or C",
        ));
    }
    if !matches!(
        opts.discipline.as_str(),
        "biology" | "chemistry" | "analysis"
    ) {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "discipline must be biology, chemistry, or analysis",
        ));
    }

    let runtime_compatible = match tier.as_str() {
        "B" => matches!(opts.runtime.as_str(), "web-wasm" | "mcp-stdio" | "mcp-http"),
        "C" => matches!(opts.runtime.as_str(), "uv-python" | "cli"),
        _ => false,
    };
    if !runtime_compatible {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Incompatible runtime for scaffold tier (Tier B allows web-wasm|mcp-stdio|mcp-http; Tier C allows uv-python|cli)",
        ));
    }

    reject_parent_traversal(&opts.out_dir)?;
    reject_symlink(&opts.out_dir)?;
    let pack_dir = if opts.out_dir.file_name().and_then(|s| s.to_str()) == Some(opts.slug.as_str())
    {
        opts.out_dir.clone()
    } else {
        opts.out_dir.join(&opts.slug)
    };
    reject_parent_traversal(&pack_dir)?;
    reject_forbidden_scaffold_paths(&opts.out_dir, &pack_dir)?;
    reject_symlink(&pack_dir)?;

    let title = display_title(&opts.slug);
    let rendered = if tier == "B" {
        render_tier_b_files(
            &opts.slug,
            &title,
            &opts.discipline,
            &opts.engine_owner,
            &opts.runtime,
        )?
    } else {
        render_tier_c_files(
            &opts.slug,
            &title,
            &opts.discipline,
            &opts.engine_owner,
            &opts.runtime,
        )?
    };

    // Preflight symlink, hardlink, and collision checks before touching disk so a refused write leaves the tree untouched.
    for (rel, _) in &rendered {
        let full = pack_dir.join(rel);
        reject_symlink(&full)?;
        let _ = check_existing_target_for_write(&full, force)?;
    }

    fs::create_dir_all(&pack_dir)?;
    reject_symlink(&pack_dir)?;

    let mut written_files = Vec::with_capacity(rendered.len());
    for (rel, bytes) in rendered {
        let full = pack_dir.join(rel);
        write_atomic(&full, &bytes, force)?;
        written_files.push(full);
    }

    Ok(ScaffoldResult {
        slug: opts.slug.clone(),
        tier,
        engine_owner: opts.engine_owner.clone(),
        pack_dir,
        files: written_files,
        validated: true,
    })
}

// -------------------------------------------------------------------------------------------------
// Standalone external app verifier (`openscienceinfra verify --app <dir>`)
// -------------------------------------------------------------------------------------------------

fn schema_single_non_null_type(schema: &Value) -> Option<&str> {
    match schema.get("type") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Array(arr)) => {
            let mut non_null = arr
                .iter()
                .filter_map(Value::as_str)
                .filter(|t| *t != "null");
            let first = non_null.next()?;
            if non_null.next().is_none() {
                Some(first)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn plain_field_name(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_calibration_field(name: &str) -> bool {
    matches!(
        plain_field_name(name).as_str(),
        "umperpx" | "pxperum" | "umperpixel" | "pixelsperum" | "pixelsizeum"
    )
}

/// Validate `AutoUiRenderer` `x-osi-widget` hints and spatial calibration rules across a JSON Schema.
fn validate_auto_ui_schema(schema: &Value, scope: &str, errors: &mut Vec<String>) {
    fn walk(node: &Value, prop_name: Option<&str>, scope: &str, errors: &mut Vec<String>) {
        let Some(obj) = node.as_object() else {
            return;
        };

        if let Some(name) = prop_name {
            if is_calibration_field(name) {
                if obj.contains_key("default") {
                    errors.push(format!(
                        "{scope}.{name}: spatial calibration field must never define a default value"
                    ));
                }
                if obj.contains_key("const") {
                    errors.push(format!(
                        "{scope}.{name}: spatial calibration field must never hardcode a const value"
                    ));
                }
                if obj.contains_key("enum") {
                    errors.push(format!(
                        "{scope}.{name}: spatial calibration field must never restrict to fixed enum values"
                    ));
                }
                if schema_single_non_null_type(node) == Some("number")
                    || schema_single_non_null_type(node) == Some("integer")
                {
                    let has_pos_excl = obj
                        .get("exclusiveMinimum")
                        .and_then(Value::as_f64)
                        .is_some_and(|v| v >= 0.0);
                    let has_pos_min = obj
                        .get("minimum")
                        .and_then(Value::as_f64)
                        .is_some_and(|v| v > 0.0);
                    if !has_pos_excl && !has_pos_min {
                        errors.push(format!(
                            "{scope}.{name}: spatial calibration field must enforce positive values (exclusiveMinimum >= 0 or minimum > 0)"
                        ));
                    }
                }
            }
        }

        if let Some(widget_val) = obj.get("x-osi-widget") {
            let field_label = prop_name.unwrap_or("<root>");
            let Some(widget) = widget_val.as_str() else {
                errors.push(format!(
                    "{scope}.{field_label}: x-osi-widget must be a string"
                ));
                return;
            };
            let prop_type = schema_single_non_null_type(node);
            match widget {
                "plate-map" | "image-roi-lanes" => {
                    if prop_type != Some("object") {
                        errors.push(format!(
                            "{scope}.{field_label}: AutoUiRenderer object widget \"{widget}\" requires type \"object\", found \"{}\"",
                            prop_type.unwrap_or("unknown")
                        ));
                    }
                }
                "sequence-editor" => {
                    if prop_type != Some("string") {
                        errors.push(format!(
                            "{scope}.{field_label}: AutoUiRenderer string widget \"sequence-editor\" requires type \"string\", found \"{}\"",
                            prop_type.unwrap_or("unknown")
                        ));
                    }
                    if let Some(alpha) = obj.get("x-osi-alphabet") {
                        if !matches!(alpha.as_str(), Some("dna" | "rna" | "protein")) {
                            errors.push(format!(
                                "{scope}.{field_label}: x-osi-alphabet must be one of \"dna\", \"rna\", or \"protein\""
                            ));
                        }
                    }
                }
                "file" => {
                    errors.push(format!(
                        "{scope}.{field_label}: invalid AutoUiRenderer x-osi-widget \"file\"; use \"x-osi-vault-path\": true on a string schema instead"
                    ));
                }
                other => {
                    errors.push(format!(
                        "{scope}.{field_label}: unsupported AutoUiRenderer x-osi-widget \"{other}\" (expected plate-map, image-roi-lanes, or sequence-editor)"
                    ));
                }
            }
        }

        for container in [
            "properties",
            "patternProperties",
            "$defs",
            "definitions",
            "dependentSchemas",
        ] {
            if let Some(map) = obj.get(container).and_then(Value::as_object) {
                for (k, child) in map {
                    let child_name = if container == "properties" {
                        Some(k.as_str())
                    } else {
                        prop_name
                    };
                    walk(child, child_name, scope, errors);
                }
            }
        }
        for combinator in ["allOf", "anyOf", "oneOf", "prefixItems"] {
            if let Some(list) = obj.get(combinator).and_then(Value::as_array) {
                for child in list {
                    walk(child, prop_name, scope, errors);
                }
            }
        }
        for single_kw in ["items", "if", "then", "else", "not", "contains", "propertyNames"] {
            if let Some(sub) = obj.get(single_kw) {
                walk(sub, prop_name, scope, errors);
            }
        }
        if let Some(ap) = obj.get("additionalProperties") {
            if ap.is_object() {
                walk(ap, prop_name, scope, errors);
            }
        }
    }

    walk(schema, None, scope, errors);
}

fn validate_relative_subpath(rel: &str, label: &str) -> std::result::Result<PathBuf, String> {
    if rel.trim().is_empty() {
        return Err(format!("{label} must be a non-empty relative path"));
    }
    if rel.contains('\\') || rel.chars().any(|c| (c as u32) < 32) {
        return Err(format!("{label} `{rel}` contains disallowed characters"));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("{label} `{rel}` must be relative, not absolute"));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(format!(
                "{label} `{rel}` must not escape app directory via `..`"
            ));
        }
    }
    Ok(p.to_path_buf())
}

fn is_recognized_test_filename(name: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        ".test.js",
        ".test.mjs",
        ".test.cjs",
        ".test.ts",
        ".test.tsx",
        ".spec.js",
        ".spec.mjs",
        ".spec.cjs",
        ".spec.ts",
        ".spec.tsx",
        "_test.py",
        "_test.rs",
    ];
    if SUFFIXES.iter().any(|sfx| name.ends_with(sfx)) {
        return true;
    }
    name.starts_with("test_") && name.ends_with(".py") && name.len() > "test_.py".len()
}

fn walk_tests_tree(
    dir: &Path,
    depth: usize,
    entries_seen: &mut usize,
    recognized_non_empty: &mut usize,
) -> Result<()> {
    if depth > MAX_TEST_WALK_DEPTH {
        return Ok(());
    }
    reject_symlink(dir)?;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        *entries_seen += 1;
        if *entries_seen > MAX_TEST_WALK_ENTRIES {
            break;
        }
        let entry_path = entry.path();
        // Always check reject_symlink BEFORE file_type() or is_file() so live & dangling symlinks
        // (even hidden dotfiles or nested subdirectories) are never skipped.
        reject_symlink(&entry_path)?;
        let meta = fs::symlink_metadata(&entry_path)?;
        if meta.file_type().is_symlink() {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Symlinks are not permitted in scaffold or app path",
            ));
        }
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if meta.file_type().is_dir() {
            walk_tests_tree(&entry_path, depth + 1, entries_seen, recognized_non_empty)?;
        } else if meta.file_type().is_file()
            && meta.len() > 0
            && is_recognized_test_filename(&name_str)
        {
            *recognized_non_empty += 1;
        }
    }
    Ok(())
}

fn resolve_confined_pack_script(
    raw_arg: &str,
    app_dir: &Path,
    app_id: &str,
) -> std::result::Result<PathBuf, String> {
    let rel = validate_relative_subpath(raw_arg, "entrypoint adapter/module script")?;
    let pack_prefix = format!("packs/{app_id}/");
    let candidate = if let Some(stripped) = raw_arg.strip_prefix(&pack_prefix) {
        let sub_rel = validate_relative_subpath(stripped, "entrypoint adapter/module script")?;
        let local_stripped = app_dir.join(&sub_rel);
        if fs::symlink_metadata(&local_stripped).is_ok() {
            local_stripped
        } else {
            app_dir.join(&rel)
        }
    } else {
        app_dir.join(&rel)
    };

    reject_symlink(&candidate)
        .map_err(|e| format!("entrypoint script rejected ({:?}): {}", e.code, e.message))?;
    let meta = fs::symlink_metadata(&candidate).map_err(|_| {
        format!(
            "adapter smoke check failed: entrypoint script not found at {}",
            candidate.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "entrypoint script must be a regular non-symlink file inside app directory: {}",
            candidate.display()
        ));
    }
    let canon_app = fs::canonicalize(app_dir)
        .map_err(|e| format!("failed to canonicalize app directory: {e}"))?;
    let canon_script = fs::canonicalize(&candidate)
        .map_err(|e| format!("failed to canonicalize entrypoint script: {e}"))?;
    if !canon_script.starts_with(&canon_app) {
        return Err("entrypoint script escapes app directory".to_owned());
    }
    Ok(canon_script)
}

fn validate_entrypoint_env(
    entrypoint: &Value,
) -> std::result::Result<Vec<(String, String)>, String> {
    const SAFE_ENV_ALLOWLIST: &[&str] = &[
        "LABSTYLE_STRICT",
        "OSI_LOG_LEVEL",
        "LC_ALL",
        "LANG",
        "TZ",
    ];

    let mut validated = Vec::new();
    let Some(env_val) = entrypoint.get("env") else {
        return Ok(validated);
    };
    let Some(env_map) = env_val.as_object() else {
        return Err("entrypoint.env must be a JSON object".to_owned());
    };
    for (k, v) in env_map {
        let Some(val) = v.as_str() else {
            return Err(format!("entrypoint.env `{k}` must be a string"));
        };
        if val.chars().any(|c| (c as u32) < 32) {
            return Err(format!(
                "entrypoint.env `{k}` contains disallowed control characters"
            ));
        }
        if !SAFE_ENV_ALLOWLIST.contains(&k.as_str()) {
            return Err(format!(
                "unsafe or disallowed entrypoint.env variable `{k}` (allowed: {})",
                SAFE_ENV_ALLOWLIST.join(", ")
            ));
        }
        if k == "LABSTYLE_STRICT" && val != "1" {
            return Err("entrypoint.env LABSTYLE_STRICT must equal \"1\"".to_owned());
        }
        validated.push((k.clone(), val.to_owned()));
    }
    Ok(validated)
}

fn build_unknown_arg_probe(
    manifest: &AppManifest,
    first_fixture_rel: Option<&str>,
) -> Option<(String, Value)> {
    let cap = manifest.capabilities.first()?;
    let props = cap
        .input_schema
        .get("properties")
        .and_then(Value::as_object);
    let mut args = serde_json::Map::new();
    if let Some(reqs) = cap
        .input_schema
        .get("required")
        .and_then(Value::as_array)
    {
        for r in reqs.iter().filter_map(Value::as_str) {
            let dummy = match props
                .and_then(|m| m.get(r))
                .and_then(schema_single_non_null_type)
            {
                Some("string") => json!(first_fixture_rel.unwrap_or("probe_input.json")),
                Some("boolean") => json!(true),
                Some("integer") => json!(1),
                Some("number") => json!(1.0),
                Some("array") => json!(["probe"]),
                Some("object") => json!({}),
                _ => json!("probe"),
            };
            args.insert(r.to_owned(), dummy);
        }
    }
    args.insert("__osi_verify_unknown_arg__".into(), json!(true));
    Some((cap.tool.clone(), Value::Object(args)))
}

fn build_calibration_refusal_probe(
    manifest: &AppManifest,
    first_fixture_rel: Option<&str>,
) -> Option<(String, Value)> {
    let fixture_rel = first_fixture_rel?;
    let cap = manifest.capabilities.first()?;
    let props = cap.input_schema.get("properties")?.as_object()?;
    let has_opt_cal = (props.contains_key("um_per_px") || props.contains_key("px_per_um"))
        && !cap
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|reqs| {
                reqs.iter()
                    .filter_map(Value::as_str)
                    .any(|r| r == "um_per_px" || r == "px_per_um")
            });
    if !has_opt_cal {
        return None;
    }
    let required: Vec<&str> = cap
        .input_schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if required.as_slice() != ["inputPath"] || !props.contains_key("inputPath") {
        return None;
    }
    let mut args = serde_json::Map::new();
    args.insert("inputPath".into(), json!(fixture_rel));
    if props
        .get("dryRun")
        .and_then(|p| p.get("type"))
        .and_then(Value::as_str)
        == Some("boolean")
    {
        args.insert("dryRun".into(), json!(true));
    }
    Some((cap.tool.clone(), Value::Object(args)))
}

fn run_adapter_discovery_smoke(
    manifest: &AppManifest,
    app_dir: &Path,
    repo_root: &Path,
    first_fixture_rel: Option<&str>,
) -> std::result::Result<Vec<String>, String> {
    let ep_cmd = manifest
        .entrypoint
        .get("command")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "entrypoint.command is missing or empty".to_owned())?;

    if !matches!(ep_cmd, "node" | "python3" | "python" | "uv") {
        return Err(format!(
            "disallowed entrypoint.command `{ep_cmd}`: external verified packs must use allowlisted host interpreter (`node`, `python3`, `python`, or `uv`)"
        ));
    }

    let safe_env = validate_entrypoint_env(&manifest.entrypoint)?;

    let raw_args = manifest
        .entrypoint
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| "entrypoint.args must be an array".to_owned())?;
    if raw_args.is_empty() {
        return Err("entrypoint.args must not be empty".to_owned());
    }

    let mut str_args = Vec::with_capacity(raw_args.len());
    for a in raw_args {
        let Some(s) = a.as_str() else {
            return Err("entrypoint.args must contain only strings".to_owned());
        };
        if s.chars().any(|c| (c as u32) < 32) {
            return Err("entrypoint.args contains disallowed control characters".to_owned());
        }
        str_args.push(s);
    }

    let canon_app_dir = fs::canonicalize(app_dir)
        .map_err(|e| format!("failed to canonicalize app directory: {e}"))?;
    let ws_str = canon_app_dir.to_string_lossy().into_owned();

    let mut idx = 0usize;
    let mut resolved_args: Vec<String> = Vec::with_capacity(str_args.len());
    if ep_cmd == "uv" {
        if str_args.first().copied() == Some("run") {
            resolved_args.push("run".into());
            idx += 1;
            if matches!(str_args.get(idx).copied(), Some("python3" | "python")) {
                resolved_args.push(str_args[idx].to_owned());
                idx += 1;
            }
        } else {
            return Err("uv entrypoint must begin with `run`".to_owned());
        }
    }

    let expected_shim = if ep_cmd == "node" {
        "shims/js-host.mjs"
    } else {
        "shims/py_host.py"
    };
    let Some(&shim_arg) = str_args.get(idx) else {
        return Err(format!(
            "entrypoint.args missing required host shim `{expected_shim}`"
        ));
    };
    if shim_arg != expected_shim {
        return Err(format!(
            "entrypoint.args must invoke canonical host shim `{expected_shim}`, found `{shim_arg}`"
        ));
    }
    let shim_path = repo_root.join(expected_shim);
    reject_symlink(&shim_path)
        .map_err(|e| format!("host shim symlink check failed: {}", e.message))?;
    if !shim_path.is_file() {
        return Err(format!(
            "adapter smoke check failed: host shim not found at {}",
            shim_path.display()
        ));
    }
    resolved_args.push(shim_path.to_string_lossy().into_owned());
    idx += 1;

    let mut saw_module_or_adapter = false;
    while idx < str_args.len() {
        let flag = str_args[idx];
        match flag {
            "--adapter" if ep_cmd == "node" => {
                let Some(&target) = str_args.get(idx + 1) else {
                    return Err("entrypoint.args `--adapter` requires a relative script path".to_owned());
                };
                if target.contains('{') || target.contains('}') {
                    return Err("entrypoint.args `--adapter` must not contain template placeholders".to_owned());
                }
                let script = resolve_confined_pack_script(target, app_dir, &manifest.id)?;
                resolved_args.push("--adapter".into());
                resolved_args.push(script.to_string_lossy().into_owned());
                saw_module_or_adapter = true;
                idx += 2;
            }
            "--module" if ep_cmd != "node" => {
                let Some(&target) = str_args.get(idx + 1) else {
                    return Err("entrypoint.args `--module` requires a relative Python module file".to_owned());
                };
                if target.contains('{') || target.contains('}') {
                    return Err("entrypoint.args `--module` must not contain template placeholders".to_owned());
                }
                let script = resolve_confined_pack_script(target, app_dir, &manifest.id)?;
                resolved_args.push("--module".into());
                resolved_args.push(script.to_string_lossy().into_owned());
                saw_module_or_adapter = true;
                idx += 2;
            }
            "--workspace-root" => {
                let Some(&ws_tok) = str_args.get(idx + 1) else {
                    return Err("entrypoint.args `--workspace-root` requires `{workspace_root}`".to_owned());
                };
                if ws_tok != "{workspace_root}" {
                    return Err(format!(
                        "entrypoint.args `--workspace-root` must be `{{workspace_root}}`, found `{ws_tok}`"
                    ));
                }
                resolved_args.push("--workspace-root".into());
                resolved_args.push(ws_str.clone());
                idx += 2;
            }
            "--timeout-ms" => {
                let Some(&ms_tok) = str_args.get(idx + 1) else {
                    return Err("entrypoint.args `--timeout-ms` requires a positive integer".to_owned());
                };
                let parsed_ms: u64 = ms_tok
                    .parse()
                    .ok()
                    .filter(|v| *v > 0 && *v <= 300_000)
                    .ok_or_else(|| "entrypoint.args `--timeout-ms` must be in 1..=300000".to_owned())?;
                resolved_args.push("--timeout-ms".into());
                resolved_args.push(parsed_ms.to_string());
                idx += 2;
            }
            other => {
                return Err(format!(
                    "disallowed or unrecognized entrypoint.args token `{other}` during verify --app"
                ));
            }
        }
    }

    if !saw_module_or_adapter {
        return Err(
            "entrypoint.args must specify `--adapter <file>` (node) or `--module <file>` (python)"
                .to_owned(),
        );
    }

    let mut cmd = Command::new(ep_cmd);
    cmd.args(&resolved_args)
        .current_dir(&canon_app_dir)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for key in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "TEMP",
        "TMP",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (k, val) in safe_env {
        if !osi_supervisor::transport::is_protected_env_key(&k) {
            cmd.env(k, val);
        }
    }
    cmd.env("PYTHONNOUSERSITE", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONSAFEPATH", "1");
    if manifest.runtime == "uv-python" || ep_cmd != "node" {
        cmd.env("LABSTYLE_STRICT", "1");
    }
    for (k, v) in osi_core::privacy::PrivacyShield::new(osi_core::privacy::PrivacyTier::StrictOffline)
        .child_env()
    {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn adapter host `{ep_cmd}`: {e}"))?;

    let unknown_probe = build_unknown_arg_probe(manifest, first_fixture_rel);
    let cal_probe = build_calibration_refusal_probe(manifest, first_fixture_rel);

    if let Some(mut stdin) = child.stdin.take() {
        let mut rpc_lines = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "list_tools", "params": {}}),
        ];
        if let Some((ref tool_name, ref unknown_args)) = unknown_probe {
            rpc_lines.push(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "run_tool",
                "params": {
                    "tool": tool_name,
                    "args": unknown_args
                }
            }));
        }
        if let Some((ref tool_name, ref probe_args)) = cal_probe {
            rpc_lines.push(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "run_tool",
                "params": {
                    "tool": tool_name,
                    "args": probe_args
                }
            }));
        }
        rpc_lines.push(json!({"jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": {}}));

        let mut payload = String::new();
        for req in &rpc_lines {
            payload.push_str(&serde_json::to_string(req).unwrap_or_default());
            payload.push('\n');
        }
        if let Err(e) = stdin.write_all(payload.as_bytes()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed writing JSON-RPC smoke request: {e}"));
        }
    }

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing stdout pipe on adapter host".to_owned())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing stderr pipe on adapter host".to_owned())?;

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout_pipe)
            .take(MAX_SMOKE_STREAM_BYTES + 1)
            .read_to_end(&mut buf);
        let overflow = (buf.len() as u64) > MAX_SMOKE_STREAM_BYTES;
        if overflow {
            buf.truncate(MAX_SMOKE_STREAM_BYTES as usize);
        }
        let _ = io::copy(&mut stdout_pipe, &mut io::sink());
        (String::from_utf8_lossy(&buf).into_owned(), overflow)
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr_pipe)
            .take(MAX_SMOKE_STREAM_BYTES + 1)
            .read_to_end(&mut buf);
        let overflow = (buf.len() as u64) > MAX_SMOKE_STREAM_BYTES;
        if overflow {
            buf.truncate(MAX_SMOKE_STREAM_BYTES as usize);
        }
        let _ = io::copy(&mut stderr_pipe, &mut io::sink());
        (String::from_utf8_lossy(&buf).into_owned(), overflow)
    });

    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("adapter discovery smoke check timed out after 15s".to_owned());
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("error waiting for adapter host: {e}")),
        }
    };

    let (stdout_text, stdout_overflow) = stdout_handle.join().unwrap_or_default();
    let (stderr_text, stderr_overflow) = stderr_handle.join().unwrap_or_default();

    if stdout_overflow || stderr_overflow {
        return Err(
            "adapter host exceeded 1 MiB stdout/stderr output cap during verify smoke check"
                .to_owned(),
        );
    }

    if !status.success() {
        let detail = stderr_text.trim();
        return Err(format!(
            "adapter host exited with status {status}{}",
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        ));
    }

    let mut discovered_schemas: BTreeMap<String, Value> = BTreeMap::new();
    let mut saw_list_tools = false;
    let mut saw_unknown_arg_rejection = unknown_probe.is_none();
    let mut saw_cal_refusal = cal_probe.is_none();

    for line in stdout_text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let msg: Value = serde_json::from_str(line).map_err(|e| {
            format!("adapter host emitted non-JSON-RPC stdout line ({e}): {line}")
        })?;
        let req_id = msg.get("id").and_then(Value::as_i64);

        if req_id == Some(3) {
            let err_code = msg.pointer("/error/data/code").and_then(Value::as_str);
            if err_code != Some("UNKNOWN_ARGUMENT") {
                return Err(format!(
                    "live adapter failed closed-schema unknown-argument probe (expected error.data.code == \"UNKNOWN_ARGUMENT\", got {msg})"
                ));
            }
            saw_unknown_arg_rejection = true;
            continue;
        }

        if let Some(err) = msg.get("error") {
            return Err(format!(
                "adapter host returned JSON-RPC error on id {:?}: {err}",
                req_id
            ));
        }

        if req_id == Some(2) {
            saw_list_tools = true;
            let tools = msg
                .pointer("/result/tools")
                .and_then(Value::as_array)
                .ok_or_else(|| "list_tools response missing result.tools array".to_owned())?;
            for tool in tools {
                if let Some(name) = tool.get("name").and_then(Value::as_str) {
                    let schema = tool.get("inputSchema").cloned().unwrap_or(Value::Null);
                    discovered_schemas.insert(name.to_owned(), schema);
                }
            }
        } else if req_id == Some(4) {
            let cal_status = msg
                .pointer("/result/calibration/status")
                .and_then(Value::as_str);
            let um_val = msg.pointer("/result/calibration/um_per_px");
            let um_camel = msg.pointer("/result/calibration/umPerPx");
            let um_is_null = um_val.is_none_or(Value::is_null) && um_camel.is_none_or(Value::is_null);
            if cal_status != Some("refused") || !um_is_null {
                return Err(format!(
                    "live adapter failed spatial calibration refusal probe when um_per_px was omitted (expected calibration.status == \"refused\" and um_per_px == null, got {})",
                    msg.get("result").unwrap_or(&Value::Null)
                ));
            }
            saw_cal_refusal = true;
        }
    }

    if !saw_list_tools {
        return Err("adapter host did not respond to list_tools JSON-RPC request".to_owned());
    }
    if !saw_unknown_arg_rejection {
        return Err("adapter host did not respond to unknown-argument smoke probe".to_owned());
    }
    if !saw_cal_refusal {
        return Err("adapter host did not respond to missing-um_per_px calibration refusal probe".to_owned());
    }

    for cap in &manifest.capabilities {
        let Some(live_schema) = discovered_schemas.get(&cap.tool) else {
            let found: Vec<&String> = discovered_schemas.keys().collect();
            return Err(format!(
                "manifest capability tool `{}` was not discovered by live adapter list_tools (found: {:?})",
                cap.tool, found
            ));
        };
        if !live_schema.is_object() {
            return Err(format!(
                "live adapter tool `{}` returned missing or non-object inputSchema in list_tools",
                cap.tool
            ));
        }
        closed_schema(live_schema).map_err(|e| {
            format!(
                "live adapter tool `{}` inputSchema in list_tools is not closed: {}",
                cap.tool, e.message
            )
        })?;
        let manifest_canon = canonical_json(&cap.input_schema)
            .map_err(|e| format!("failed canonicalizing manifest inputSchema: {}", e.message))?;
        let live_canon = canonical_json(live_schema)
            .map_err(|e| format!("failed canonicalizing live inputSchema: {}", e.message))?;
        if manifest_canon != live_canon {
            return Err(format!(
                "live adapter tool `{}` inputSchema in list_tools drifts from osi-app.json capability inputSchema",
                cap.tool
            ));
        }
    }

    Ok(discovered_schemas.into_keys().collect())
}

fn build_verify_checks(
    manifest_valid: bool,
    closed_schemas: bool,
    required_files_ok: bool,
    palette_ok: bool,
    auto_ui_widgets_ok: bool,
    adapter_smoke_ok: bool,
    errors: &[String],
) -> (Vec<AppVerifyCheck>, Vec<String>) {
    let pick_detail = |ok: bool, pass_msg: &str, keywords: &[&str], fallback_fail: &str| -> String {
        if ok {
            return pass_msg.to_owned();
        }
        errors
            .iter()
            .find(|e| keywords.iter().any(|kw| e.contains(kw)))
            .cloned()
            .unwrap_or_else(|| fallback_fail.to_owned())
    };

    let checks = vec![
        AppVerifyCheck {
            id: "manifest".into(),
            ok: manifest_valid,
            message: pick_detail(
                manifest_valid,
                "osi-app.json conforms to schemas/osi-app.v2.schema.json",
                &["osi-app.json failed", "osi-app.json is not valid", "missing required file: osi-app.json"],
                "osi-app.json failed osi-app.v2 validation",
            ),
            remediation_hint: (!manifest_valid).then(|| {
                "Ensure osi-app.json exists as a regular UTF-8 JSON file with schemaVersion \"osi-app.v2\", valid lowercase slug id, version, tier, runtime, capabilities, and summary_only privacyFloor.".into()
            }),
        },
        AppVerifyCheck {
            id: "closedSchemas".into(),
            ok: closed_schemas,
            message: pick_detail(
                closed_schemas,
                "All capability input/output schemas are closed and synchronized between osi-app.json and schemas.json",
                &["not closed", "allowlistOnly", "missing from schemas.json", "not declared in osi-app.json", "drifts from osi-app.json", "missing inputSchema", "schemas.json"],
                "One or more capability schemas are open, missing, or out of sync between osi-app.json and schemas.json",
            ),
            remediation_hint: (!closed_schemas).then(|| {
                "Set \"additionalProperties\": false on every inputSchema and outputSchema object, set \"allowlistOnly\": true in schemas.json, and keep tool names and inputSchema definitions identical across osi-app.json and schemas.json.".into()
            }),
        },
        AppVerifyCheck {
            id: "requiredFiles".into(),
            ok: required_files_ok,
            message: pick_detail(
                required_files_ok,
                "SKILL.md, SKILL.digest.json, references/{method,lessons}.md, conformanceFixtures, and tests/ are present and valid",
                &["missing required", "required file is empty", "SKILL.digest.json", "conformanceFixtures", "tests/"],
                "Required documentation, digest, conformance fixtures, or test files are missing or invalid",
            ),
            remediation_hint: (!required_files_ok).then(|| {
                "Provide non-empty regular files SKILL.md, SKILL.digest.json (schemaVersion \"osi-skill-digest.v1\", appId matching osi-app.json, non-empty topRules with id and rule), references/method.md, references/lessons.md, valid JSON conformanceFixtures, and at least one non-empty test file under tests/ (*.test.mjs or test_*.py).".into()
            }),
        },
        AppVerifyCheck {
            id: "palette".into(),
            ok: palette_ok,
            message: pick_detail(
                palette_ok,
                "schemas.json declares CVD-safe defaults.palette = \"okabe-ito\"",
                &["defaults.palette"],
                "schemas.json does not declare defaults.palette = \"okabe-ito\"",
            ),
            remediation_hint: (!palette_ok).then(|| {
                "Set \"defaults\": { \"palette\": \"okabe-ito\" } in schemas.json to enforce the color-vision-deficiency-safe Okabe-Ito categorical palette.".into()
            }),
        },
        AppVerifyCheck {
            id: "autoUiWidgets".into(),
            ok: auto_ui_widgets_ok,
            message: pick_detail(
                auto_ui_widgets_ok,
                "AutoUiRenderer x-osi-widget hints and spatial calibration rules are valid",
                &["x-osi-widget", "x-osi-alphabet", "spatial calibration field"],
                "Invalid AutoUiRenderer x-osi-widget hint or fabricated spatial calibration schema rule",
            ),
            remediation_hint: (!auto_ui_widgets_ok).then(|| {
                "Use \"plate-map\" or \"image-roi-lanes\" only on type \"object\" properties, \"sequence-editor\" only on type \"string\" (with x-osi-alphabet dna|rna|protein), replace x-osi-widget \"file\" with \"x-osi-vault-path\": true, and remove default/const/enum fabrication while setting exclusiveMinimum: 0 on um_per_px / px_per_um.".into()
            }),
        },
        AppVerifyCheck {
            id: "adapterSmoke".into(),
            ok: adapter_smoke_ok,
            message: pick_detail(
                adapter_smoke_ok,
                "Live adapter host passed tool discovery, closed-schema parity, unknown-argument rejection, and calibration refusal probes",
                &["entrypoint", "adapter", "list_tools", "unknown-argument", "calibration refusal"],
                "Live adapter discovery or contract smoke probe failed",
            ),
            remediation_hint: (!adapter_smoke_ok).then(|| {
                "Configure entrypoint.command to `node` (with `shims/js-host.mjs --adapter <rel.mjs>`) or `python3`/`uv` (with `shims/py_host.py --module <rel.py>`), remove disallowed entrypoint.env overrides, return closed inputSchemas matching osi-app.json from list_tools, reject unknown arguments with UNKNOWN_ARGUMENT, and return calibration = { status: \"refused\", um_per_px: null } when calibration is omitted.".into()
            }),
        },
    ];

    let remediation_hints: Vec<String> = checks
        .iter()
        .filter_map(|c| c.remediation_hint.clone())
        .collect();
    (checks, remediation_hints)
}

/// Verify an external standalone OSI app directory against v2 manifest schema, closed schemas,
/// required docs/tests, `okabe-ito` default palette, `AutoUiRenderer` widget hints, and a live
/// adapter discovery + contract smoke check (`shims/js-host.mjs` / `shims/py_host.py`).
pub fn verify_app_dir(app_dir: &Path, repo_root: &Path) -> Result<AppVerifyReport> {
    reject_parent_traversal(app_dir)?;
    reject_symlink(app_dir)?;
    match fs::symlink_metadata(app_dir) {
        Ok(m) if m.file_type().is_dir() => {}
        _ => {
            return Err(OsiError::new(
                ErrorCode::NotFound,
                "App directory not found",
            ));
        }
    }

    let mut errors = Vec::new();
    let mut manifest_valid = false;
    let mut closed_schemas = true;
    let mut required_files_ok = true;
    let mut palette_ok = false;
    let mut auto_ui_widgets_ok = true;
    let mut adapter_smoke_ok = false;
    let mut discovered_tools = Vec::new();

    let fallback_name = app_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_owned();
    let mut app_id = fallback_name;
    let mut version = "0.0.0".to_owned();
    let mut tier = "?".to_owned();
    let mut runtime = "unknown".to_owned();

    // 1. Parse raw osi-app.json (symlink-first + O_NOFOLLOW | O_NONBLOCK + bounded read)
    let manifest_path = app_dir.join("osi-app.json");
    let mut parsed_manifest: Option<AppManifest> = None;
    let mut raw_manifest_doc: Option<Value> = None;
    let mut manifest_input_schemas: BTreeMap<String, Value> = BTreeMap::new();
    let mut first_valid_fixture_rel: Option<String> = None;

    match read_regular_file_bounded(&manifest_path, MAX_VERIFY_FILE_BYTES)? {
        BoundedFileRead::Missing => {
            errors.push("missing required file: osi-app.json".to_owned());
            closed_schemas = false;
            required_files_ok = false;
        }
        BoundedFileRead::Rejected(reason) => {
            errors.push(format!("invalid osi-app.json: {reason}"));
            closed_schemas = false;
            required_files_ok = false;
        }
        BoundedFileRead::Bytes(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(raw_manifest) => {
                if let Some(id) = raw_manifest.get("id").and_then(Value::as_str) {
                    app_id = id.to_owned();
                }
                if let Some(v) = raw_manifest.get("version").and_then(Value::as_str) {
                    version = v.to_owned();
                }
                if let Some(t) = raw_manifest.get("tier").and_then(Value::as_str) {
                    tier = t.to_owned();
                }
                if let Some(r) = raw_manifest.get("runtime").and_then(Value::as_str) {
                    runtime = r.to_owned();
                }

                if let Some(caps) = raw_manifest.get("capabilities").and_then(Value::as_array) {
                    for (idx, cap) in caps.iter().enumerate() {
                        let tool_name = cap
                            .get("tool")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("capabilities[{idx}]"));
                        if let Some(in_schema) = cap.get("inputSchema") {
                            manifest_input_schemas.insert(tool_name.clone(), in_schema.clone());
                            if let Err(e) = closed_schema(in_schema) {
                                closed_schemas = false;
                                errors.push(format!(
                                    "osi-app.json capability `{tool_name}` inputSchema is not closed (requires additionalProperties: false): {}",
                                    e.message
                                ));
                            }
                            let mut widget_errs = Vec::new();
                            validate_auto_ui_schema(
                                in_schema,
                                &format!("osi-app.json:{tool_name}"),
                                &mut widget_errs,
                            );
                            if !widget_errs.is_empty() {
                                auto_ui_widgets_ok = false;
                                errors.extend(widget_errs);
                            }
                        } else {
                            closed_schemas = false;
                            errors.push(format!(
                                "osi-app.json capability `{tool_name}` missing inputSchema"
                            ));
                        }
                        if let Some(out_schema) = cap.get("outputSchema") {
                            if let Err(e) = closed_schema(out_schema) {
                                closed_schemas = false;
                                errors.push(format!(
                                    "osi-app.json capability `{tool_name}` outputSchema is not closed: {}",
                                    e.message
                                ));
                            }
                        }
                    }
                }

                match parse_manifest(&bytes) {
                    Ok(m) => {
                        manifest_valid = true;
                        parsed_manifest = Some(m);
                    }
                    Err(e) => {
                        errors.push(format!(
                            "osi-app.json failed osi-app.v2.schema.json validation: {}",
                            e.message
                        ));
                    }
                }
                raw_manifest_doc = Some(raw_manifest);
            }
            Err(e) => {
                closed_schemas = false;
                errors.push(format!("osi-app.json is not valid JSON: {e}"));
            }
        },
    }

    // 2. Validate schemas.json (allowlistOnly, closed schemas, exact inputSchema parity with osi-app.json, okabe-ito palette, AutoUiRenderer hints)
    let schemas_path = app_dir.join("schemas.json");
    match read_regular_file_bounded(&schemas_path, MAX_VERIFY_FILE_BYTES)? {
        BoundedFileRead::Missing => {
            required_files_ok = false;
            closed_schemas = false;
            errors.push("missing required file: schemas.json".to_owned());
        }
        BoundedFileRead::Rejected(reason) => {
            required_files_ok = false;
            closed_schemas = false;
            errors.push(format!("invalid schemas.json: {reason}"));
        }
        BoundedFileRead::Bytes(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(sdoc) => {
                if sdoc.get("allowlistOnly") != Some(&Value::Bool(true)) {
                    closed_schemas = false;
                    errors.push("schemas.json must declare allowlistOnly: true".to_owned());
                }
                if let Some(m) = parsed_manifest.as_ref() {
                    if sdoc.get("appId").and_then(Value::as_str) != Some(m.id.as_str()) {
                        errors.push(format!(
                            "schemas.json appId must match osi-app.json id `{}`",
                            m.id
                        ));
                    }
                }
                if sdoc.pointer("/defaults/palette").and_then(Value::as_str) == Some("okabe-ito") {
                    palette_ok = true;
                } else {
                    errors.push(
                        "schemas.json must declare defaults.palette = \"okabe-ito\"".to_owned(),
                    );
                }

                if let Some(caps) = sdoc.get("capabilities").and_then(Value::as_object) {
                    if caps.is_empty() {
                        closed_schemas = false;
                        errors.push("schemas.json capabilities map must not be empty".to_owned());
                    }
                    if !manifest_input_schemas.is_empty() {
                        for tool_name in manifest_input_schemas.keys() {
                            if !caps.contains_key(tool_name) {
                                closed_schemas = false;
                                errors.push(format!(
                                    "osi-app.json capability `{tool_name}` is missing from schemas.json capabilities"
                                ));
                            }
                        }
                        for tool_name in caps.keys() {
                            if !manifest_input_schemas.contains_key(tool_name) {
                                closed_schemas = false;
                                errors.push(format!(
                                    "schemas.json capability `{tool_name}` is not declared in osi-app.json capabilities"
                                ));
                            }
                        }
                    }
                    for (tool_name, cap) in caps {
                        if let Some(in_schema) = cap.get("inputSchema") {
                            if let Err(e) = closed_schema(in_schema) {
                                closed_schemas = false;
                                errors.push(format!(
                                    "schemas.json capability `{tool_name}` inputSchema is not closed: {}",
                                    e.message
                                ));
                            }
                            if let Some(m_in_schema) = manifest_input_schemas.get(tool_name) {
                                match (canonical_json(m_in_schema), canonical_json(in_schema)) {
                                    (Ok(mc), Ok(sc)) if mc != sc => {
                                        closed_schemas = false;
                                        errors.push(format!(
                                            "schemas.json capability `{tool_name}` inputSchema drifts from osi-app.json capability inputSchema"
                                        ));
                                    }
                                    (Err(e), _) | (_, Err(e)) => {
                                        closed_schemas = false;
                                        errors.push(format!(
                                            "failed canonicalizing `{tool_name}` inputSchema: {}",
                                            e.message
                                        ));
                                    }
                                    _ => {}
                                }
                            }
                            let mut widget_errs = Vec::new();
                            validate_auto_ui_schema(
                                in_schema,
                                &format!("schemas.json:{tool_name}"),
                                &mut widget_errs,
                            );
                            if !widget_errs.is_empty() {
                                auto_ui_widgets_ok = false;
                                errors.extend(widget_errs);
                            }
                        } else {
                            closed_schemas = false;
                            errors.push(format!(
                                "schemas.json capability `{tool_name}` missing inputSchema"
                            ));
                        }
                        if let Some(out_schema) = cap.get("outputSchema") {
                            if let Err(e) = closed_schema(out_schema) {
                                closed_schemas = false;
                                errors.push(format!(
                                    "schemas.json capability `{tool_name}` outputSchema is not closed: {}",
                                    e.message
                                ));
                            }
                        }
                    }
                } else {
                    closed_schemas = false;
                    errors.push("schemas.json missing capabilities object".to_owned());
                }
            }
            Err(e) => {
                closed_schemas = false;
                errors.push(format!("schemas.json is not valid JSON: {e}"));
            }
        },
    }

    // 3. Required documentation, SKILL.digest.json contract, conformanceFixtures, & recursive tests/ tree
    for rel in [
        "SKILL.md",
        "SKILL.digest.json",
        "references/method.md",
        "references/lessons.md",
    ] {
        let p = app_dir.join(rel);
        match read_regular_file_bounded(&p, MAX_VERIFY_FILE_BYTES)? {
            BoundedFileRead::Missing => {
                required_files_ok = false;
                errors.push(format!("missing required file: {rel}"));
            }
            BoundedFileRead::Rejected(reason) => {
                required_files_ok = false;
                errors.push(format!("invalid required file {rel}: {reason}"));
            }
            BoundedFileRead::Bytes(bytes) => {
                if bytes.is_empty() {
                    required_files_ok = false;
                    errors.push(format!("required file is empty: {rel}"));
                } else if rel == "SKILL.digest.json" {
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(dig) => {
                            if dig.get("schemaVersion").and_then(Value::as_str)
                                != Some("osi-skill-digest.v1")
                            {
                                required_files_ok = false;
                                errors.push(
                                    "SKILL.digest.json must declare schemaVersion = \"osi-skill-digest.v1\""
                                        .to_owned(),
                                );
                            }
                            if dig.get("appId").and_then(Value::as_str) != Some(app_id.as_str()) {
                                required_files_ok = false;
                                errors.push(format!(
                                    "SKILL.digest.json appId must match osi-app.json id `{app_id}`"
                                ));
                            }
                            for src_field in ["sourceSkillPath", "sourceLessonsPath"] {
                                match dig.get(src_field).and_then(Value::as_str) {
                                    Some(src_rel) => match validate_relative_subpath(src_rel, src_field) {
                                        Ok(rel_pb) => {
                                            let src_target = app_dir.join(rel_pb);
                                            match read_regular_file_bounded(&src_target, MAX_VERIFY_FILE_BYTES)? {
                                                BoundedFileRead::Bytes(b) if !b.is_empty() => {}
                                                _ => {
                                                    required_files_ok = false;
                                                    errors.push(format!(
                                                        "SKILL.digest.json {src_field} `{src_rel}` must point to a non-empty regular file"
                                                    ));
                                                }
                                            }
                                        }
                                        Err(msg) => {
                                            required_files_ok = false;
                                            errors.push(format!("SKILL.digest.json {msg}"));
                                        }
                                    },
                                    None => {
                                        required_files_ok = false;
                                        errors.push(format!(
                                            "SKILL.digest.json must declare {src_field}"
                                        ));
                                    }
                                }
                            }
                            let valid_rules = dig
                                .get("topRules")
                                .and_then(Value::as_array)
                                .is_some_and(|arr| {
                                    !arr.is_empty()
                                        && arr.iter().all(|item| {
                                            item.get("id")
                                                .and_then(Value::as_str)
                                                .is_some_and(|s| !s.trim().is_empty())
                                                && item
                                                    .get("rule")
                                                    .and_then(Value::as_str)
                                                    .is_some_and(|s| !s.trim().is_empty())
                                        })
                                });
                            if !valid_rules {
                                required_files_ok = false;
                                errors.push(
                                    "SKILL.digest.json topRules must be a non-empty array of objects with non-empty `id` and `rule` strings"
                                        .to_owned(),
                                );
                            }
                        }
                        Err(e) => {
                            required_files_ok = false;
                            errors.push(format!("SKILL.digest.json is not valid JSON: {e}"));
                        }
                    }
                }
            }
        }
    }

    if let Some(ref raw_manifest) = raw_manifest_doc {
        if let Some(fixtures_val) = raw_manifest.get("conformanceFixtures") {
            match fixtures_val.as_array() {
                Some(arr) if !arr.is_empty() => {
                    for item in arr {
                        let Some(rel_str) = item.as_str() else {
                            required_files_ok = false;
                            errors.push(
                                "osi-app.json conformanceFixtures entries must be relative path strings"
                                    .to_owned(),
                            );
                            continue;
                        };
                        match validate_relative_subpath(rel_str, "conformanceFixtures") {
                            Ok(rel_pb) => {
                                let fix_path = app_dir.join(rel_pb);
                                match read_regular_file_bounded(&fix_path, MAX_VERIFY_FILE_BYTES)? {
                                    BoundedFileRead::Missing => {
                                        required_files_ok = false;
                                        errors.push(format!(
                                            "missing declared conformanceFixtures file: {rel_str}"
                                        ));
                                    }
                                    BoundedFileRead::Rejected(reason) => {
                                        required_files_ok = false;
                                        errors.push(format!(
                                            "invalid conformanceFixtures file {rel_str}: {reason}"
                                        ));
                                    }
                                    BoundedFileRead::Bytes(bytes) => {
                                        if serde_json::from_slice::<Value>(&bytes).is_err() {
                                            required_files_ok = false;
                                            errors.push(format!(
                                                "conformanceFixtures file `{rel_str}` is not valid JSON"
                                            ));
                                        } else if first_valid_fixture_rel.is_none() {
                                            first_valid_fixture_rel = Some(rel_str.to_owned());
                                        }
                                    }
                                }
                            }
                            Err(msg) => {
                                required_files_ok = false;
                                errors.push(msg);
                            }
                        }
                    }
                }
                _ => {
                    required_files_ok = false;
                    errors.push(
                        "osi-app.json conformanceFixtures must be a non-empty array when present"
                            .to_owned(),
                    );
                }
            }
        }
    }

    let tests_dir = app_dir.join("tests");
    reject_symlink(&tests_dir)?;
    match fs::symlink_metadata(&tests_dir) {
        Ok(m) if m.file_type().is_dir() => {
            let mut entries_seen = 0usize;
            let mut recognized_non_empty = 0usize;
            walk_tests_tree(
                &tests_dir,
                0,
                &mut entries_seen,
                &mut recognized_non_empty,
            )?;
            if recognized_non_empty == 0 {
                required_files_ok = false;
                errors.push(
                    "tests/ directory must contain at least one non-empty recognized test file (*.test.{mjs,js,ts}, *.spec.*, test_*.py, *_test.py)"
                        .to_owned(),
                );
            }
        }
        _ => {
            required_files_ok = false;
            errors.push("missing required directory: tests/".to_owned());
        }
    }

    // 4. Live adapter discovery + closed-schema parity + unknown-argument + calibration-refusal smoke check
    if let Some(ref manifest) = parsed_manifest {
        match run_adapter_discovery_smoke(
            manifest,
            app_dir,
            repo_root,
            first_valid_fixture_rel.as_deref(),
        ) {
            Ok(tools) => {
                adapter_smoke_ok = true;
                discovered_tools = tools;
            }
            Err(msg) => {
                errors.push(msg);
            }
        }
    }

    let ok = errors.is_empty()
        && manifest_valid
        && closed_schemas
        && required_files_ok
        && palette_ok
        && auto_ui_widgets_ok
        && adapter_smoke_ok;

    let (checks, remediation_hints) = build_verify_checks(
        manifest_valid,
        closed_schemas,
        required_files_ok,
        palette_ok,
        auto_ui_widgets_ok,
        adapter_smoke_ok,
        &errors,
    );

    Ok(AppVerifyReport {
        ok,
        app: app_id,
        version,
        tier,
        runtime,
        app_dir: app_dir.to_string_lossy().into_owned(),
        manifest_valid,
        closed_schemas,
        required_files_ok,
        palette_ok,
        auto_ui_widgets_ok,
        adapter_smoke_ok,
        discovered_tools,
        checks,
        remediation_hints,
        errors,
    })
}
