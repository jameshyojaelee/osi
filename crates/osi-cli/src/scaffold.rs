//! WF5 App Factory scaffolder (`openscienceinfra new` / `scaffold`) and standalone
//! external app verifier (`openscienceinfra verify --app <dir>`).

use osi_core::canonical::canonical_json;
use osi_core::manifest::{AppManifest, parse_manifest};
use osi_core::schema_gate::closed_schema;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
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
            "Parent directory traversal ('..') is not permitted in scaffold output path",
        ));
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
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components do not exist yet, so no further symlink can exist.
                break;
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        reject_symlink(parent)?;
        fs::create_dir_all(parent)?;
    }
    reject_symlink(path)?;

    if !force && fs::symlink_metadata(path).is_ok() {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Refusing to overwrite existing scaffold file; pass --force to overwrite",
        ));
    }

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
        opts.mode(0o644);
    }
    let mut f = opts.open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        if force {
            fs::rename(&tmp, path)?;
        } else {
            // Atomic no-clobber link on POSIX/macOS/Windows; fails if target raced into existence.
            match fs::hard_link(&tmp, path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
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
                rule["rule"] = json!(text.replace("sigcurve", engine_owner));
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

    let sub = |tmpl: &str| -> String {
        tmpl.replace("sigcurve", engine_owner)
            .replace("Tier B Microapp", title)
            .replace("tier-b-microapp", slug)
            .replace(
                "**Discipline:** biology",
                &format!("**Discipline:** {discipline}"),
            )
    };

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
                rule["rule"] = json!(text.replace("tier-c-uv-assay", engine_owner));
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

    let sub = |tmpl: &str| -> String {
        tmpl.replace("Tier C Uv Assay", title)
            .replace(
                "**Engine Owner:** `tier-c-uv-assay`",
                &format!("**Engine Owner:** `{engine_owner}`"),
            )
            .replace(
                "**Discipline:** biology",
                &format!("**Discipline:** {discipline}"),
            )
            .replace(
                "ENGINE_OWNER = \"tier-c-uv-assay\"",
                &format!("ENGINE_OWNER = \"{engine_owner}\""),
            )
            .replace("tier-c-uv-assay", slug)
    };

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
    if !matches!(
        opts.runtime.as_str(),
        "web-wasm" | "mcp-stdio" | "mcp-http" | "native-sidecar" | "uv-python" | "cli"
    ) {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Unsupported runtime for scaffolded pack",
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

    // Preflight symlink and collision checks before touching disk so a refused write leaves the tree untouched.
    for (rel, _) in &rendered {
        let full = pack_dir.join(rel);
        reject_symlink(&full)?;
        if !force && fs::symlink_metadata(&full).is_ok() {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Target app directory already exists; pass --force to overwrite",
            ));
        }
    }

    fs::create_dir_all(&pack_dir)?;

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
            if is_calibration_field(name) && obj.contains_key("default") {
                errors.push(format!(
                    "{scope}.{name}: spatial calibration field must never define a default value"
                ));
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

        for container in ["properties", "patternProperties", "$defs", "definitions"] {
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
        if let Some(items) = obj.get("items") {
            walk(items, prop_name, scope, errors);
        }
    }

    walk(schema, None, scope, errors);
}

fn is_script_arg_path(arg: &str) -> bool {
    arg.starts_with("shims/")
        || arg.starts_with("packs/")
        || arg.ends_with(".js")
        || arg.ends_with(".mjs")
        || arg.ends_with(".py")
}

fn resolve_app_arg_path(arg: &str, app_dir: &Path, repo_root: &Path, app_id: &str) -> PathBuf {
    let p = Path::new(arg);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    let local = app_dir.join(arg);
    if local.is_file() {
        return local;
    }
    let pack_prefix = format!("packs/{app_id}/");
    if let Some(stripped) = arg.strip_prefix(&pack_prefix) {
        let local_stripped = app_dir.join(stripped);
        if local_stripped.is_file() {
            return local_stripped;
        }
    }
    repo_root.join(arg)
}

fn run_adapter_discovery_smoke(
    manifest: &AppManifest,
    app_dir: &Path,
    repo_root: &Path,
) -> std::result::Result<Vec<String>, String> {
    let projects_root = std::env::var("OSI_PROJECTS_ROOT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            repo_root
                .parent()
                .unwrap_or(repo_root)
                .to_string_lossy()
                .into_owned()
        });
    let ep_cmd_raw = manifest
        .entrypoint
        .get("command")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "entrypoint.command is missing or empty".to_owned())?;
    let ep_cmd = ep_cmd_raw.replace("{projects_root}", &projects_root);

    let raw_args = manifest
        .entrypoint
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| "entrypoint.args must be an array".to_owned())?;

    let ws_str = app_dir.to_string_lossy().into_owned();
    let mut resolved_args = Vec::with_capacity(raw_args.len());
    for a in raw_args {
        let Some(raw) = a.as_str() else {
            return Err("entrypoint.args must contain only strings".to_owned());
        };
        let substituted = raw
            .replace("{projects_root}", &projects_root)
            .replace("{workspace_root}", &ws_str);
        if is_script_arg_path(&substituted) {
            let path = resolve_app_arg_path(&substituted, app_dir, repo_root, &manifest.id);
            if !path.is_file() {
                return Err(format!(
                    "adapter smoke check failed: entrypoint script not found at {}",
                    path.display()
                ));
            }
            resolved_args.push(path.to_string_lossy().into_owned());
        } else {
            resolved_args.push(substituted);
        }
    }

    let mut cmd = Command::new(&ep_cmd);
    cmd.args(&resolved_args)
        .current_dir(app_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(env_map) = manifest.entrypoint.get("env").and_then(Value::as_object) {
        for (k, v) in env_map {
            if let Some(val) = v.as_str() {
                cmd.env(k, val);
            }
        }
    }
    if manifest.runtime == "uv-python" {
        cmd.env("LABSTYLE_STRICT", "1");
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn adapter host `{ep_cmd}`: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let requests = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"list_tools\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"shutdown\",\"params\":{}}\n"
        );
        if let Err(e) = stdin.write_all(requests.as_bytes()) {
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
        let mut buf = String::new();
        let _ = stdout_pipe.read_to_string(&mut buf);
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr_pipe.read_to_string(&mut buf);
        buf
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

    let stdout_text = stdout_handle.join().unwrap_or_default();
    let stderr_text = stderr_handle.join().unwrap_or_default();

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

    let mut discovered = BTreeSet::new();
    let mut saw_list_tools = false;
    for line in stdout_text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let msg: Value = serde_json::from_str(line).map_err(|e| {
            format!("adapter host emitted non-JSON-RPC stdout line ({e}): {line}")
        })?;
        if let Some(err) = msg.get("error") {
            return Err(format!("adapter host returned JSON-RPC error: {err}"));
        }
        if msg.get("id") == Some(&json!(2)) {
            saw_list_tools = true;
            let tools = msg
                .pointer("/result/tools")
                .and_then(Value::as_array)
                .ok_or_else(|| "list_tools response missing result.tools array".to_owned())?;
            for tool in tools {
                if let Some(name) = tool.get("name").and_then(Value::as_str) {
                    discovered.insert(name.to_owned());
                }
            }
        }
    }

    if !saw_list_tools {
        return Err("adapter host did not respond to list_tools JSON-RPC request".to_owned());
    }

    for cap in &manifest.capabilities {
        if !discovered.contains(&cap.tool) {
            return Err(format!(
                "manifest capability tool `{}` was not discovered by live adapter list_tools (found: {:?})",
                cap.tool, discovered
            ));
        }
    }

    Ok(discovered.into_iter().collect())
}

/// Verify an external standalone OSI app directory against v2 manifest schema, closed schemas,
/// required docs/tests, `okabe-ito` default palette, `AutoUiRenderer` widget hints, and a live
/// adapter discovery smoke check (`shims/js-host.mjs` / `shims/py_host.py`).
pub fn verify_app_dir(app_dir: &Path, repo_root: &Path) -> Result<AppVerifyReport> {
    reject_symlink(app_dir)?;
    if !app_dir.is_dir() {
        return Err(OsiError::new(
            ErrorCode::NotFound,
            "App directory not found",
        ));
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

    // 1. Parse raw osi-app.json and validate against schemas/osi-app.v2.schema.json
    let manifest_path = app_dir.join("osi-app.json");
    let mut parsed_manifest: Option<AppManifest> = None;
    if !manifest_path.is_file() {
        errors.push("missing required file: osi-app.json".to_owned());
        closed_schemas = false;
        required_files_ok = false;
    } else {
        reject_symlink(&manifest_path)?;
        let bytes = fs::read(&manifest_path)?;
        match serde_json::from_slice::<Value>(&bytes) {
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

                // Always inspect capability schemas for closed-schema and AutoUiRenderer checks
                // so diagnostics pinpoint the exact root cause even when parse_manifest fails.
                if let Some(caps) = raw_manifest.get("capabilities").and_then(Value::as_array) {
                    for (idx, cap) in caps.iter().enumerate() {
                        let tool_name = cap
                            .get("tool")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("capabilities[{idx}]"));
                        if let Some(in_schema) = cap.get("inputSchema") {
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
                            if out_schema.get("type") == Some(&json!("object")) {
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
            }
            Err(e) => {
                closed_schemas = false;
                errors.push(format!("osi-app.json is not valid JSON: {e}"));
            }
        }
    }

    // 2. Validate schemas.json (allowlistOnly, closed schemas, okabe-ito palette, AutoUiRenderer hints)
    let schemas_path = app_dir.join("schemas.json");
    if !schemas_path.is_file() {
        required_files_ok = false;
        closed_schemas = false;
        errors.push("missing required file: schemas.json".to_owned());
    } else {
        reject_symlink(&schemas_path)?;
        match fs::read(&schemas_path).and_then(|b| {
            serde_json::from_slice::<Value>(&b)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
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
                    if let Some(m) = parsed_manifest.as_ref() {
                        let manifest_tools: BTreeSet<&str> =
                            m.capabilities.iter().map(|c| c.tool.as_str()).collect();
                        for tool_name in &manifest_tools {
                            if !caps.contains_key(*tool_name) {
                                closed_schemas = false;
                                errors.push(format!(
                                    "osi-app.json capability `{tool_name}` is missing from schemas.json capabilities"
                                ));
                            }
                        }
                        for tool_name in caps.keys() {
                            if !manifest_tools.contains(tool_name.as_str()) {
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
        }
    }

    // 3. Required documentation & test files
    for rel in [
        "SKILL.md",
        "SKILL.digest.json",
        "references/method.md",
        "references/lessons.md",
    ] {
        let p = app_dir.join(rel);
        if !p.is_file() {
            required_files_ok = false;
            errors.push(format!("missing required file: {rel}"));
        } else {
            reject_symlink(&p)?;
            let meta = fs::metadata(&p)?;
            if meta.len() == 0 {
                required_files_ok = false;
                errors.push(format!("required file is empty: {rel}"));
            } else if rel == "SKILL.digest.json" {
                match serde_json::from_slice::<Value>(&fs::read(&p)?) {
                    Ok(dig) => {
                        let has_rules = dig
                            .get("topRules")
                            .and_then(Value::as_array)
                            .is_some_and(|a| !a.is_empty());
                        if !has_rules || dig.get("appId").and_then(Value::as_str).is_none() {
                            required_files_ok = false;
                            errors.push(
                                "SKILL.digest.json must declare appId and non-empty topRules"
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

    let tests_dir = app_dir.join("tests");
    if !tests_dir.is_dir() {
        required_files_ok = false;
        errors.push("missing required directory: tests/".to_owned());
    } else {
        reject_symlink(&tests_dir)?;
        let mut has_test_file = false;
        for entry in fs::read_dir(&tests_dir)?.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with('.') {
                continue;
            }
            let entry_path = entry.path();
            reject_symlink(&entry_path)?;
            if entry_path.is_file() {
                has_test_file = true;
            }
        }
        if !has_test_file {
            required_files_ok = false;
            errors.push("tests/ directory must contain at least one test file".to_owned());
        }
    }

    // Also reject symlinks in any adapter path referenced by manifest.entrypoint.args
    if let Some(ref manifest) = parsed_manifest {
        if let Some(args) = manifest.entrypoint.get("args").and_then(Value::as_array) {
            for arg in args.iter().filter_map(Value::as_str) {
                if arg.starts_with('-') || arg.contains('{') {
                    continue;
                }
                let candidate = app_dir.join(arg);
                if fs::symlink_metadata(&candidate).is_ok() {
                    reject_symlink(&candidate)?;
                }
            }
        }
    }

    // 4. Live adapter discovery smoke check (`js-host.mjs` / `py_host.py`)
    if let Some(ref manifest) = parsed_manifest {
        match run_adapter_discovery_smoke(manifest, app_dir, repo_root) {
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
        errors,
    })
}
