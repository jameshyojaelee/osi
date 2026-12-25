//! MCP Apps (`io.modelcontextprotocol/ui`): embedded `ui://` widgets and the data they may receive.
//!
//! Widgets are static pages built into the binary. Everything they show comes from the
//! `osi_open_gui` result, and [`widget_payload`] copies only numbers and fixed codes into it.
//!
//! A vault file reaches a widget in two steps. A `native_*` function finds the rows in a studio's own
//! format and gives them the widget's field names. A `*_data` function then decides what may leave.

use osi_core::privacy::PrivacyTier;
use osi_core::{ErrorCode, OsiError, Result};
use osi_core::canonical::{canonical_json, sha256_hex};
use osi_core::envelope::Calibration;
use osi_core::vault::Vault;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const EXTENSION_ID: &str = "io.modelcontextprotocol/ui";
pub const MIME_TYPE: &str = "text/html;profile=mcp-app";
pub const PAYLOAD_SCHEMA: &str = "osi.widget/1";

const HISTOLOGY: &str = "ui://pixelogy/histology-inspector";
const CONTACT_SHEET: &str = "ui://pixelogy/batch-contact-sheet";
const SLIDE: &str = "ui://cytocount/slide-reviewer";
const GATING: &str = "ui://cytocount/fl-gating-studio";
const CURVE: &str = "ui://sigcurve/curve-inspector";
/// Holds all of the views above and shows the one that a result names.
const STUDIO: &str = "ui://osi/studio-viewer";

/// The payload also reaches the model in some hosts, so larger results open in the studio instead.
const MAX_ROWS: usize = 2_000;
const MAX_ITEMS: usize = 500;
const MAX_DOC_BYTES: u64 = 32 * 1024 * 1024;
/// Files that are only looked through, for a run ID or for the rows of an opened folder.
const MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SIBLINGS: usize = 32;
const MAX_SCAN_ENTRIES: usize = 20_000;
const MAX_SCAN_DEPTH: usize = 5;
const MAX_TOTAL_SCAN_BYTES: u64 = 64 * 1024 * 1024;
const MAX_HISTOLOGY_OD: f64 = 10.0;

struct Widget {
    uri: &'static str,
    app: &'static str,
    name: &'static str,
    title: &'static str,
    description: &'static str,
    html: &'static str,
}

macro_rules! page {
    ($name:literal) => {
        include_str!(concat!("../../../mcp-apps/widgets/", $name, ".html"))
    };
}

static WIDGETS: [Widget; 6] = [
    Widget {
        uri: HISTOLOGY,
        app: "pixelogy",
        name: "pixelogy_histology_inspector",
        title: "Histology inspector",
        description: "Adjust nuclear DAB thresholds and see 0/1+/2+/3+ tiers and H-score.",
        html: page!("histology-inspector"),
    },
    Widget {
        uri: CONTACT_SHEET,
        app: "pixelogy",
        name: "pixelogy_batch_contact_sheet",
        title: "Blinded contact sheet",
        description: "Accept, flag or exclude items without seeing their condition.",
        html: page!("batch-contact-sheet"),
    },
    Widget {
        uri: SLIDE,
        app: "cytocount",
        name: "cytocount_slide_reviewer",
        title: "Slide reviewer",
        description: "Correct cell markers and see count, viability and concentration change.",
        html: page!("slide-reviewer"),
    },
    Widget {
        uri: GATING,
        app: "cytocount",
        name: "cytocount_fl_gating_studio",
        title: "Fluorescence gating",
        description: "Move fluorescence gates and spillover and see percent positive change.",
        html: page!("fl-gating-studio"),
    },
    Widget {
        uri: CURVE,
        app: "sigcurve",
        name: "sigcurve_curve_inspector",
        title: "Curve inspector",
        description: "Inspect a 4PL or 5PL fit and preview point exclusions on its residuals.",
        html: page!("curve-inspector"),
    },
    Widget {
        uri: STUDIO,
        app: "osi",
        name: "osi_studio_viewer",
        title: "Studio viewer",
        description: "Shows the view that fits an osi_open_gui result.",
        html: page!("studio-viewer"),
    },
];

/// The last part of a view's URI, which names the view inside [`STUDIO`].
fn kind(uri: &str) -> &str {
    uri.rsplit('/').next().unwrap_or(uri)
}

/// `_meta` of the `osi_open_gui` entry in `tools/list`. Hosts read it to open the page on every call,
/// so it names the page that can show any result.
pub fn tool_meta() -> Value {
    json!({ "ui": { "resourceUri": STUDIO } })
}

/// Value of the extension entry that `initialize` advertises.
pub fn extension_capability() -> Value {
    json!({ EXTENSION_ID: { "mimeTypes": [MIME_TYPE] } })
}

/// Empty lists tell the host to block every external origin.
fn ui_meta() -> Value {
    json!({
        "ui": {
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": []
            },
            "prefersBorder": true
        }
    })
}

/// Result of `resources/list`.
pub fn resources_list() -> Value {
    let resources: Vec<Value> = WIDGETS
        .iter()
        .map(|w| {
            json!({
                "uri": w.uri,
                "name": w.name,
                "title": w.title,
                "description": w.description,
                "mimeType": MIME_TYPE,
                "size": w.html.len(),
                "_meta": ui_meta()
            })
        })
        .collect();
    json!({ "resources": resources })
}

/// Result of `resources/read`. The URI is compared as a whole and never becomes a path.
pub fn read_resource(uri: &str) -> Option<Value> {
    let widget = WIDGETS.iter().find(|w| w.uri == uri)?;
    Some(json!({
        "contents": [{
            "uri": widget.uri,
            "mimeType": MIME_TYPE,
            "text": widget.html,
            "_meta": ui_meta()
        }]
    }))
}

/// Widgets of one studio, for `osi_find`.
pub fn widgets_for_app(app: &str) -> Vec<&'static str> {
    WIDGETS.iter().filter(|w| w.app == app).map(|w| w.uri).collect()
}

/// `_meta` of a tool result that carries a widget payload.
pub fn result_meta(result: &Value) -> Option<Value> {
    let uri = result.pointer("/widget/uri")?.as_str()?;
    Some(json!({ "ui": { "resourceUri": uri, "widgetKind": kind(uri) } }))
}

/// The result as text for the model: everything but the rows that only the widget needs.
pub fn text_summary(result: &Value) -> Value {
    let mut summary = result.clone();
    if let Some(widget) = summary.get_mut("widget").and_then(Value::as_object_mut) {
        widget.remove("data");
    }
    summary
}

/// `step` names a view inside a studio. Free text could carry a path or a sample name.
pub fn is_step_id(step: &str) -> bool {
    (1..=64).contains(&step.len())
        && step
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// Only machine-made run IDs: a run folder may be named after a sample.
pub fn run_id(doc: &Value) -> Option<&str> {
    let id = ["runId", "run_id"].iter().find_map(|k| doc.get(k)?.as_str())?;
    let hex = id.strip_prefix("run_").unwrap_or(id);
    let hex = hex.strip_prefix("pull_").unwrap_or(hex);
    uuid::Uuid::parse_str(hex).ok().map(|_| id)
}

fn percent_encode_query_val(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Link to the desktop studio. It names the target only by opaque, percent-encoded IDs.
pub fn deep_link(app: &str, run_id: Option<&str>, input_id: &str, step: Option<&str>) -> String {
    let encoded_app = percent_encode_query_val(app);
    let mut link = format!("openscienceinfra://open/{encoded_app}?studio={encoded_app}");
    for (key, value) in [("runId", run_id), ("inputId", Some(input_id)), ("step", step)] {
        if let Some(value) = value {
            link.push_str(&format!("&{key}={}", percent_encode_query_val(value)));
        }
    }
    link
}

fn is_run_id(text: &str) -> bool {
    run_id(&json!({ "runId": text })).is_some()
}

/// Vault path of the target that an ID stands for, or `None` if `target` is not an ID. The ID is a run ID or
/// the `vault://artifact/<hash>.json` that the broker sends in place of a file name.
pub fn find_by_id(vault: &Vault, target: &str) -> Result<Option<String>> {
    if is_run_id(target) {
        return find_run(vault, target).map(Some);
    }
    let hash = target.strip_prefix("artifact/").and_then(|t| t.strip_suffix(".json"));
    let Some(hash) = hash.filter(|h| h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit())) else {
        return Ok(None);
    };
    let mut found = Vec::new();
    for_each_json_bytes(vault, |name, bytes| {
        if sha256_hex(bytes).starts_with(hash) {
            found.push(name.to_owned());
        }
    })?;
    only_for_vault(vault, found).map(Some)
}

/// The run's folder, or the file itself if no file describes the folder.
fn find_run(vault: &Vault, id: &str) -> Result<String> {
    let direct_folder = format!("Runs/{id}");
    let direct_file = format!("{direct_folder}/osi-run.json");
    if let Ok(path) = vault.resolve_existing(&direct_file) {
        if read_json(&path, MAX_DOC_BYTES).is_some_and(|doc| run_id(&doc) == Some(id)) {
            return Ok(direct_folder);
        }
    }
    let mut folders = BTreeSet::new();
    let mut files = Vec::new();
    for_each_json_bytes(vault, |name, bytes| {
        if serde_json::from_slice::<Value>(bytes)
            .ok()
            .is_some_and(|doc| run_id(&doc) == Some(id))
        {
            match name.rsplit_once('/') {
                Some((folder, file)) if RUN_FILES.contains(&file) => {
                    folders.insert(folder.to_owned());
                }
                _ => files.push(name.to_owned()),
            }
        }
    })?;
    // Outputs and notes can repeat the ID of their run.
    only_for_vault(
        vault,
        if folders.is_empty() {
            files
        } else {
            folders.into_iter().collect()
        },
    )
}

fn only_for_vault(vault: &Vault, mut found: Vec<String>) -> Result<String> {
    if found.len() > 1 {
        // Prevent a planted open_local_default duplicate from acting as a collision oracle against a strict_offline run:
        // surface any strict_offline match first so PrivacyShield::check_client blocks unattested callers uniformly.
        let strict_matches: Vec<String> = found
            .iter()
            .filter(|candidate| {
                target_privacy_floor(vault, candidate).unwrap_or(PrivacyTier::StrictOffline)
                    == PrivacyTier::StrictOffline
            })
            .cloned()
            .collect();
        if strict_matches.len() == 1 {
            return Ok(strict_matches.into_iter().next().unwrap());
        }
        return Err(OsiError::invalid(
            "More than one vault file has this ID. Pass the vault path instead",
        ));
    }
    found
        .pop()
        .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "No vault file has this ID"))
}

/// Visit the small JSON files of the vault, except reviews, ledger, handoff, and quarantine, with O_NOFOLLOW and a cumulative byte cap.
fn for_each_json_bytes(vault: &Vault, mut visit: impl FnMut(&str, &[u8])) -> Result<()> {
    let mut folders = vec![(vault.root().to_path_buf(), String::new(), 0)];
    let mut seen = 0usize;
    let mut total_bytes = 0u64;
    while let Some((folder, prefix, depth)) = folders.pop() {
        for entry in fs::read_dir(folder)?.flatten() {
            seen += 1;
            if seen > MAX_SCAN_ENTRIES {
                return Err(OsiError::invalid(
                    "This vault is too large to search for an ID. Pass the vault path instead",
                ));
            }
            let (Ok(file_type), Ok(name)) = (entry.file_type(), entry.file_name().into_string()) else {
                continue;
            };
            if name.starts_with('.')
                || matches!(name.as_str(), "Reviews" | "Ledger" | "Handoff" | "Quarantine")
            {
                continue;
            }
            // A symlink is neither a file nor a folder here, so the search never leaves the vault.
            let path = entry.path();
            if file_type.is_dir() && depth < MAX_SCAN_DEPTH {
                folders.push((path, format!("{prefix}{name}/"), depth + 1));
            } else if file_type.is_file() && name != POLICY_FILE && is_json(&path) {
                if let Ok(bytes) = read_bytes_bounded(&path, MAX_SCAN_BYTES) {
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    if total_bytes > MAX_TOTAL_SCAN_BYTES {
                        return Err(OsiError::invalid(
                            "This vault exceeds the ID-search byte budget. Pass the vault path instead",
                        ));
                    }
                    visit(&format!("{prefix}{name}"), &bytes);
                }
            }
        }
    }
    Ok(())
}

/// Files that describe the folder they are in, best first.
const RUN_FILES: [&str; 2] = [crate::contact_sheet::FILE_NAME, "osi-run.json"];
/// Sibling privacy policy sidecar saved alongside `Runs/<runId>/osi-run.json`.
const POLICY_FILE: &str = "osi-run-policy.json";

/// What an opened target says about itself.
#[derive(Default)]
pub struct TargetDocs {
    /// The opened file, or the file that describes the opened folder.
    pub main: Option<Value>,
    /// Optional sibling privacy policy (`osi-run-policy.json`) preserving effective tier.
    policy: Option<Value>,
    /// Other JSON files of an opened folder, by vault path. One of them may hold the rows of the run.
    siblings: Vec<(String, Value)>,
    too_large: bool,
    /// True when any JSON target/sibling could not be fully parsed/inspected (e.g. >32 siblings, oversized, or corrupt JSON).
    force_strict_offline: bool,
    /// Vault path of the target. Never shown, but a folder or file name can be all that names the stain.
    path: String,
}

impl TargetDocs {
    fn all(&self) -> impl Iterator<Item = &Value> {
        self.main
            .iter()
            .chain(self.policy.iter())
            .chain(self.siblings.iter().map(|(_, doc)| doc))
    }

    /// The tier that the files ask for. A result can name a clinical slide that is not next to it.
    pub fn privacy_floor(&self) -> PrivacyTier {
        if self.force_strict_offline || names_clinical_slide(&self.path) {
            return PrivacyTier::StrictOffline;
        }
        let strict = self.all().any(|doc| {
            any_text(doc, &mut |_, text| {
                names_clinical_slide(text) || text.trim().eq_ignore_ascii_case("strict_offline")
            })
        });
        if strict { PrivacyTier::StrictOffline } else { PrivacyTier::OpenLocalDefault }
    }

    fn any_simulated(&self) -> bool {
        self.all().any(doc_is_simulated)
    }
}

pub fn load_target_docs(vault: &Vault, target: &str) -> Result<TargetDocs> {
    let path = vault.resolve_existing(target)?;
    let mut docs = TargetDocs {
        path: target.to_owned(),
        ..TargetDocs::default()
    };
    if !path.is_dir() {
        if is_json(&path) {
            match read_json_checked(&path, MAX_DOC_BYTES) {
                Ok(doc) => docs.main = Some(doc),
                Err(ReadError::TooLarge) => {
                    docs.too_large = true;
                    docs.force_strict_offline = true;
                }
                Err(ReadError::Other) => {
                    docs.force_strict_offline = true;
                }
            }
        }
        let policy_rel = match target.rsplit_once('/') {
            Some((parent, _)) => format!("{parent}/{POLICY_FILE}"),
            None => POLICY_FILE.to_owned(),
        };
        match vault.resolve_existing(&policy_rel) {
            Ok(policy_path) => {
                docs.policy = Some(read_json(&policy_path, MAX_SCAN_BYTES).unwrap_or_else(|| {
                    // Fail closed if a saved run policy sidecar exists but is unreadable or corrupt.
                    json!({ "privacyTier": "strict_offline", "corrupt": true })
                }));
            }
            Err(e) if e.code == ErrorCode::NotFound => {}
            Err(e) => return Err(e),
        }
        return Ok(docs);
    }
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(&path)?.flatten() {
        let Ok(entry_name) = entry.file_name().into_string() else {
            continue;
        };
        if entry_name.starts_with('.') {
            continue;
        }
        if names_clinical_slide(&entry_name) {
            docs.force_strict_offline = true;
        }
        if is_json(Path::new(&entry_name)) {
            names.push(entry_name);
        }
    }
    names.sort();
    // Resolving each file again keeps the vault's symlink and containment checks; propagate PathTraversal!
    let base_target = target.trim_end_matches('/');
    let resolve = |name: &str| -> Result<Option<std::path::PathBuf>> {
        let rel_path = if base_target.is_empty() || base_target == "." {
            name.to_owned()
        } else {
            format!("{base_target}/{name}")
        };
        match vault.resolve_existing(&rel_path) {
            Ok(p) => Ok(Some(p)),
            Err(e) if e.code == ErrorCode::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    };
    docs.policy = resolve(POLICY_FILE)?.map(|f| {
        read_json(&f, MAX_SCAN_BYTES).unwrap_or_else(|| {
            json!({ "privacyTier": "strict_offline", "corrupt": true })
        })
    });
    for name in RUN_FILES {
        if docs.main.is_none() {
            if let Some(f) = resolve(name)? {
                match read_json_checked(&f, MAX_DOC_BYTES) {
                    Ok(doc) => docs.main = Some(doc),
                    Err(ReadError::TooLarge) => {
                        docs.too_large = true;
                        docs.force_strict_offline = true;
                    }
                    Err(ReadError::Other) => {
                        docs.force_strict_offline = true;
                    }
                }
            }
        }
    }
    if names.len() > MAX_SIBLINGS {
        // Cannot inspect all JSON siblings within budget -> fail closed to strict_offline.
        docs.force_strict_offline = true;
    } else {
        let mut sibs = Vec::new();
        for n in names
            .iter()
            .filter(|n| !RUN_FILES.contains(&n.as_str()) && n.as_str() != POLICY_FILE)
        {
            if let Some(resolved_sib) = resolve(n)? {
                let sib_rel = if base_target.is_empty() || base_target == "." {
                    n.clone()
                } else {
                    format!("{base_target}/{n}")
                };
                match read_json_checked(&resolved_sib, MAX_SCAN_BYTES) {
                    Ok(doc) => sibs.push((sib_rel, doc)),
                    Err(_) => {
                        docs.force_strict_offline = true;
                    }
                }
            }
        }
        docs.siblings = sibs;
    }
    Ok(docs)
}

/// Effective privacy floor derived from a Vault target and any sibling `osi-run-policy.json`.
pub fn target_privacy_floor(vault: &Vault, target: &str) -> Result<PrivacyTier> {
    if target.is_empty() || target == "." || target == "/" {
        return Ok(PrivacyTier::OpenLocalDefault);
    }
    match load_target_docs(vault, target) {
        Ok(docs) => Ok(docs.privacy_floor()),
        Err(e) if e.code == ErrorCode::NotFound => Ok(PrivacyTier::OpenLocalDefault),
        Err(e) => Err(e),
    }
}

fn is_json(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadError {
    TooLarge,
    Other,
}

fn read_bytes_bounded(path: &Path, max_bytes: u64) -> std::result::Result<Vec<u8>, ReadError> {
    let meta = fs::symlink_metadata(path).map_err(|_| ReadError::Other)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ReadError::Other);
    }
    if meta.len() > max_bytes {
        return Err(ReadError::TooLarge);
    }
    let mut opts = fs::OpenOptions::new();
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
    let file = opts.open(path).map_err(|_| ReadError::Other)?;
    let fmeta = file.metadata().map_err(|_| ReadError::Other)?;
    if !fmeta.is_file() {
        return Err(ReadError::Other);
    }
    if fmeta.len() > max_bytes {
        return Err(ReadError::TooLarge);
    }
    use std::io::Read;
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| ReadError::Other)?;
    if buf.len() as u64 > max_bytes {
        return Err(ReadError::TooLarge);
    }
    Ok(buf)
}

fn read_json_checked(path: &Path, max_bytes: u64) -> std::result::Result<Value, ReadError> {
    if !is_json(path) {
        return Err(ReadError::Other);
    }
    let bytes = read_bytes_bounded(path, max_bytes)?;
    serde_json::from_slice(&bytes).map_err(|_| ReadError::Other)
}

fn read_json(path: &Path, max_bytes: u64) -> Option<Value> {
    read_json_checked(path, max_bytes).ok()
}

/// Whether `test(key, text)` holds for any text in `value`. Keys count as text, because file names are
/// used as keys. `key` is the closest field name above the text.
fn any_text(value: &Value, test: &mut impl FnMut(&str, &str) -> bool) -> bool {
    fn walk(value: &Value, key: &str, test: &mut impl FnMut(&str, &str) -> bool) -> bool {
        match value {
            Value::String(text) => test(key, text),
            Value::Array(list) => list.iter().any(|v| walk(v, key, test)),
            Value::Object(map) => map.iter().any(|(k, v)| test("", k) || walk(v, k, test)),
            _ => false,
        }
    }
    walk(value, "", test)
}

fn names_clinical_slide(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || "/\\?#&,;:|\"'()[]<>=".contains(c))
        .map(|part| part.trim_matches('.'))
        .filter(|part| !part.is_empty())
        .any(|part| {
            crate::mcp_server::is_clinical_wsi_extension(Path::new(part))
                || part.split('.').skip(1).any(|ext| {
                    !ext.is_empty()
                        && crate::mcp_server::is_clinical_wsi_extension(Path::new(&format!("slide.{ext}")))
                })
        })
}

fn is_contact_sheet(doc: &Value) -> bool {
    doc["schema"] == "osi.contact-sheet/1"
}

type Fields = Map<String, Value>;

/// Rows with the widget's field names, from `data.widget` or `widget`, or else from the format of the
/// studio that wrote the file.
fn source(app: &str, step: Option<&str>, doc: &Value) -> Filtered<Fields> {
    let given = doc.pointer("/data/widget").or_else(|| doc.get("widget"));
    if let Some(fields) = given.and_then(Value::as_object).filter(|f| !f.is_empty()) {
        return Ok(fields.clone());
    }
    match app {
        "pixelogy" => native_histology(doc),
        "cytocount" => native_slide(doc),
        "sigcurve" => native_curve(doc, step),
        _ => Err(Refused::Empty),
    }
}

fn select(app: &str, step: Option<&str>, doc: Option<&Value>, rows: Option<&Fields>) -> Option<&'static str> {
    if doc.is_some_and(is_contact_sheet) {
        return Some(CONTACT_SHEET);
    }
    let has = |key: &str| rows.is_some_and(|s| s.contains_key(key));
    match (app, step) {
        ("pixelogy", Some("contact_sheet" | "contact-sheet" | "triage")) => Some(CONTACT_SHEET),
        ("pixelogy", _) => Some(HISTOLOGY),
        ("cytocount", Some("gating" | "fl_gating" | "fl-gating" | "spillover")) => Some(GATING),
        ("cytocount", _) if has("events") || has("histograms") => Some(GATING),
        ("cytocount", _) => Some(SLIDE),
        ("sigcurve", _) => Some(CURVE),
        _ => None,
    }
}

/// Why no rows are sent. Rows are never cut short, because a partial set would bias every count.
#[derive(Clone, Copy)]
enum Refused {
    Empty,
    Invalid,
    TooLarge,
    Unsupported,
}
type Filtered<T> = std::result::Result<T, Refused>;

fn has_simulated_finding(findings: &Value) -> bool {
    findings.as_array().is_some_and(|arr| {
        arr.iter().any(|x| {
            x.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("SIMULATED_STUB_OUTPUT"))
                || x.get("code")
                    .or_else(|| x.get("id"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("SIMULATED_STUB_OUTPUT"))
        })
    })
}

fn doc_is_simulated(doc: &Value) -> bool {
    let body_sim = bodies(doc).any(|b| {
        b.get("simulated") == Some(&Value::Bool(true))
            || b.get("isStub") == Some(&Value::Bool(true))
            || b.get("is_stub") == Some(&Value::Bool(true))
            || b.get("mode").and_then(Value::as_str).is_some_and(|m| {
                matches!(
                    m.to_ascii_lowercase().as_str(),
                    "stub" | "simulated" | "mock" | "synthetic"
                )
            })
            || b.get("qc").is_some_and(|qc| {
                qc.get("findings").is_some_and(has_simulated_finding)
            })
    });
    if body_sim {
        return true;
    }
    for ptr in ["/qc/findings", "/data/qc/findings", "/result/qc/findings", "/report/qc/findings"] {
        if doc.pointer(ptr).is_some_and(has_simulated_finding) {
            return true;
        }
    }
    if is_contact_sheet(doc) {
        if let Some(items) = doc["items"].as_array() {
            if items.iter().any(|it| {
                doc_is_simulated(it)
                    || it["qc"].as_array().is_some_and(|arr| {
                        arr.iter().any(|f| {
                            f.as_str().is_some_and(|s| {
                                s.eq_ignore_ascii_case("SIMULATED_STUB_OUTPUT")
                                    || s.eq_ignore_ascii_case("simulated")
                            })
                        })
                    })
            }) {
                return true;
            }
        }
    }
    false
}

fn has_explicit_calibration_refusal(doc: &Value) -> bool {
    let stated = [
        doc.get("calibration"),
        doc.pointer("/data/calibration"),
        doc.pointer("/result/calibration"),
    ];
    if let Some(cal) = stated.into_iter().flatten().find(|c| !c.is_null()) {
        return scale_of(cal).is_none();
    }
    if let Some(body) = bodies(doc).find(|b| b.contains_key("calibration_source")) {
        return measured_scale(doc).is_none() && body.get("calibration_source").is_some();
    }
    false
}

fn strip_spatial_metrics_from_payload(payload: &mut Value) {
    if let Some(Value::Object(numbers)) = payload.get_mut("metrics") {
        numbers.retain(|name, _| !is_spatial_metric_name_or_unit(name, None));
    }
}

/// Data for the widget that matches the opened target, or `None` if no widget does.
pub fn widget_payload(app: &str, step: Option<&str>, docs: &TargetDocs) -> Option<Value> {
    let folder_simulated = docs.any_simulated();
    let apply_folder_simulated = |mut p: Value| -> Value {
        if folder_simulated {
            p["simulated"] = json!(true);
        }
        p
    };

    let main = payload_of(app, step, docs.main.as_ref(), &docs.path, docs.too_large)?;
    if main["status"] != "empty" || docs.main.as_ref().is_some_and(is_contact_sheet) {
        return Some(apply_folder_simulated(main));
    }

    // Never allow sibling fallback to erase main's membrane-stain refusal or folder-level membrane taint.
    let main_membrane_refused =
        app == "pixelogy" && docs.main.as_ref().is_some_and(|m| !is_nuclear(m, &docs.path));
    if main_membrane_refused && main["uri"] == HISTOLOGY {
        let mut unsupported = main;
        unsupported["status"] = json!("unsupported");
        unsupported["data"] = Value::Null;
        unsupported["metrics"] = Value::Null;
        return Some(apply_folder_simulated(unsupported));
    }

    let main_cal_refused = docs.main.as_ref().is_some_and(has_explicit_calibration_refusal);

    // The run file has no rows. Another file of the folder counts only if it is the only one that does.
    let mut ready = docs
        .siblings
        .iter()
        .filter_map(|(path, doc)| payload_of(app, step, Some(doc), path, false))
        .filter(|p| p["status"] != "empty");
    match (ready.next(), ready.next()) {
        (Some(mut only), None) => {
            if main_cal_refused {
                only["calibration"] = scale_status(None);
                strip_spatial_metrics_from_payload(&mut only);
            }
            Some(apply_folder_simulated(only))
        }
        _ => Some(apply_folder_simulated(main)),
    }
}

fn payload_of(app: &str, step: Option<&str>, doc: Option<&Value>, path: &str, too_large: bool) -> Option<Value> {
    let fields = doc.map_or(Err(Refused::Empty), |d| source(app, step, d));
    let uri = select(app, step, doc, fields.as_ref().ok())?;
    let filtered = match (doc, fields) {
        (None, _) if too_large => Err(Refused::TooLarge),
        (None, _) => Err(Refused::Empty),
        (Some(doc), _) if uri == CONTACT_SHEET => contact_sheet_data(doc),
        (Some(doc), _) if uri == HISTOLOGY && !is_nuclear(doc, path) => Err(Refused::Unsupported),
        (_, fields) => fields.and_then(|s| match uri {
            HISTOLOGY => histology_data(&s),
            SLIDE => slide_data(&s),
            GATING => gating_data(&s),
            _ => curve_data(&s),
        }),
    };
    let (status, data) = match filtered {
        Ok(data) => ("ready", data),
        Err(Refused::Empty) => ("empty", Value::Null),
        Err(Refused::Invalid) => ("invalid", Value::Null),
        Err(Refused::TooLarge) => ("too_large", Value::Null),
        Err(Refused::Unsupported) => ("unsupported", Value::Null),
    };
    let calibration = scale_status(doc.and_then(measured_scale));
    let calibrated = calibration["status"] == "measured";
    let mut metrics = doc.and_then(|d| metrics_of(d, calibrated));
    if !calibrated {
        if let Some(Value::Object(numbers)) = &mut metrics {
            numbers.retain(|name, _| !is_spatial_metric_name_or_unit(name, None));
        }
    }
    if status == "unsupported" {
        // A refused score must not come back as a number in the run's metrics.
        metrics = None;
    }
    Some(json!({
        "uri": uri,
        "kind": kind(uri),
        "schema": PAYLOAD_SCHEMA,
        "status": status,
        "calibration": calibration,
        "simulated": doc.is_some_and(doc_is_simulated),
        "metrics": metrics,
        "data": data
    }))
}

/// Places where studios and recipe steps put a result inside a file.
fn bodies(doc: &Value) -> impl Iterator<Item = &Fields> {
    const PLACES: [&str; 9] = [
        "", "/data", "/result", "/report", "/data/result", "/data/report", "/structuredContent/report", "/metrics", "/data/metrics",
    ];
    PLACES.iter().filter_map(|p| doc.pointer(p)?.as_object())
}

/// The run's numbers. Only a run's own `data.metrics` may have names that are not known, as aliases.
fn metrics_of(doc: &Value, calibrated: bool) -> Option<Value> {
    if let Some(metrics) = doc.pointer("/data/metrics") {
        return Some(numeric_metrics(metrics, &mut BTreeMap::new(), calibrated));
    }
    let known = |body: &Fields| -> Fields {
        let known = body.iter().filter(|(k, _)| KNOWN_METRICS.contains(&k.as_str()));
        known.map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    bodies(doc)
        .map(|body| numeric_metrics(&Value::Object(known(body)), &mut BTreeMap::new(), calibrated))
        .chain(doc.get("measurements").map(|m| numeric_metrics(m, &mut BTreeMap::new(), calibrated)))
        .find(|m| m.as_object().is_some_and(|m| !m.is_empty()))
}

/// Only a measured scale passes. Anything else is refused, never replaced by a default.
fn scale_status(um_per_px: Option<f64>) -> Value {
    let status = if um_per_px.is_some() { "measured" } else { "refused" };
    json!({ "status": status, "umPerPx": um_per_px })
}

/// The scale of a `calibration` object. Adapters add fields of their own, so only the contract's fields
/// are read, and a second unit must agree with them.
fn scale_of(value: &Value) -> Option<f64> {
    let object = value.as_object()?;
    let mut contract = Map::new();
    for key in ["status", "umPerPx", "source", "originalUnit", "missingReason"] {
        if let Some(v) = object.get(key) {
            contract.insert(key.into(), v.clone());
        }
    }
    let scale = serde_json::from_value::<Calibration>(Value::Object(contract))
        .ok()?
        .require_measured()
        .ok()?;
    let agrees = |other: f64| (scale - other).abs() <= 1e-4 * scale;
    let same = |key: &str, convert: fn(f64) -> f64| object.get(key).and_then(Value::as_f64).is_none_or(|v| agrees(convert(v)));
    (same("um_per_px", |v| v) && same("px_per_um", f64::recip)).then_some(scale)
}

fn measured_scale(doc: &Value) -> Option<f64> {
    /// What Pixelogy's readers call a scale that they found or that a person set.
    const MEASURED: &[&str] = &[
        "aperio_svs_mpp", "biorad_scn_xml", "calibrated", "czi_xml", "embedded_metadata", "imagej_hyperstack", "olympus_vsi_xml",
        "ome_metadata", "ome_xml", "png_phys", "tiff_resolution_cm", "tiff_resolution_inch", "tiff_tags", "user_calibrated",
        "user_confirmed", "zeiss_lsm_info",
    ];
    let stated = [doc.get("calibration"), doc.pointer("/data/calibration"), doc.pointer("/result/calibration")];
    if let Some(calibration) = stated.into_iter().flatten().find(|c| !c.is_null()) {
        return scale_of(calibration);
    }
    let body = bodies(doc).find(|b| b.contains_key("calibration_source"))?;
    let source = body["calibration_source"].as_str()?;
    if !MEASURED.contains(&source) && !source.starts_with("ome_zarr_v") {
        return None;
    }
    body.get("um_per_px")?.as_f64().filter(|v| v.is_finite() && *v > 0.0)
}

// ---- Studio formats ----

fn field(body: &Fields, names: &[&str]) -> Value {
    names.iter().find_map(|n| body.get(*n)).cloned().unwrap_or(Value::Null)
}

fn put(out: &mut Fields, key: &str, value: Value) {
    if !value.is_null() {
        out.insert(key.into(), value);
    }
}

fn copy(from: &Fields, keys: &[&str], out: &mut Fields) {
    for key in keys {
        put(out, key, field(from, &[key]));
    }
}

/// Whether a word names a stain that is scored on the membrane. "HER-2" and "PD L1" are two words.
fn names_membrane_stain(text: &str) -> bool {
    const STAINS: &[&str] = &[
        "HER2", "HER2NEU", "ERBB2", "PDL1", "CD274", "B7H1", "PD1", "CD279",
        "EGFR", "HER1", "ECADHERIN", "CDH1", "CD20", "MS4A1", "EPCAM",
    ];
    let is_hex_digest = |w: &str| w.len() >= 32 && w.bytes().all(|b| b.is_ascii_hexdigit());
    let words: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty() && !is_hex_digest(w))
        .map(str::to_ascii_uppercase)
        .collect();
    let pairs = words.windows(2).map(|w| w.concat());
    words.iter().cloned().chain(pairs).any(|word| {
        let stripped = word.strip_prefix("ANTI").unwrap_or(&word);
        STAINS.contains(&stripped)
    })
}

fn has_non_hdab_preset(doc: &Value) -> bool {
    let check_obj = |obj: &Fields| -> bool {
        let Some(p) = obj.get("preset") else {
            return false;
        };
        let name = p.as_str().or_else(|| p.get("preset").and_then(Value::as_str));
        name.is_some_and(|n| !n.eq_ignore_ascii_case("hdab"))
    };
    bodies(doc).any(check_obj)
        || doc
            .pointer("/data/widget")
            .and_then(Value::as_object)
            .is_some_and(check_obj)
}

fn any_string_value(value: &Value, test: &mut impl FnMut(&str, &str) -> bool) -> bool {
    fn walk(value: &Value, key: &str, test: &mut impl FnMut(&str, &str) -> bool) -> bool {
        match value {
            Value::String(text) => test(key, text),
            Value::Array(list) => list.iter().any(|v| walk(v, key, test)),
            Value::Object(map) => map.iter().any(|(k, v)| walk(v, k, test)),
            _ => false,
        }
    }
    walk(value, "", test)
}

fn any_non_null_key(value: &Value, test: &mut impl FnMut(&str) -> bool) -> bool {
    match value {
        Value::Array(list) => list.iter().any(|v| any_non_null_key(v, test)),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| (!v.is_null() && test(k)) || any_non_null_key(v, test)),
        _ => false,
    }
}

fn file_stem_names_nuclear(path: &str) -> bool {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    file_name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| nuclear_marker(w).is_some())
}

/// Whether nuclear tiers may be shown. Any membrane stain inside the document or non-HDAB preset
/// refuses unconditionally; a membrane word in the path is only overridden when both the document
/// and the file's own basename explicitly name a nuclear marker (e.g. `HER2_cohort_ki67.json`).
fn is_nuclear(doc: &Value, path: &str) -> bool {
    const STAIN_FIELDS: [&str; 9] = [
        "mode", "marker", "biomarker", "antibody", "protein", "stain", "target", "assay", "compartment",
    ];
    const ALLOWED_CELL_MEMBRANE_KEYS: [&str; 3] = [
        "membrane_area_px", "membrane_dab_od", "membrane_completeness",
    ];
    if has_non_hdab_preset(doc) {
        return false;
    }
    let states_stain = |key: &str| STAIN_FIELDS.contains(&key.to_ascii_lowercase().as_str());
    let is_membrane_text =
        |text: &str| names_membrane_stain(text) || text.to_ascii_lowercase().contains("membran");
    if any_string_value(doc, &mut |_, text| is_membrane_text(text)) {
        return false;
    }
    if any_non_null_key(doc, &mut |key| {
        names_membrane_stain(key)
            || (key.to_ascii_lowercase().contains("membran")
                && !ALLOWED_CELL_MEMBRANE_KEYS.contains(&key))
    }) {
        return false;
    }
    if is_membrane_text(path) {
        let doc_states_nuclear = any_string_value(doc, &mut |key, text| {
            states_stain(key) && nuclear_marker(text).is_some()
        });
        return doc_states_nuclear && file_stem_names_nuclear(path);
    }
    true
}

fn nuclear_marker(text: &str) -> Option<&'static str> {
    match text.to_ascii_lowercase().as_str() {
        "ki67" | "ki-67" => Some("ki67"),
        "er_pr_allred" | "er_pr" | "er" | "pr" => Some("er_pr"),
        _ => None,
    }
}

/// Pixelogy's IHC report, with one record per cell, or its histology report, with totals only.
fn native_histology(doc: &Value) -> Filtered<Fields> {
    let mut out = Map::new();
    out.insert("compartment".into(), json!("nuclear"));
    if let Some(report) = bodies(doc).find(|b| b.contains_key("tier_counts") && b.contains_key("mode")) {
        let marker = report["mode"].as_str().and_then(nuclear_marker).ok_or(Refused::Unsupported)?;
        out.insert("marker".into(), json!(marker));
        copy(report, &["width", "height"], &mut out);
        out.insert("tierCounts".into(), report["tier_counts"].clone());
        if let Some(cells) = report.get("cells").and_then(Value::as_array) {
            let row = |c: &Value| json!([c["centroid_x"], c["centroid_y"], c["nuclear_dab_od"]]);
            out.insert("cells".into(), cells.iter().map(row).collect());
        }
        return Ok(out);
    }
    let report = bodies(doc)
        .find(|b| b.contains_key("nuclear_tier_counts"))
        .ok_or(Refused::Empty)?;
    // With other presets the second stain is not DAB. For H&E it is eosin.
    if report.get("preset").and_then(|p| p.get("preset")) != Some(&json!("hdab")) {
        return Err(Refused::Unsupported);
    }
    copy(report, &["width", "height"], &mut out);
    out.insert("tierCounts".into(), report["nuclear_tier_counts"].clone());
    Ok(out)
}

/// CytoCount's totals, and cell positions or intensities if a file has them.
fn native_slide(doc: &Value) -> Filtered<Fields> {
    let mut out = Map::new();
    if let Some(body) = bodies(doc).find(|b| b.get("events").or(b.get("histograms")).is_some_and(Value::is_array)) {
        copy(body, &["events", "histograms", "channels"], &mut out);
        put(&mut out, "thresholds", field(body, &["thresholds", "gates"]));
        put(&mut out, "spillover", field(body, &["spillover", "spillover_matrix"]));
        return Ok(out);
    }
    const TOTAL: [&str; 3] = ["total_cells", "totalCells", "cell_count"];
    const CELLS: [&str; 2] = ["markers", "cells"];
    let body = bodies(doc)
        .find(|b| TOTAL.iter().any(|k| b.get(*k).is_some_and(Value::is_number)) || CELLS.iter().any(|k| b.get(*k).is_some_and(Value::is_array)))
        .ok_or(Refused::Empty)?;
    let live = field(body, &["viable_cells", "viableCells"]);
    // Metrics keep numbers only, so there a viable count is the sign of a viability stain.
    let viability = match body.get("viability_available") {
        Some(Value::Bool(given)) => *given,
        _ => live.is_number() || body.get("viabilityAvailable") == Some(&Value::Bool(true)),
    };
    out.insert("viabilityAvailable".into(), json!(viability));
    let total = field(body, &TOTAL);
    if total.is_number() {
        let dead = field(body, &["dead_cells", "deadCells"]);
        out.insert("counts".into(), json!({ "total": total, "live": live, "dead": dead }));
    }
    let image = body.get("image").and_then(Value::as_object);
    let metadata = doc.pointer("/data/metadata").and_then(Value::as_object);
    for source in [Some(body), image, metadata].into_iter().flatten() {
        for (key, names) in [("width", ["width", "width_px"]), ("height", ["height", "height_px"])] {
            if !out.contains_key(key) {
                put(&mut out, key, field(source, &names));
            }
        }
    }
    put(&mut out, "chamberDepthMm", field(body, &["chamber_depth_mm", "chamberDepthMm"]));
    put(&mut out, "dilutionFactor", field(body, &["dilution_factor", "dilutionFactor"]));
    if let Some(cells) = CELLS.iter().find_map(|k| body.get(*k)?.as_array()) {
        let row = |c: &Value| match c.as_object() {
            None => c.clone(),
            Some(c) => {
                let mut row = vec![field(c, &["x", "centroid_x"]), field(c, &["y", "centroid_y"])];
                if viability {
                    row.push(field(c, &["live", "viable"]));
                }
                Value::Array(row)
            }
        };
        out.insert("markers".into(), cells.iter().map(row).collect());
    }
    Ok(out)
}

/// A nonlinear fit from a saved SigCurve workspace or from a single `fit_curve` result.
fn native_curve(doc: &Value, step: Option<&str>) -> Filtered<Fields> {
    // (analysis ID, result, fit). A result has one fit for each data series.
    let mut fits: Vec<(Option<&str>, &Value, &Value)> = Vec::new();
    let results = doc.pointer("/computedSnapshot/results").and_then(Value::as_object);
    if let Some(results) = results {
        let order = doc.get("analyses").and_then(Value::as_array).into_iter().flatten();
        for id in order.filter_map(|a| a.get("id")?.as_str()) {
            if let Some(result) = results.get(id) {
                fits.extend(list(result, "fits").map(|f| (Some(id), result, f)));
            }
        }
    } else if let Some(result) = ["", "/data", "/result", "/data/result"]
        .iter()
        .filter_map(|p| doc.pointer(p))
        .find(|r| r["fits"].is_array())
    {
        fits.extend(list(result, "fits").map(|f| (None, result, f)));
    }
    fits.retain(|(_, result, _)| result["equationId"].is_string());
    // `step` can name one of the analyses.
    if step.is_some() && fits.iter().any(|(id, ..)| *id == step) {
        fits.retain(|(id, ..)| *id == step);
    }
    if fits.is_empty() {
        return Err(Refused::Empty);
    }
    let index = fits
        .iter()
        .position(|(_, result, _)| equation(result).is_some())
        .ok_or(Refused::Unsupported)?;
    let (id, result, fit) = fits[index];
    let mut out = fit_fields(doc, id, result, fit)?;
    out.insert("fitIndex".into(), json!(index + 1));
    out.insert("fitCount".into(), json!(fits.len()));
    Ok(out)
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value[key].as_array().into_iter().flatten()
}

/// Model, name of the half-maximal dose, whether doses are linear, and the sign of the slope. The
/// widget's curve rises with a positive slope, but SigCurve's linear inhibitor model falls with one.
fn equation(result: &Value) -> Option<(&'static str, &'static str, bool, f64)> {
    Some(match result["equationId"].as_str()? {
        "log_agonist_4pl" | "dose_response_4pl_log_agonist" => ("4pl", "LogEC50", false, 1.0),
        "log_inhibitor_4pl" | "dose_response_4pl_log_inhibitor" => ("4pl", "LogIC50", false, 1.0),
        "agonist_4pl" | "dose_response_4pl_linear_agonist" => ("4pl", "EC50", true, 1.0),
        "inhibitor_4pl" | "dose_response_4pl_linear_inhibitor" => ("4pl", "IC50", true, -1.0),
        "asymmetric_5pl" | "dose_response_5pl" => ("5pl", "LogEC50", false, 1.0),
        _ => return None,
    })
}

fn fit_fields(doc: &Value, id: Option<&str>, result: &Value, fit: &Value) -> Filtered<Fields> {
    let (model, half, linear, sign) = equation(result).ok_or(Refused::Unsupported)?;
    let param = |name: &str| {
        list(fit, "parameters")
            .find(|p| p["name"] == name)
            .and_then(|p| p["value"].as_f64())
            .ok_or(Refused::Invalid)
    };
    let half = param(half)?;
    if !half.is_finite() || (linear && half <= 0.0) {
        return Err(Refused::Invalid);
    }
    let bottom = param("Bottom")?;
    let top = param("Top")?;
    let hill_slope = sign * param("HillSlope")?;
    if !bottom.is_finite() || !top.is_finite() || !hill_slope.is_finite() || hill_slope.abs() < 1e-12 {
        return Err(Refused::Invalid);
    }
    let mut params = json!({
        "bottom": bottom,
        "top": top,
        "logEC50": if linear { half.log10() } else { half },
        "hillSlope": hill_slope
    });
    if model == "5pl" {
        let s_val = param("S")?;
        if !s_val.is_finite() || s_val <= 0.0 {
            return Err(Refused::Invalid);
        }
        params["s"] = json!(s_val);
    }

    let mut points: Vec<Value> = Vec::new();
    let mut residuals: Vec<Value> = Vec::new();
    let mut point_refs: Vec<Option<Value>> = Vec::new();
    for r in list(fit, "residuals") {
        points.push(json!([r["x"], r["yObserved"], 0]));
        residuals.push(r["residual"].clone());
        point_refs.push(
            r["rowIndex"]
                .as_u64()
                .zip(r["subcolumnIndex"].as_u64())
                .map(|(row, sub)| json!([row, sub])),
        );
    }

    // Excluded points are not among the residuals. They are still in the data table.
    let excluded = fit["nExcluded"].as_u64().unwrap_or(0);
    let analysis = list(doc, "analyses").find(|a| id.is_some() && a["id"].as_str() == id);
    let table = analysis.and_then(|a| {
        let source = a["sourceId"].as_str()?;
        list(doc, "tables")
            .find(|t| t["id"] == source)
            .or_else(|| doc.pointer("/computedSnapshot/derivedTables")?.get(source))
    });
    let found = table.map_or_else(Vec::new, |t| excluded_points(t, &fit["seriesId"]));
    let listed = found.len() as u64 == excluded;
    if listed {
        residuals.extend(found.iter().map(|_| Value::Null));
        for (pt, pt_ref) in found {
            points.push(pt);
            point_refs.push(Some(pt_ref));
        }
    }

    let mut out = Map::new();
    out.insert("model".into(), json!(model));
    out.insert("params".into(), params);
    out.insert("xScale".into(), json!(if linear { "linear" } else { "log10" }));
    out.insert("points".into(), json!(points));
    if !point_refs.is_empty() && point_refs.iter().all(Option::is_some) {
        let clean_refs: Vec<Value> = point_refs.into_iter().flatten().collect();
        out.insert("pointRefs".into(), json!(clean_refs));
    }
    out.insert("residuals".into(), json!(residuals));
    out.insert("excludedNotListed".into(), json!(if listed { 0 } else { excluded }));
    for key in ["converged", "ambiguous"] {
        put(&mut out, key, fit[key].clone());
    }
    // A global fit shares parameters between series, so its degrees of freedom do not fit one series.
    if result["isGlobalFit"] != true {
        if let (Some(n), Some(df)) = (fit["nPoints"].as_u64(), fit["df"].as_u64()) {
            put(&mut out, "freeParameters", json!(n.saturating_sub(df)));
        }
    }
    if let Some(table) = table {
        put(&mut out, "xUnit", table["xUnits"].clone());
        put(&mut out, "yUnit", table["yUnits"].clone());
    }
    Ok(out)
}

/// Excluded points of one series of an XY table: `([x, y, 1], [rowIndex, subcolumnIndex])`.
fn excluded_points(table: &Value, series_id: &Value) -> Vec<(Value, Value)> {
    let Some(series) = list(table, "series").find(|s| s["id"] == *series_id) else {
        return Vec::new();
    };
    // In tables of means, the other columns hold errors and counts.
    let replicates = table["subcolumnFormat"] == "replicates";
    let columns = list(series, "subcolumns").take(if replicates { usize::MAX } else { 1 }).enumerate();
    let is_excluded = |row: usize, column: usize| {
        list(table, "exclusions").filter(|e| e["active"] == true).any(|e| {
            let cell = &e["cellRef"];
            cell["rowIndex"] == row && (cell["columnId"] == "__x__" || (cell["columnId"] == *series_id && cell["subcolumnIndex"] == column))
        })
    };
    let mut points = Vec::new();
    for (column, values) in columns {
        for (row, (x, y)) in list(table, "xValues").zip(values.as_array().into_iter().flatten()).enumerate() {
            if x.is_number() && y.is_number() && is_excluded(row, column) {
                points.push((json!([x, y, 1]), json!([row, column])));
            }
        }
    }
    points
}

// ---- What may leave ----

/// Rows of numbers. `true` and `false` become 1 and 0.
fn rows(value: Option<&Value>, widths: std::ops::RangeInclusive<usize>) -> Filtered<Vec<Vec<Value>>> {
    let list = value
        .ok_or(Refused::Empty)?
        .as_array()
        .ok_or(Refused::Invalid)?;
    if list.len() > MAX_ROWS {
        return Err(Refused::TooLarge);
    }
    list.iter()
        .map(|row| {
            let row = row
                .as_array()
                .filter(|r| widths.contains(&r.len()))
                .ok_or(Refused::Invalid)?;
            row.iter()
                .map(|cell| match cell {
                    Value::Number(_) => Ok(cell.clone()),
                    Value::Bool(b) => Ok(json!(u8::from(*b))),
                    _ => Err(Refused::Invalid),
                })
                .collect()
        })
        .collect()
}

/// A count that is a whole number. JSON writers may store it as `420.0`.
fn whole(value: &Value) -> Option<u64> {
    let number = value.as_f64().filter(|v| v.fract() == 0.0 && (0.0..=9e15).contains(v))?;
    value.as_u64().or(Some(number as u64))
}

/// Rows, or null and the reason if they are missing or too many but the file has `total`, its own count
/// of them. Rows that do not add up to that count are refused.
fn rows_or_total(found: Filtered<Vec<Vec<Value>>>, total: Option<u64>) -> Filtered<(Value, Value)> {
    match (found, total) {
        (Ok(rows), Some(total)) if rows.len() as u64 != total => Err(Refused::Invalid),
        (Ok(rows), _) => Ok((json!(rows), Value::Null)),
        (Err(Refused::Empty), Some(_)) => Ok((Value::Null, json!("not_saved"))),
        (Err(Refused::TooLarge), Some(_)) => Ok((Value::Null, json!("too_many"))),
        (Err(refused), _) => Err(refused),
    }
}

fn copy_numbers(source: &Map<String, Value>, keys: &[&str], out: &mut Value) {
    for key in keys {
        if let Some(v) = source.get(*key).filter(|v| v.is_number()) {
            out[*key] = v.clone();
        }
    }
}

/// Copy a list of numbers, such as gates, if it has the expected length.
fn copy_number_list(source: &Map<String, Value>, key: &str, len: usize, out: &mut Value) {
    if let Some(list) = source.get(key).and_then(Value::as_array) {
        if list.len() == len && list.iter().all(Value::is_number) {
            out[key] = json!(list);
        }
    }
}

/// Membrane tiers (HER2, PD-L1) also depend on staining completeness, so optical density alone would
/// give a wrong tier. The compartment has to be stated for the same reason.
fn histology_data(s: &Map<String, Value>) -> Filtered<Value> {
    let tiers = match s.get("tierCounts") {
        None => None,
        Some(list) => {
            let list = list.as_array().filter(|l| l.len() == 4).ok_or(Refused::Invalid)?;
            Some(list.iter().map(whole).collect::<Option<Vec<_>>>().ok_or(Refused::Invalid)?)
        }
    };
    let total = tiers.as_ref().map(|t| t.iter().sum());
    let (cells, omitted) = rows_or_total(rows(s.get("cells"), 3..=3), total)?;
    if let Value::Array(ref arr) = cells {
        for cell in arr {
            let od = cell.get(2).and_then(Value::as_f64).ok_or(Refused::Invalid)?;
            if !od.is_finite() || !(0.0..=MAX_HISTOLOGY_OD).contains(&od) {
                return Err(Refused::Invalid);
            }
        }
    }
    if let Some(th) = s.get("thresholds").filter(|v| !v.is_null()) {
        let arr = th.as_array().filter(|l| l.len() == 3).ok_or(Refused::Invalid)?;
        let mut prev = 0.0;
        for item in arr {
            let v = item.as_f64().ok_or(Refused::Invalid)?;
            if !v.is_finite() || v < prev || v > MAX_HISTOLOGY_OD {
                return Err(Refused::Invalid);
            }
            prev = v;
        }
    }
    if s.get("compartment").and_then(Value::as_str) != Some("nuclear") {
        return Err(Refused::Unsupported);
    }
    let marker = s.get("marker").and_then(Value::as_str).and_then(nuclear_marker);
    let mut out = json!({
        "cells": cells,
        "rowsOmitted": omitted,
        "tierCounts": tiers,
        "compartment": "nuclear",
        "marker": marker
    });
    copy_numbers(s, &["width", "height"], &mut out);
    copy_number_list(s, "thresholds", 3, &mut out);
    Ok(out)
}

fn is_binary_flag(value: &Value) -> bool {
    value.as_f64().is_some_and(|v| v == 0.0 || v == 1.0)
}

fn slide_data(s: &Map<String, Value>) -> Filtered<Value> {
    let viability = s.get("viabilityAvailable") == Some(&Value::Bool(true));
    let widths = if viability { 3..=3 } else { 2..=3 };
    let counts = match s.get("counts") {
        None => None,
        Some(given) => Some(slide_counts(given, viability)?),
    };
    if let Some(dil) = s.get("dilutionFactor").filter(|v| !v.is_null()) {
        if !dil.as_f64().is_some_and(|v| v.is_finite() && v >= 1.0) {
            return Err(Refused::Invalid);
        }
    }
    let total = counts.as_ref().and_then(|c| c["total"].as_u64());
    let (mut markers, omitted) = rows_or_total(rows(s.get("markers"), widths), total)?;
    if let Value::Array(ref mut arr) = markers {
        for row in arr.iter_mut() {
            let Some(cols) = row.as_array_mut() else {
                return Err(Refused::Invalid);
            };
            if viability {
                if !cols.get(2).is_some_and(is_binary_flag) {
                    return Err(Refused::Invalid);
                }
            } else {
                // Never leak an unvalidated 3rd column when viabilityAvailable is false.
                cols.truncate(2);
            }
        }
    }
    let mut out = json!({
        "markers": markers,
        "rowsOmitted": omitted,
        "counts": counts,
        "viabilityAvailable": viability
    });
    copy_numbers(
        s,
        &["width", "height", "chamberDepthMm", "dilutionFactor"],
        &mut out,
    );
    Ok(out)
}

/// Totals that add up. Without a viability stain, live and dead cells were not told apart.
fn slide_counts(given: &Value, viability: bool) -> Filtered<Value> {
    let total = whole(&given["total"]).ok_or(Refused::Invalid)?;
    if !viability {
        return Ok(json!({ "total": total, "live": null, "dead": null }));
    }
    let live = whole(&given["live"]).filter(|l| *l <= total).ok_or(Refused::Invalid)?;
    let dead = total - live;
    if !given["dead"].is_null() && whole(&given["dead"]) != Some(dead) {
        return Err(Refused::Invalid);
    }
    Ok(json!({ "total": total, "live": live, "dead": dead }))
}

fn gating_data(s: &Map<String, Value>) -> Filtered<Value> {
    let has_non_null_events = s.get("events").is_some_and(|v| !v.is_null());
    let (mut out, channels) = if let Some(histograms) = s.get("histograms").filter(|_| !has_non_null_events) {
        let list = histograms
            .as_array()
            .filter(|l| (1..=4).contains(&l.len()))
            .ok_or(Refused::Invalid)?;
        let clean = list.iter().map(histogram).collect::<Filtered<Vec<_>>>()?;
        (json!({ "histograms": clean }), list.len())
    } else {
        let events = rows(s.get("events"), 1..=4)?;
        let channels = events.first().ok_or(Refused::Empty)?.len();
        if events.iter().any(|e| e.len() != channels) {
            return Err(Refused::Invalid);
        }
        (json!({ "events": events }), channels)
    };
    copy_number_list(s, "thresholds", channels, &mut out);
    if let Some(matrix) = s.get("spillover").filter(|v| !v.is_null()) {
        let matrix = rows(Some(matrix), channels..=channels)?;
        if matrix.len() != channels {
            return Err(Refused::Invalid);
        }
        out["spillover"] = json!(matrix);
    }
    let names = s.get("channels").and_then(Value::as_array);
    out["channels"] = (0..channels)
        .map(|i| {
            let name = names.and_then(|n| n.get(i)).and_then(Value::as_str);
            json!(channel_name(name).unwrap_or_else(|| format!("Ch {}", i + 1)))
        })
        .collect();
    Ok(out)
}

fn histogram(value: &Value) -> Filtered<Value> {
    let counts = value["counts"]
        .as_array()
        .filter(|c| c.len() == 32 && c.iter().all(Value::is_u64))
        .ok_or(Refused::Invalid)?;
    let min = value["min"].as_f64().filter(|v| v.is_finite()).ok_or(Refused::Invalid)?;
    let max = value["max"].as_f64().filter(|v| v.is_finite()).ok_or(Refused::Invalid)?;
    if !(max > min) {
        return Err(Refused::Invalid);
    }
    Ok(json!({ "min": value["min"], "max": value["max"], "counts": counts }))
}

/// Channel names are free text, so only common dyes keep theirs.
fn channel_name(name: Option<&str>) -> Option<String> {
    const DYES: &[&str] = &[
        "AO", "APC", "CFP", "CY3", "CY5", "DAPI", "FITC", "GFP", "HOECHST", "MCHERRY", "PE", "PI",
        "RFP", "TRITC", "YFP",
    ];
    let upper = name?.to_ascii_uppercase();
    DYES.contains(&upper.as_str()).then_some(upper)
}

fn curve_data(s: &Map<String, Value>) -> Filtered<Value> {
    let (model, names): (_, &[&str]) = match s.get("model").and_then(Value::as_str) {
        Some("4pl") => ("4pl", &["bottom", "top", "logEC50", "hillSlope"]),
        Some("5pl") => ("5pl", &["bottom", "top", "logEC50", "hillSlope", "s"]),
        _ => return Err(Refused::Empty),
    };
    let given = s
        .get("params")
        .and_then(Value::as_object)
        .ok_or(Refused::Invalid)?;
    let mut params = json!({});
    copy_numbers(given, names, &mut params);
    if names.iter().any(|n| params.get(*n).is_none()) {
        return Err(Refused::Invalid);
    }
    let hill_slope = params["hillSlope"].as_f64().ok_or(Refused::Invalid)?;
    if !hill_slope.is_finite() || hill_slope.abs() < 1e-12 {
        return Err(Refused::Invalid);
    }
    if model == "5pl" && !params["s"].as_f64().is_some_and(|s_val| s_val.is_finite() && s_val > 0.0) {
        return Err(Refused::Invalid);
    }
    let scale = s
        .get("xScale")
        .and_then(Value::as_str)
        .filter(|v| matches!(*v, "log10" | "linear"));
    let points = rows(s.get("points"), 2..=3)?;
    if points.is_empty() || points.iter().any(|r| r.len() == 3 && !is_binary_flag(&r[2])) {
        return Err(Refused::Invalid);
    }
    let mut out = json!({
        "model": model,
        "params": params,
        "xScale": scale,
        "xUnit": s.get("xUnit").and_then(unit),
        "yUnit": s.get("yUnit").and_then(unit)
    });
    // One for each point, or null for a point that the fit left out.
    if let Some(residuals) = s.get("residuals").and_then(Value::as_array) {
        if residuals.len() != points.len() || !residuals.iter().all(|r| r.is_number() || r.is_null()) {
            return Err(Refused::Invalid);
        }
        out["residuals"] = json!(residuals);
    }
    if let Some(refs) = s.get("pointRefs").and_then(Value::as_array) {
        if refs.len() != points.len()
            || !refs.iter().all(|r| {
                r.as_array()
                    .is_some_and(|pair| pair.len() == 2 && pair[0].is_u64() && pair[1].is_u64())
            })
        {
            return Err(Refused::Invalid);
        }
        out["pointRefs"] = json!(refs);
    }
    out["points"] = json!(points);
    for key in ["converged", "ambiguous"] {
        if let Some(Value::Bool(flag)) = s.get(key) {
            out[key] = json!(flag);
        }
    }
    copy_numbers(s, &["fitIndex", "fitCount", "freeParameters", "excludedNotListed"], &mut out);
    Ok(out)
}

/// Units are free text, so only common ones are sent.
fn unit(value: &Value) -> Option<&'static str> {
    const UNITS: &[&str] = &[
        "%", "M", "mM", "µM", "nM", "pM", "fM", "g/mL", "mg/mL", "µg/mL", "ng/mL", "pg/mL", "U/mL", "IU/mL", "Gy", "RFU", "RLU", "AU",
        "a.u.", "OD", "OD450", "OD570", "OD600", "mOD", "CPM", "MFI", "cells", "cells/mL", "nm", "µm", "s", "min", "h",
    ];
    // Both signs for micro, and `u`, mean the same.
    let text = value.as_str()?.trim().replace('\u{3bc}', "µ");
    let micro = text.strip_prefix('u').map(|rest| format!("µ{rest}"));
    UNITS
        .iter()
        .find(|u| **u == text || micro.as_deref() == Some(**u))
        .copied()
}

/// Blinded items, without file name, path, sample label or condition.
fn contact_sheet_data(doc: &Value) -> Filtered<Value> {
    let list = doc["items"].as_array().ok_or(Refused::Empty)?;
    if list.is_empty() {
        return Err(Refused::Empty);
    }
    if list.len() > MAX_ITEMS {
        return Err(Refused::TooLarge);
    }
    let mut aliases = BTreeMap::new();
    let mut items = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut all_pulled = true;
    for item in list {
        if !item.is_object() {
            return Err(Refused::Invalid);
        }
        let digest = sha256_hex(canonical_json(item).map_err(|_| Refused::Invalid)?.as_bytes());
        let pulled = item["artifactId"].as_str().filter(|id| is_pull_id(id));
        all_pulled &= pulled.is_some();
        let id = pulled.map_or_else(|| format!("item_{}", &digest[..16]), str::to_owned);
        if !seen_ids.insert(id.clone()) {
            return Err(Refused::Invalid);
        }
        // A sheet without scales for its images says so. Tables have no scale to miss.
        let calibration = item
            .get("calibration")
            .map(|c| scale_status(scale_of(c))["status"].clone());
        let item_calibrated = calibration.as_ref().is_some_and(|c| c == "measured");
        let entry = json!({
            "id": id,
            // The view stays blinded. A person unblinds in the desktop studio.
            "condition": null,
            "qc": qc_codes(&item["qc"]),
            "outlier": item["outlier"].as_bool(),
            "calibration": calibration,
            "metrics": numeric_metrics(&item["metrics"], &mut aliases, item_calibrated)
        });
        items.push((digest, entry));
    }
    if !all_pulled {
        // The order of a hand-made sheet can give the groups away. Pulled sheets are already shuffled.
        items.sort_by(|a, b| a.0.cmp(&b.0));
    }
    let numbered = items.into_iter().enumerate().map(|(i, (_, mut entry))| {
        // A pulled sheet numbers its samples in this same order. Any other sample name stays here.
        entry["sampleId"] = if all_pulled { json!(format!("S{:02}", i + 1)) } else { Value::Null };
        entry
    });
    let items: Vec<Value> = numbered.collect();
    Ok(json!({ "blinded": true, "items": items }))
}

/// IDs made by [`crate::contact_sheet`]: `pull_<12 hex>_<12 hex>_<number>`.
fn is_pull_id(id: &str) -> bool {
    let hex = |s: &str| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let parts: Vec<&str> = id.split('_').collect();
    matches!(parts[..], ["pull", a, b, n]
        if hex(a) && hex(b) && (3..=6).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit()))
}

fn qc_codes(value: &Value) -> Vec<&'static str> {
    const CODES: &[&str] = &[
        "saturated",
        "out_of_focus",
        "debris",
        "clipped",
        "low_signal",
        "uneven_illumination",
        "staining_failure",
        "segmentation_failure",
    ];
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|flag| {
            let known = CODES.iter().find(|c| flag.as_str() == Some(**c));
            known.copied().unwrap_or("other_qc")
        })
        .collect()
}

const KNOWN_METRICS: &[&str] = &[
    "adjustedRSquared", "aicc", "area_um2", "bottom", "cell_count", "cells_per_mm2", "dead_cells", "df", "ec50", "h_score", "hillSlope",
    "ic50", "logEC50", "logIC50", "mean_diameter_um", "mean_intensity", "nExcluded", "nPoints", "nuclear_h_score",
    "nuclear_positive_pct", "nuclei_count", "nuclei_per_mm2", "percent_positive", "positive_cell_pct", "rSquared", "size_bytes", "ssr",
    "syx", "top", "total_cells", "total_cells_per_ml", "viability_percent", "viable_cells", "viable_cells_per_ml",
];

fn is_spatial_metric_name_or_unit(key: &str, unit: Option<&str>) -> bool {
    let lower = key.to_ascii_lowercase();
    let key_spatial = lower.contains("_um")
        || lower.contains("_mm")
        || lower.ends_with("um")
        || lower.contains("um2")
        || lower.contains("um3")
        || lower.contains("mm2")
        || lower.contains("mm3")
        || lower.contains("per_ml")
        || lower.contains("perml")
        || lower.contains("per_ul")
        || lower.contains("perul")
        || lower.contains("per_mm")
        || lower.contains("permm")
        || lower.contains("diameter")
        || lower.contains("radius")
        || lower.contains("perimeter")
        || ((lower.contains("area") || lower.contains("volume") || lower.contains("density"))
            && !lower.contains("_px")
            && !lower.ends_with("px")
            && !lower.contains("fraction")
            && !lower.contains("pct")
            && !lower.contains("percent")
            && !lower.contains("optical"));
    if key_spatial {
        return true;
    }
    if let Some(u) = unit {
        let u_low = u
            .trim()
            .to_ascii_lowercase()
            .replace('\u{3bc}', "u")
            .replace('µ', "u");
        if u_low.contains("um")
            || u_low.contains("mm")
            || u_low.contains("/ml")
            || u_low.contains("/ul")
        {
            return true;
        }
    }
    false
}

/// Numbers from `{key: number}`, `[{key, value}]` or `[{metric, value}]`. A key is free text and could name a condition, so
/// an unknown one becomes `metric_NN`, the same for every item that shares `aliases`. Uncalibrated spatial metrics are dropped BEFORE aliasing.
fn numeric_metrics(value: &Value, aliases: &mut BTreeMap<String, String>, calibrated: bool) -> Value {
    let pairs: Vec<(&str, Option<&str>, &Value)> = match value {
        Value::Object(map) => map.iter().map(|(k, v)| (k.as_str(), None, v)).collect(),
        Value::Array(list) => list
            .iter()
            .filter_map(|m| {
                Some((
                    m.get("key").or(m.get("metric"))?.as_str()?,
                    m.get("unit").and_then(Value::as_str),
                    m.get("value")?,
                ))
            })
            .collect(),
        _ => Vec::new(),
    };
    let mut out = Map::new();
    for (key, unit, number) in pairs.into_iter().filter(|(_, _, v)| v.is_number()).take(32) {
        if !calibrated && is_spatial_metric_name_or_unit(key, unit) {
            continue;
        }
        let name = if KNOWN_METRICS.contains(&key) {
            key.to_owned()
        } else {
            let next = format!("metric_{:02}", aliases.len() + 1);
            aliases.entry(key.to_owned()).or_insert(next).clone()
        };
        out.insert(name, number.clone());
    }
    Value::Object(out)
}
