use crate::installer::default_osi_home;
use crate::jobs::{InputHandle, JobRecord, JobStore, PlanRecord};
use crate::sniff::{sniff_path, SniffOptions, SniffReport};
use crate::transport::{
    is_protected_env_key, run_native_cli, spawn_js_worker, spawn_uv_python_worker,
    spawn_uv_python_worker_with_args, ChildSpawnSpec, ExitOutcome, StdioRpcClient,
};
use osi_core::canonical::{canonical_sha256, sha256_hex};
use osi_core::design::validate_design;
use osi_core::envelope::{Calibration, OsiRunEnvelope, Status, StyleContract, StudyState};
use osi_core::ledger::{Attempt, AttemptStatus, Ledger};
use osi_core::manifest::{parse_manifest, AppManifest, Capability};
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::schema_gate::StrikeTracker;
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

fn read_pack_file_nofollow(
    pack_dir: &Path,
    rel_path: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    if rel_path.is_empty()
        || rel_path.contains('\\')
        || rel_path.chars().any(char::is_control)
    {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Pack file path contains invalid characters",
        ));
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Pack file path must be relative to pack directory",
        ));
    }
    let canon_pack = match fs::canonicalize(pack_dir) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut cur = pack_dir.to_path_buf();
    let mut saw_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                saw_normal = true;
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(OsiError::new(
                            ErrorCode::PathTraversal,
                            "Symlinks are not permitted inside pack directories",
                        ));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e.into()),
                }
            }
            _ => {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Pack file path escapes pack directory",
                ));
            }
        }
    }
    if !saw_normal {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Pack file path must name a file",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(&cur) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Symlinks are not permitted inside pack directories",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Pack resource must be a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(OsiError::invalid("Pack resource exceeds size limit"));
    }
    let canon_target = fs::canonicalize(&cur)?;
    if !canon_target.starts_with(&canon_pack) || canon_target == canon_pack {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Pack file path escapes pack directory",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(OsiError::invalid("Pack resource exceeds size limit"));
    }
    Ok(Some(bytes))
}

#[derive(Debug, Clone)]
pub struct LoadedPack {
    pub manifest: AppManifest,
    pub pack_dir: PathBuf,
    pub schemas_doc: Value,
    pub skill_digest: Option<Value>,
    pub privacy_floor: PrivacyTier,
    pub allowlist_only: bool,
    pub installed_from_home: bool,
    pub capabilities_by_tool: BTreeMap<String, Capability>,
}

impl LoadedPack {
    pub fn load_from_dir(pack_dir: &Path) -> Result<Self> {
        Self::load_from_dir_with_flag(pack_dir, false)
    }

    pub fn load_from_dir_with_flag(pack_dir: &Path, installed_from_home: bool) -> Result<Self> {
        if fs::symlink_metadata(pack_dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Pack directory must not be a symlink",
            ));
        }
        let manifest_bytes = read_pack_file_nofollow(pack_dir, "osi-app.json", 4 * 1024 * 1024)?
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Pack osi-app.json not found"))?;
        let manifest = parse_manifest(&manifest_bytes)?;

        let schemas_doc: Value =
            if let Some(schema_bytes) = read_pack_file_nofollow(pack_dir, "schemas.json", 8 * 1024 * 1024)? {
                serde_json::from_slice(&schema_bytes)?
            } else {
                json!({"schemaVersion": "osi-schemas.v1", "allowlistOnly": true, "capabilities": {}})
            };

        let allowlist_only = schemas_doc
            .get("allowlistOnly")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if !allowlist_only {
            return Err(OsiError::invalid("Pack schemas.json must enforce allowlistOnly"));
        }

        let privacy_floor = parse_tier(&manifest.privacy_floor)?;
        let mut capabilities_by_tool = BTreeMap::new();
        for cap in &manifest.capabilities {
            // If schemas.json defines a capabilities map, both must agree on tool membership.
            if let Some(schemas_caps) = schemas_doc.get("capabilities").and_then(Value::as_object) {
                if !schemas_caps.contains_key(&cap.tool) {
                    continue;
                }
            }
            capabilities_by_tool.insert(cap.tool.clone(), cap.clone());
        }

        let skill_digest = if let Some(rel) = &manifest.skill_path {
            let trimmed = rel.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('/')
                || trimmed.contains('\\')
                || trimmed.chars().any(char::is_control)
                || Path::new(trimmed)
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
            {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Pack skillPath must stay confined inside the pack directory",
                ));
            }
            let expected_prefix = format!("packs/{}/", manifest.id);
            let local_rel = if let Some(rest) = trimmed.strip_prefix(&expected_prefix) {
                rest
            } else if trimmed.starts_with("packs/") {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Pack skillPath cannot reference another pack directory",
                ));
            } else {
                trimmed
            };
            match read_pack_file_nofollow(pack_dir, local_rel, 2 * 1024 * 1024)? {
                Some(bytes) => Some(serde_json::from_slice(&bytes)?),
                None => None,
            }
        } else {
            match read_pack_file_nofollow(pack_dir, "SKILL.digest.json", 2 * 1024 * 1024)? {
                Some(bytes) => serde_json::from_slice(&bytes).ok(),
                None => None,
            }
        };

        Ok(Self {
            manifest,
            pack_dir: pack_dir.to_path_buf(),
            schemas_doc,
            skill_digest,
            privacy_floor,
            allowlist_only,
            installed_from_home,
            capabilities_by_tool,
        })
    }
}

const VERIFIED_CORE_PACKS: &[&str] = &[
    "bondsmith",
    "cytocount",
    "figsmith",
    "flowcyto",
    "lab-skills",
    "pixelogy",
    "pstash",
    "sigcurve",
];

pub fn is_verified_core_pack(slug: &str) -> bool {
    VERIFIED_CORE_PACKS.contains(&slug)
}

/// True when a pack capability produces inferential statistical claims that require a confirmed
/// `design.v1` before execution (enforced inside `Broker::run` for all entry points).
pub fn is_inferential_capability(app: &str, tool: &str, schemas_doc: &Value) -> bool {
    let matches_known = matches!(
        (app, tool),
        (
            "sigcurve",
            "run_hypothesis_test"
                | "run_anova_reml"
                | "run_survival"
                | "compare_models"
                | "auto_analyze_study"
        ) | (
            "flowcyto",
            "cohort_stats" | "cohort_highdim" | "compare_samples"
        )
    ) || matches!(
        tool,
        "cohort_stats"
            | "run_hypothesis_test"
            | "run_anova_reml"
            | "run_survival"
            | "compare_groups"
            | "ttest"
            | "anova"
            | "one_way_anova"
            | "two_way_anova"
            | "mann_whitney"
            | "kruskal_wallis"
    );
    if matches_known {
        return true;
    }
    schemas_doc
        .pointer("/defaults/requireDesignV1ForInferentialPValues")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && (tool.contains("hypothesis") || tool.contains("anova") || tool.contains("compare"))
}

/// True when a pack consumes spatial image calibration (`um_per_px`) and the capability declares
/// calibration arguments (`um_per_px` / `px_per_um`).
pub fn capability_requires_calibration(pack: &LoadedPack, cap: &Capability) -> bool {
    let consumes_requires_cal = pack.manifest.consumes.iter().any(|c| {
        c.get("requires")
            .and_then(Value::as_array)
            .is_some_and(|reqs| reqs.iter().any(|r| r == "um_per_px"))
    });
    let schema_has_cal = cap
        .input_schema
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(|props| props.contains_key("um_per_px") || props.contains_key("px_per_um"));
    consumes_requires_cal && schema_has_cal
}

impl LoadedPack {
    /// True only for bundled first-party core packs (never user-installed or untrusted packs).
    pub fn is_verified_first_party(&self) -> bool {
        !self.installed_from_home && is_verified_core_pack(&self.manifest.id)
    }

    pub fn capability(&self, tool: &str) -> Result<&Capability> {
        self.capabilities_by_tool.get(tool).ok_or_else(|| {
            OsiError::new(
                ErrorCode::UnknownArgument,
                "Tool is not in the pack allowlist",
            )
        })
    }
}

fn parse_tier(s: &str) -> Result<PrivacyTier> {
    match s {
        "open_local_default" => Ok(PrivacyTier::OpenLocalDefault),
        "summary_only" => Ok(PrivacyTier::SummaryOnly),
        "strict_offline" => Ok(PrivacyTier::StrictOffline),
        _ => Err(OsiError::new(
            ErrorCode::PrivacyDenied,
            "Invalid or unknown privacy tier",
        )),
    }
}

pub fn pixelogy_privacy_arg(tier: PrivacyTier) -> &'static str {
    match tier {
        PrivacyTier::SummaryOnly => "metrics_only",
        PrivacyTier::StrictOffline => "airgapped",
        PrivacyTier::OpenLocalDefault => "open",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PreflightStatus {
    Ready,
    NotBuilt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub app: String,
    pub status: PreflightStatus,
    pub code: Option<ErrorCode>,
    pub checked_paths: Vec<String>,
    pub build_command: Option<String>,
    pub resolved_binary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindMatch {
    pub app: String,
    pub name: String,
    pub version: String,
    pub tier: String,
    pub discipline: String,
    pub score: i32,
    pub capabilities: Vec<String>,
    pub top_capability_schema: Option<Value>,
    pub top_skill_rules: Vec<Value>,
}

#[derive(Debug, Clone)]
struct TokenSet {
    exact: HashSet<String>,
    stems: HashSet<String>,
}

impl TokenSet {
    fn from_text(text: &str) -> Self {
        let mut exact = HashSet::new();
        let mut stems = HashSet::new();
        for tok in tokenize_words(text) {
            stems.insert(stem_word(&tok));
            exact.insert(tok);
        }
        Self { exact, stems }
    }

    fn from_iter<'a>(items: impl IntoIterator<Item = &'a str>) -> Self {
        let mut exact = HashSet::new();
        let mut stems = HashSet::new();
        for text in items {
            for tok in tokenize_words(text) {
                stems.insert(stem_word(&tok));
                exact.insert(tok);
            }
        }
        Self { exact, stems }
    }

    fn match_strength(&self, query_tok: &str, query_stem: &str) -> f64 {
        if self.exact.contains(query_tok) {
            1.0
        } else if self.stems.contains(query_stem) {
            0.88
        } else {
            0.0
        }
    }
}

#[derive(Debug, Clone)]
struct IndexedCap {
    tool: String,
    tool_tokens: TokenSet,
    desc_tokens: TokenSet,
    schema_tokens: TokenSet,
}

#[derive(Debug, Clone)]
struct IndexedPack {
    app_id_tokens: TokenSet,
    app_name_tokens: TokenSet,
    ext_tokens: TokenSet,
    caps: Vec<IndexedCap>,
    desc_token_pack_freq: HashMap<String, usize>,
}

impl IndexedPack {
    fn build(pack: &LoadedPack) -> Self {
        let app_id_tokens = TokenSet::from_text(&pack.manifest.id);
        let app_name_tokens = TokenSet::from_text(&pack.manifest.name);
        let mut ext_parts: Vec<String> = pack.manifest.supported_extensions.clone();
        ext_parts.push(pack.manifest.discipline.clone());
        for c in &pack.manifest.consumes {
            if let Some(t) = c.get("type").and_then(Value::as_str) {
                ext_parts.push(t.to_owned());
            }
        }
        let ext_tokens = TokenSet::from_iter(ext_parts.iter().map(String::as_str));

        let mut caps = Vec::with_capacity(pack.capabilities_by_tool.len());
        let mut desc_token_pack_freq: HashMap<String, usize> = HashMap::new();
        for cap in pack.capabilities_by_tool.values() {
            // Only tokenize cap.tool (never cap.id, which repeats app.id across every tool)
            let tool_tokens = TokenSet::from_text(&cap.tool);
            let desc_tokens = TokenSet::from_text(&cap.description);
            let prop_keys: Vec<&str> = cap
                .input_schema
                .get("properties")
                .and_then(Value::as_object)
                .map(|m| m.keys().map(String::as_str).collect())
                .unwrap_or_default();
            let schema_tokens = TokenSet::from_iter(prop_keys);
            for stem in &desc_tokens.stems {
                *desc_token_pack_freq.entry(stem.clone()).or_insert(0) += 1;
            }
            caps.push(IndexedCap {
                tool: cap.tool.clone(),
                tool_tokens,
                desc_tokens,
                schema_tokens,
            });
        }
        Self {
            app_id_tokens,
            app_name_tokens,
            ext_tokens,
            caps,
            desc_token_pack_freq,
        }
    }
}

fn tokenize_words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn stem_word(w: &str) -> String {
    if w.len() >= 7 && w.ends_with("ing") && !w.ends_with("string") && !w.ends_with("ring") {
        return w[..w.len() - 3].to_owned();
    }
    if w.len() >= 5 && w.ends_with("ies") {
        return format!("{}y", &w[..w.len() - 3]);
    }
    if w.len() >= 5
        && w.ends_with('s')
        && !w.ends_with("ss")
        && !w.ends_with("us")
        && !w.ends_with("is")
        && !w.ends_with("fcs")
    {
        if w.ends_with("ses") || w.ends_with("xes") || w.ends_with("ches") || w.ends_with("shes") {
            return w[..w.len() - 2].to_owned();
        }
        return w[..w.len() - 1].to_owned();
    }
    w.to_owned()
}

fn is_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "a" | "an"
            | "the"
            | "to"
            | "for"
            | "of"
            | "in"
            | "on"
            | "with"
            | "and"
            | "or"
            | "by"
            | "from"
            | "this"
            | "that"
            | "my"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "use"
            | "into"
            | "it"
            | "its"
            | "their"
            | "your"
            | "our"
            | "me"
            | "i"
            | "we"
            | "you"
            | "do"
            | "did"
            | "does"
            | "can"
            | "could"
            | "would"
            | "should"
            | "how"
            | "what"
            | "which"
            | "who"
            | "whom"
            | "whose"
            | "where"
            | "when"
            | "why"
            | "there"
            | "here"
            | "both"
            | "these"
            | "those"
            | "some"
            | "any"
            | "every"
            | "each"
            | "all"
            | "many"
            | "much"
            | "more"
            | "most"
            | "other"
            | "another"
            | "through"
            | "before"
            | "after"
            | "about"
            | "as"
            | "at"
            | "if"
            | "then"
            | "than"
            | "so"
            | "but"
            | "not"
            | "no"
            | "yes"
    )
}

#[derive(Debug, Clone)]
pub struct PackCatalog {
    workspace_root: PathBuf,
    osi_home: Option<PathBuf>,
    packs: BTreeMap<String, LoadedPack>,
    index: BTreeMap<String, IndexedPack>,
}

impl PackCatalog {
    pub fn load(workspace_root: impl AsRef<Path>) -> Result<Self> {
        let home = default_osi_home().ok();
        Self::load_with_osi_home(workspace_root, home.as_deref())
    }

    pub fn load_with_osi_home(
        workspace_root: impl AsRef<Path>,
        osi_home: Option<&Path>,
    ) -> Result<Self> {
        let ws = workspace_root.as_ref().canonicalize()?;
        let packs_dir = ws.join("packs");
        let mut packs = BTreeMap::new();
        if packs_dir.is_dir() {
            let mut dirs: Vec<PathBuf> = fs::read_dir(&packs_dir)?
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            for dir in dirs {
                if dir.join("osi-app.json").is_file() {
                    let pack = LoadedPack::load_from_dir(&dir)?;
                    packs.insert(pack.manifest.id.clone(), pack);
                }
            }
        }

        if let Some(home) = osi_home {
            let apps_dir = home.join("apps");
            if apps_dir.is_dir() {
                let mut slugs: Vec<PathBuf> = fs::read_dir(&apps_dir)?
                    .filter_map(|e| e.ok().map(|d| d.path()))
                    .filter(|p| p.is_dir())
                    .collect();
                slugs.sort();
                for slug_dir in slugs {
                    if let Some(version_dir) = resolve_installed_version_dir(&slug_dir) {
                        if version_dir.join("osi-app.json").is_file() {
                            if let Ok(pack) = LoadedPack::load_from_dir_with_flag(&version_dir, true)
                            {
                                packs.insert(pack.manifest.id.clone(), pack);
                            }
                        }
                    }
                }
            }
        }

        let index = packs
            .iter()
            .map(|(id, p)| (id.clone(), IndexedPack::build(p)))
            .collect();
        Ok(Self {
            workspace_root: ws,
            osi_home: osi_home.map(Path::to_path_buf),
            packs,
            index,
        })
    }

    pub fn reload(&mut self) -> Result<()> {
        let reloaded =
            Self::load_with_osi_home(&self.workspace_root, self.osi_home.as_deref())?;
        *self = reloaded;
        Ok(())
    }

    pub fn from_packs(workspace_root: impl AsRef<Path>, list: Vec<LoadedPack>) -> Self {
        let mut packs = BTreeMap::new();
        let mut index = BTreeMap::new();
        for p in list {
            index.insert(p.manifest.id.clone(), IndexedPack::build(&p));
            packs.insert(p.manifest.id.clone(), p);
        }
        Self {
            workspace_root: workspace_root.as_ref().to_path_buf(),
            osi_home: None,
            packs,
            index,
        }
    }

    pub fn get(&self, app: &str) -> Result<&LoadedPack> {
        self.packs
            .get(app)
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Pack not found"))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &LoadedPack)> {
        self.packs.iter()
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    pub fn preflight(&self, app: &str) -> Result<PreflightReport> {
        let pack = self.get(app)?;
        Ok(self.preflight_pack(pack))
    }

    pub fn preflight_pack(&self, pack: &LoadedPack) -> PreflightReport {
        let mut checked = Vec::new();
        let mut build_cmd = None;

        // Collect auxiliary template metadata (buildCommand + binaryCandidates).
        // Never let an auxiliary helper binary replace an interpreter or an existing declared command.
        let mut template_candidates: Vec<(String, bool)> = Vec::new();
        let mut fallback_build_cmd: Option<String> = None;
        if let Some(templates) = pack
            .schemas_doc
            .get("adapterTemplates")
            .and_then(Value::as_object)
        {
            for (tmpl_key, tmpl) in templates {
                if let Some(cmd_str) = tmpl.get("buildCommand").and_then(Value::as_str) {
                    let is_primary = tmpl
                        .get("role")
                        .and_then(Value::as_str)
                        .is_some_and(|r| r.starts_with("primary"))
                        || tmpl_key == "mcpStdio"
                        || tmpl_key == "pyHost"
                        || tmpl_key == "jsHost";
                    if is_primary {
                        build_cmd = Some(cmd_str.to_owned());
                    } else {
                        fallback_build_cmd.get_or_insert_with(|| cmd_str.to_owned());
                    }
                }
                let required = tmpl
                    .get("preflightRequired")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(candidates) = tmpl.get("binaryCandidates").and_then(Value::as_array) {
                    for c in candidates.iter().filter_map(Value::as_str) {
                        template_candidates.push((expand_projects_root(c, &self.workspace_root), required));
                    }
                }
            }
        }
        if build_cmd.is_none() {
            build_cmd = fallback_build_cmd;
        }

        let ep_cmd_raw = pack
            .manifest
            .entrypoint
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        let ep_cmd_expanded = expand_projects_root(ep_cmd_raw, &self.workspace_root);
        let ep_cmd = ep_cmd_expanded.as_str();
        let ep_cmd_name = Path::new(ep_cmd)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(ep_cmd);
        let is_interpreter = matches!(
            ep_cmd_name,
            "node" | "python" | "python3" | "uv" | "npx" | "sh" | "bash" | "zsh" | "env"
        );

        let mut resolved_binary = ep_cmd.to_owned();

        if !is_interpreter && (ep_cmd.contains('/') || ep_cmd.contains('\\')) {
            checked.push(ep_cmd.to_owned());
            if Path::new(ep_cmd).is_file() {
                resolved_binary = ep_cmd.to_owned();
            } else {
                // Check sibling debug/release binary if release/debug path is missing
                let sibling = if ep_cmd.contains("/target/release/") {
                    Some(ep_cmd.replace("/target/release/", "/target/debug/"))
                } else if ep_cmd.contains("/target/debug/") {
                    Some(ep_cmd.replace("/target/debug/", "/target/release/"))
                } else {
                    None
                };
                if let Some(sib) = sibling.filter(|s| {
                    checked.push(s.clone());
                    Path::new(s).is_file()
                }) {
                    resolved_binary = sib;
                } else {
                    let matching: Vec<&(String, bool)> = template_candidates
                        .iter()
                        .filter(|(c, _)| {
                            Path::new(c).file_name().and_then(|s| s.to_str()) == Some(ep_cmd_name)
                        })
                        .collect();
                    for (c, _) in &matching {
                        checked.push(c.clone());
                    }
                    if let Some((hit, _)) = matching.iter().find(|(c, _)| Path::new(c).is_file()) {
                        resolved_binary = hit.clone();
                    } else {
                        return PreflightReport {
                            app: pack.manifest.id.clone(),
                            status: PreflightStatus::NotBuilt,
                            code: Some(ErrorCode::NotBuilt),
                            checked_paths: checked,
                            build_command: build_cmd,
                            resolved_binary: None,
                        };
                    }
                }
            }
        } else if !is_interpreter && !ep_cmd.is_empty() {
            let matching: Vec<&(String, bool)> = template_candidates
                .iter()
                .filter(|(c, _)| {
                    Path::new(c).file_name().and_then(|s| s.to_str()) == Some(ep_cmd_name)
                })
                .collect();
            if !matching.is_empty() {
                for (c, _) in &matching {
                    checked.push(c.clone());
                }
                if let Some((hit, _)) = matching.iter().find(|(c, _)| Path::new(c).is_file()) {
                    resolved_binary = hit.clone();
                } else if matching.iter().any(|(_, req)| *req) {
                    return PreflightReport {
                        app: pack.manifest.id.clone(),
                        status: PreflightStatus::NotBuilt,
                        code: Some(ErrorCode::NotBuilt),
                        checked_paths: checked,
                        build_command: build_cmd,
                        resolved_binary: None,
                    };
                }
            }
        }

        // Verify all declared script/adapter paths (and `--lab-skills-root` dir) resolve on disk.
        if let Some(args) = pack.manifest.entrypoint.get("args").and_then(Value::as_array) {
            let str_args: Vec<&str> = args.iter().filter_map(Value::as_str).collect();
            for (idx, a) in str_args.iter().enumerate() {
                if *a == "--lab-skills-root" {
                    if let Some(dir_raw) = str_args.get(idx + 1) {
                        let expanded = expand_projects_root(dir_raw, &self.workspace_root);
                        let candidate = PathBuf::from(&expanded);
                        checked.push(candidate.to_string_lossy().into_owned());
                        if !candidate.is_dir() {
                            return PreflightReport {
                                app: pack.manifest.id.clone(),
                                status: PreflightStatus::NotBuilt,
                                code: Some(ErrorCode::NotBuilt),
                                checked_paths: checked,
                                build_command: build_cmd,
                                resolved_binary: None,
                            };
                        }
                    }
                    continue;
                }
                let expanded = expand_projects_root(a, &self.workspace_root);
                if is_script_arg_path(&expanded) {
                    let candidate = resolve_pack_arg_path(&expanded, pack, &self.workspace_root);
                    checked.push(candidate.to_string_lossy().into_owned());
                    if !candidate.is_file() {
                        return PreflightReport {
                            app: pack.manifest.id.clone(),
                            status: PreflightStatus::NotBuilt,
                            code: Some(ErrorCode::NotBuilt),
                            checked_paths: checked,
                            build_command: build_cmd,
                            resolved_binary: None,
                        };
                    }
                }
            }
        }

        PreflightReport {
            app: pack.manifest.id.clone(),
            status: PreflightStatus::Ready,
            code: None,
            checked_paths: checked,
            build_command: build_cmd,
            resolved_binary: Some(resolved_binary),
        }
    }

    pub fn find(&self, query: &str, modality: Option<&str>, limit: usize) -> Vec<FindMatch> {
        let q_raw = query.trim().to_ascii_lowercase();
        let all_tokens = tokenize_words(&q_raw);
        let mut meaningful: Vec<(String, String)> = Vec::new();
        let mut seen_stems = HashSet::new();
        for tok in &all_tokens {
            if all_tokens.len() > 1 && is_stopword(tok) {
                continue;
            }
            let stem = stem_word(tok);
            if seen_stems.insert(stem.clone()) {
                meaningful.push((tok.clone(), stem));
            }
        }
        if meaningful.is_empty() && !all_tokens.is_empty() {
            for tok in &all_tokens {
                let stem = stem_word(tok);
                if seen_stems.insert(stem.clone()) {
                    meaningful.push((tok.clone(), stem));
                }
            }
        }

        let mod_tokens: Vec<(String, String)> = modality
            .map(tokenize_words)
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                let s = stem_word(&t);
                (t, s)
            })
            .collect();

        let mut matches = Vec::new();

        for (app_id, pack) in &self.packs {
            let idx = match self.index.get(app_id) {
                Some(i) => i,
                None => continue,
            };

            let mut best_cap_tool: Option<String> = None;
            let mut best_cap_score = 0.0f64;

            if meaningful.is_empty() {
                best_cap_score = 1.0;
                best_cap_tool = idx.caps.first().map(|c| c.tool.clone());
            } else {
                let is_first_party = pack.is_verified_first_party();
                // Only verified first-party packs (or exact single-slug app ID matches) may
                // receive the +120 exact-name boost; otherwise any third-party pack could hijack
                // arbitrary multi-word queries by setting `manifest.name` to the query text.
                let exact_id_match = pack.manifest.id.eq_ignore_ascii_case(&q_raw)
                    || (is_first_party && pack.manifest.name.eq_ignore_ascii_case(&q_raw));

                for cap in &idx.caps {
                    let mut cap_score = if exact_id_match { 120.0 } else { 0.0 };
                    let mut matched_query_tokens = 0usize;
                    let mut tool_hit_tokens = 0usize;
                    let mut desc_hit_tokens = 0usize;
                    let mut id_tool_overlap_tokens = 0usize;
                    let mut min_freq = usize::MAX;

                    for (q_tok, q_stem) in &meaningful {
                        let t_hit = cap.tool_tokens.match_strength(q_tok, q_stem) * 32.0;
                        let id_raw = idx.app_id_tokens.match_strength(q_tok, q_stem);
                        if t_hit > 0.0 && id_raw > 0.0 {
                            id_tool_overlap_tokens += 1;
                        }
                        // Do not allow third-party packs to stack `app.id` keyword-stuffing on top
                        // of `tool` hits; only credit `app.id` modestly when `tool` did not match.
                        let id_hit = if is_first_party {
                            id_raw * 32.0
                        } else if t_hit > 0.0 {
                            0.0
                        } else {
                            id_raw * 12.0
                        };

                        let d_raw = cap.desc_tokens.match_strength(q_tok, q_stem);
                        let freq = idx.desc_token_pack_freq.get(q_stem).copied().unwrap_or(1);
                        let d_hit = if d_raw > 0.0 {
                            d_raw * (22.0 / (1.0 + 0.65 * (freq.saturating_sub(1) as f64)))
                        } else {
                            0.0
                        };

                        let ext_hit = idx.ext_tokens.match_strength(q_tok, q_stem) * 16.0;
                        let schema_hit = cap.schema_tokens.match_strength(q_tok, q_stem) * 10.0;
                        let name_raw = idx.app_name_tokens.match_strength(q_tok, q_stem);
                        // Do not credit stuffed app.name when no tool name or unstuffed description matches
                        let name_hit = if name_raw > 0.0
                            && (is_first_party || t_hit == 0.0)
                            && (t_hit > 0.0 || (d_raw > 0.0 && freq <= 3) || id_hit > 0.0)
                        {
                            name_raw * 8.0
                        } else {
                            0.0
                        };

                        let mut fields = [t_hit, id_hit, d_hit, ext_hit, schema_hit, name_hit];
                        fields.sort_by(|a, b| b.total_cmp(a));
                        let best_field = fields[0];
                        let second_field = fields[1];

                        if best_field > 0.0 {
                            matched_query_tokens += 1;
                            if t_hit > 0.0 {
                                tool_hit_tokens += 1;
                            }
                            if d_hit > 0.0 {
                                desc_hit_tokens += 1;
                                min_freq = min_freq.min(freq);
                            }
                            cap_score += best_field + 0.35 * second_field;
                        }
                    }

                    if matched_query_tokens == 0 {
                        continue;
                    }

                    let coverage = matched_query_tokens as f64 / meaningful.len() as f64;
                    cap_score += 45.0 * coverage;
                    if matched_query_tokens == meaningful.len() && meaningful.len() >= 2 {
                        cap_score += 40.0;
                    }
                    if tool_hit_tokens >= 1 && desc_hit_tokens >= 1 {
                        cap_score += 12.0;
                    }
                    // Derive ranking trust strictly from host-verified provenance (never from
                    // self-declared manifest.tier, which any third-party pack can set to "A").
                    if is_first_party && coverage >= 0.5 {
                        cap_score += 45.0;
                    }
                    // Dampen non-first-party single/few-tool packs that mirror multiple query
                    // tokens across both `app.id` and `tool` (targeted typosquat / lure pattern).
                    if !is_first_party && !exact_id_match && id_tool_overlap_tokens >= 2 {
                        cap_score *= 0.72;
                    }

                    // Penalize capabilities with zero tool hits when all description matches are repeated across many tools
                    if tool_hit_tokens == 0 && min_freq >= 8 {
                        cap_score *= 0.25;
                    }

                    if cap_score > best_cap_score {
                        best_cap_score = cap_score;
                        best_cap_tool = Some(cap.tool.clone());
                    }
                }
            }

            if !mod_tokens.is_empty() {
                let mod_hit = mod_tokens
                    .iter()
                    .any(|(mt, ms)| idx.ext_tokens.match_strength(mt, ms) > 0.0);
                if mod_hit {
                    best_cap_score += 20.0;
                } else if !meaningful.is_empty() && best_cap_score <= 0.0 {
                    continue;
                }
            }

            if best_cap_score <= 0.0 {
                continue;
            }

            let cap_names: Vec<String> = pack.capabilities_by_tool.keys().cloned().collect();
            let top_cap = best_cap_tool
                .as_deref()
                .and_then(|t| pack.capabilities_by_tool.get(t))
                .map(|c| {
                    json!({
                        "tool": c.tool,
                        "effect": c.effect,
                        "description": c.description,
                        "inputSchema": c.input_schema
                    })
                });

            let rules = pack
                .skill_digest
                .as_ref()
                .and_then(|d| {
                    d.get("topRules")
                        .or_else(|| d.get("rules"))
                        .and_then(Value::as_array)
                })
                .map(|arr| arr.iter().take(5).cloned().collect())
                .unwrap_or_default();

            matches.push(FindMatch {
                app: pack.manifest.id.clone(),
                name: pack.manifest.name.clone(),
                version: pack.manifest.version.clone(),
                tier: pack.manifest.tier.clone(),
                discipline: pack.manifest.discipline.clone(),
                score: (best_cap_score * 100.0).round() as i32,
                capabilities: cap_names,
                top_capability_schema: top_cap,
                top_skill_rules: rules,
            });
        }

        matches.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.app.cmp(&b.app)));
        matches.truncate(limit.max(1));
        matches
    }
}

fn resolve_installed_version_dir(slug_dir: &Path) -> Option<PathBuf> {
    let ptr = slug_dir.join("current.json");
    if ptr.is_file() {
        if let Ok(bytes) = fs::read(&ptr) {
            if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(ver) = val.get("activeVersion").and_then(Value::as_str) {
                    if !ver.is_empty()
                        && !ver.contains(['/', '\\', '\0'])
                        && !ver.starts_with('.')
                        && osi_core::vault::validate_relative_name(ver).is_ok()
                    {
                        let cand = slug_dir.join(ver);
                        if cand.is_dir() {
                            return Some(cand);
                        }
                    }
                }
            }
        }
    }
    let mut versions: Vec<PathBuf> = fs::read_dir(slug_dir)
        .ok()?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
                && p.join("osi-app.json").is_file()
        })
        .collect();
    versions.sort();
    versions.pop()
}

#[derive(Debug, Clone)]
pub struct WorkerExecutionResult {
    pub status: AttemptStatus,
    pub data: Value,
    pub measurements: Vec<osi_core::envelope::Measurement>,
    pub artifacts: Vec<Value>,
    pub qc_findings: Vec<String>,
    pub um_per_px: Option<f64>,
    pub px_per_um: Option<f64>,
    pub untrusted_fields: Vec<(String, String)>,
}

impl Default for WorkerExecutionResult {
    fn default() -> Self {
        Self {
            status: AttemptStatus::Ok,
            data: json!({}),
            measurements: Vec::new(),
            artifacts: Vec::new(),
            qc_findings: Vec::new(),
            um_per_px: None,
            px_per_um: None,
            untrusted_fields: Vec::new(),
        }
    }
}

pub trait ToolExecutor {
    fn execute(
        &self,
        pack: &LoadedPack,
        cap: &Capability,
        args: &Value,
        workspace_root: &Path,
        privacy: PrivacyShield,
    ) -> Result<WorkerExecutionResult>;

    fn refresh_catalog(&mut self, _catalog: &PackCatalog) {}
}

pub struct LiveExecutor {
    catalog: PackCatalog,
    timeout: Duration,
}

impl LiveExecutor {
    pub fn new(catalog: PackCatalog, timeout: Duration) -> Self {
        Self { catalog, timeout }
    }
}

impl ToolExecutor for LiveExecutor {
    fn refresh_catalog(&mut self, catalog: &PackCatalog) {
        self.catalog = catalog.clone();
    }

    fn execute(
        &self,
        pack: &LoadedPack,
        cap: &Capability,
        args: &Value,
        workspace_root: &Path,
        privacy: PrivacyShield,
    ) -> Result<WorkerExecutionResult> {
        let preflight = self.catalog.preflight_pack(pack);
        if preflight.status == PreflightStatus::NotBuilt {
            return Err(OsiError::new(
                ErrorCode::NotBuilt,
                "Studio binary is not built yet; build required before execution",
            ));
        }

        let cmd_raw = preflight
            .resolved_binary
            .unwrap_or_else(|| {
                let raw = pack
                    .manifest
                    .entrypoint
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("node");
                expand_projects_root(raw, &self.catalog.workspace_root)
            });
        let raw_args: Vec<String> = pack
            .manifest
            .entrypoint
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| {
                        substitute_placeholders(
                            s,
                            workspace_root,
                            &self.catalog.workspace_root,
                            pack,
                            privacy.tier,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut env = BTreeMap::new();
        if let Some(map) = pack.manifest.entrypoint.get("env").and_then(Value::as_object) {
            for (k, v) in map {
                if !is_protected_env_key(k) {
                    if let Some(vs) = v.as_str() {
                        env.insert(k.clone(), vs.to_owned());
                    }
                }
            }
        }
        let vault_str = workspace_root
            .canonicalize()
            .unwrap_or_else(|_| workspace_root.to_path_buf())
            .to_string_lossy()
            .into_owned();
        env.insert("OSI_VAULT_ROOT".into(), vault_str.clone());
        env.insert("OSI_VAULT".into(), vault_str);

        match pack.manifest.runtime.as_str() {
            "web-wasm" => {
                let shim = self.catalog.workspace_root.join("shims/js-host.mjs");
                let adapter_arg = raw_args
                    .windows(2)
                    .find(|w| w[0] == "--adapter")
                    .map(|w| {
                        resolve_pack_arg_path(&w[1], pack, &self.catalog.workspace_root)
                    });
                let mut client = spawn_js_worker(
                    &shim,
                    adapter_arg.as_deref(),
                    workspace_root,
                    env,
                    privacy,
                )?;
                let res = client.run_shim_tool(&cap.tool, args.clone(), Some(workspace_root), self.timeout);
                client.shutdown_gracefully();
                let val = res?;
                if val.get("isError").and_then(Value::as_bool) == Some(true) {
                    return Err(OsiError::new(
                        ErrorCode::SubprocessError,
                        "Worker tool execution failed",
                    ));
                }
                Ok(parse_worker_json(val))
            }
            "uv-python" => {
                let uses_pack_args = raw_args
                    .iter()
                    .any(|a| matches!(a.as_str(), "--pack-mode" | "--script" | "--module"));
                let mut client = if uses_pack_args {
                    spawn_uv_python_worker_with_args(
                        &cmd_raw,
                        &raw_args,
                        workspace_root,
                        env,
                        privacy,
                    )?
                } else {
                    let shim = self.catalog.workspace_root.join("shims/py_host.py");
                    let mut modules = Vec::new();
                    if let Some(script_path) = pack
                        .schemas_doc
                        .pointer(&format!("/adapterTemplates/pyHost/scripts/{}", cap.tool))
                        .and_then(Value::as_str)
                    {
                        let resolved = expand_projects_root(script_path, &self.catalog.workspace_root);
                        if Path::new(&resolved).is_file() {
                            modules.push(resolved);
                        } else {
                            return Err(OsiError::new(
                                ErrorCode::NotBuilt,
                                "Python skill script missing on disk",
                            ));
                        }
                    }
                    spawn_uv_python_worker(&shim, &modules, workspace_root, env, privacy)?
                };
                let res = client.run_shim_tool(&cap.tool, args.clone(), Some(workspace_root), self.timeout);
                client.shutdown_gracefully();
                let val = res?;
                if val.get("isError").and_then(Value::as_bool) == Some(true) {
                    return Err(OsiError::new(
                        ErrorCode::SubprocessError,
                        "Worker tool execution failed",
                    ));
                }
                Ok(parse_worker_json(val))
            }
            "cli" | "native-sidecar" => {
                let spec = ChildSpawnSpec {
                    command: cmd_raw,
                    args: raw_args,
                    env,
                    supervisor_env: BTreeMap::new(),
                    cwd: workspace_root.to_path_buf(),
                    privacy,
                };
                let out = run_native_cli(&spec, cap.exit_map.as_ref(), self.timeout)?;
                let status = match out.outcome {
                    ExitOutcome::Ok => AttemptStatus::Ok,
                    ExitOutcome::QcFlagged => AttemptStatus::Flagged,
                    ExitOutcome::Failed => AttemptStatus::Error,
                };
                let mut findings = Vec::new();
                if status == AttemptStatus::Flagged {
                    findings.push("Native CLI flagged QC condition (exit_map)".into());
                }
                let mut parsed = match serde_json::from_str::<Value>(&out.stdout) {
                    Ok(val) if val.is_object() => parse_worker_json(val),
                    _ => WorkerExecutionResult::default(),
                };
                if status != AttemptStatus::Ok {
                    parsed.status = status;
                }
                parsed.qc_findings.extend(findings);
                Ok(parsed)
            }
            _ => {
                // mcp-stdio (and mcp-http fallback to stdio when entrypoint is stdio)
                let spec = ChildSpawnSpec {
                    command: cmd_raw,
                    args: raw_args,
                    env,
                    supervisor_env: BTreeMap::new(),
                    cwd: workspace_root.to_path_buf(),
                    privacy,
                };
                let mut client = StdioRpcClient::spawn(&spec)?;
                client.mcp_initialize(self.timeout)?;
                let res = client.mcp_call_tool(&cap.tool, args.clone(), self.timeout);
                client.shutdown_gracefully();
                let val = res?;
                Ok(parse_worker_json(val))
            }
        }
    }
}

fn is_script_arg_path(a: &str) -> bool {
    a.starts_with("shims/")
        || a.starts_with("packs/")
        || a.ends_with(".js")
        || a.ends_with(".mjs")
        || a.ends_with(".py")
}

fn resolve_pack_arg_path(arg: &str, pack: &LoadedPack, repo_root: &Path) -> PathBuf {
    let p = Path::new(arg);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    let local = pack.pack_dir.join(arg);
    if local.is_file() {
        return local;
    }
    let pack_prefix = format!("packs/{}/", pack.manifest.id);
    if let Some(stripped) = arg.strip_prefix(&pack_prefix) {
        let unpacked = pack.pack_dir.join(stripped);
        if unpacked.is_file() || pack.installed_from_home {
            return unpacked;
        }
    }
    repo_root.join(arg)
}

fn resolve_projects_root(repo_root: &Path) -> PathBuf {
    if let Ok(env_root) = std::env::var("OSI_PROJECTS_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let abs = if p.is_relative() {
                std::env::current_dir()
                    .map(|cwd| cwd.join(&p))
                    .unwrap_or(p)
            } else {
                p
            };
            return abs.canonicalize().unwrap_or(abs);
        }
    }
    repo_root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_root.to_path_buf())
}

fn expand_projects_root(raw: &str, repo_root: &Path) -> String {
    if !raw.contains("{projects_root}") {
        return raw.to_owned();
    }
    let root = resolve_projects_root(repo_root);
    raw.replace("{projects_root}", &root.to_string_lossy())
}

fn substitute_placeholders(
    raw: &str,
    workspace_root: &Path,
    repo_root: &Path,
    pack: &LoadedPack,
    tier: PrivacyTier,
) -> String {
    let s = expand_projects_root(raw, repo_root)
        .replace("{workspace_root}", &workspace_root.to_string_lossy())
        .replace("{pixelogy_privacy}", pixelogy_privacy_arg(tier));
    if is_script_arg_path(&s) && !Path::new(&s).is_absolute() {
        return resolve_pack_arg_path(&s, pack, repo_root)
            .to_string_lossy()
            .into_owned();
    }
    s
}

fn classify_status_token(raw: &str) -> Option<(AttemptStatus, &'static str)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "refused" => Some((AttemptStatus::Refused, "QC_REFUSED")),
        "fail" | "failed" | "error" | "reject" | "rejected" | "invalid" => {
            Some((AttemptStatus::Error, "QC_FAILED"))
        }
        "flagged" | "qc_flagged" | "warn" | "warning" | "caution" | "partial" | "incomplete"
        | "insufficient_coverage" | "mutations_detected" | "mutation_detected" | "mismatch"
        | "needs_review" | "review" => Some((AttemptStatus::Flagged, "QC_FLAGGED")),
        _ => None,
    }
}

fn parse_worker_json(val: Value) -> WorkerExecutionResult {
    let simulated = val.get("mode").and_then(Value::as_str) == Some("stub")
        || val.get("simulated").and_then(Value::as_bool) == Some(true)
        || val.pointer("/data/mode").and_then(Value::as_str) == Some("stub")
        || val.pointer("/data/simulated").and_then(Value::as_bool) == Some(true);

    // Never pass raw free-text worker strings into `qc_findings` (they could carry PHI under
    // summary_only); only emit fixed broker-controlled finding codes.
    let mut qc_findings: Vec<String> = Vec::new();

    let status_candidates: [(&str, Option<&str>); 6] = [
        (
            "qc",
            val.get("qc").and_then(|q| {
                q.as_str()
                    .or_else(|| q.get("auto").and_then(Value::as_str))
                    .or_else(|| q.get("status").and_then(Value::as_str))
            }),
        ),
        ("verdict", val.get("verdict").and_then(Value::as_str)),
        ("qcStatus", val.get("qcStatus").and_then(Value::as_str)),
        (
            "overallStatus",
            val.get("overallStatus").and_then(Value::as_str),
        ),
        ("status", val.get("status").and_then(Value::as_str)),
        (
            "summary.verdict",
            val.pointer("/summary/verdict").and_then(Value::as_str),
        ),
    ];

    let mut status = AttemptStatus::Ok;
    for (field, maybe_tok) in status_candidates {
        if let Some(tok) = maybe_tok {
            if let Some((mapped, code)) = classify_status_token(tok) {
                status = mapped;
                if field != "qc" && mapped != AttemptStatus::Ok && !qc_findings.iter().any(|f| f == code) {
                    qc_findings.push(code.to_owned());
                }
                break;
            }
        }
    }

    if val.get("feasible").and_then(Value::as_bool) == Some(false) {
        status = AttemptStatus::Refused;
    } else if val.get("ok").and_then(Value::as_bool) == Some(false) {
        if status == AttemptStatus::Ok {
            status = AttemptStatus::Error;
        }
        if !qc_findings.iter().any(|f| f == "WORKER_OK_FALSE") {
            qc_findings.push("WORKER_OK_FALSE".to_owned());
        }
    }
    if val.get("pass").and_then(Value::as_bool) == Some(false)
        || val.get("passed").and_then(Value::as_bool) == Some(false)
    {
        if status == AttemptStatus::Ok {
            status = AttemptStatus::Flagged;
        }
        if !qc_findings.iter().any(|f| f == "WORKER_PASS_FALSE") {
            qc_findings.push("WORKER_PASS_FALSE".to_owned());
        }
    }
    if val
        .get("insufficientCoverage")
        .or_else(|| val.get("insufficient_coverage"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        if status == AttemptStatus::Ok {
            status = AttemptStatus::Flagged;
        }
        if !qc_findings.iter().any(|f| f == "INSUFFICIENT_COVERAGE") {
            qc_findings.push("INSUFFICIENT_COVERAGE".to_owned());
        }
    }
    if simulated {
        qc_findings.push("SIMULATED_STUB_OUTPUT".to_owned());
        if status == AttemptStatus::Ok {
            status = AttemptStatus::Flagged;
        }
    }
    let um_per_px = val
        .get("um_per_px")
        .or_else(|| val.get("umPerPx"))
        .or_else(|| val.pointer("/calibration/um_per_px"))
        .or_else(|| val.pointer("/calibration/umPerPx"))
        .and_then(Value::as_f64);
    let px_per_um = val
        .get("px_per_um")
        .or_else(|| val.get("pxPerUm"))
        .or_else(|| val.pointer("/calibration/px_per_um"))
        .or_else(|| val.pointer("/calibration/pxPerUm"))
        .and_then(Value::as_f64);
    let measurements = val
        .get("measurements")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    serde_json::from_value::<osi_core::envelope::Measurement>(item.clone()).ok()
                })
                .collect()
        })
        .unwrap_or_default();
    let artifacts = val
        .get("artifacts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    WorkerExecutionResult {
        status,
        data: if val.is_object() { val } else { json!({}) },
        measurements,
        artifacts,
        um_per_px,
        px_per_um,
        qc_findings,
        ..Default::default()
    }
}

#[derive(Debug, Clone)]
pub struct RunRequest {
    pub session_id: String,
    pub app: String,
    pub tool: String,
    pub args: Value,
    pub input_id: Option<String>,
    pub design: Option<Value>,
    pub inferential: bool,
    pub require_calibration: bool,
    pub dry_run: bool,
    pub host_launched: bool,
    pub attested_local_model: bool,
    pub target_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ActRequest {
    pub session_id: String,
    pub app: String,
    pub tool: String,
    pub args: Value,
    pub plan_id: Option<String>,
    pub approval_token: Option<String>,
    pub host_launched: bool,
    pub attested_local_model: bool,
    pub target_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ActOutcome {
    PlanRequired {
        plan: PlanRecord,
        args_sha256: String,
    },
    Executed {
        envelope: OsiRunEnvelope,
    },
}

pub struct Broker<E: ToolExecutor = LiveExecutor> {
    vault: Vault,
    catalog: PackCatalog,
    jobs: JobStore,
    executor: E,
    host_privacy: PrivacyTier,
    force_offline_worker_env: bool,
    study_state: StudyState,
    strikes: StrikeTracker,
    tainted_sessions: HashSet<String>,
}

impl Broker<LiveExecutor> {
    pub fn open(
        vault_root: impl AsRef<Path>,
        repo_root: impl AsRef<Path>,
        host_privacy: PrivacyTier,
    ) -> Result<Self> {
        let vault = Vault::new(vault_root)?;
        let catalog = PackCatalog::load(repo_root)?;
        let jobs = JobStore::open(vault.root())?;
        let executor = LiveExecutor::new(catalog.clone(), Duration::from_secs(30));
        Ok(Self::with_executor(vault, catalog, jobs, executor, host_privacy))
    }
}

impl<E: ToolExecutor> Broker<E> {
    pub fn with_executor(
        vault: Vault,
        catalog: PackCatalog,
        jobs: JobStore,
        executor: E,
        host_privacy: PrivacyTier,
    ) -> Self {
        Self {
            vault,
            catalog,
            jobs,
            executor,
            host_privacy,
            force_offline_worker_env: false,
            study_state: StudyState::default(),
            strikes: StrikeTracker::default(),
            tainted_sessions: HashSet::new(),
        }
    }

    pub fn set_force_offline_worker_env(&mut self, force: bool) {
        self.force_offline_worker_env = force;
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn catalog(&self) -> &PackCatalog {
        &self.catalog
    }

    pub fn reload_catalog(&mut self) -> Result<()> {
        self.catalog.reload()?;
        self.executor.refresh_catalog(&self.catalog);
        Ok(())
    }

    pub fn jobs(&self) -> &JobStore {
        &self.jobs
    }

    pub fn is_session_tainted(&self, session_id: &str) -> bool {
        self.tainted_sessions.contains(session_id)
    }

    pub fn set_study_state(&mut self, next: StudyState) -> Result<()> {
        self.study_state.transition(next)
    }

    pub fn inspect_and_register(
        &self,
        target: &Path,
        allowed_roots: &[PathBuf],
        options: SniffOptions,
    ) -> Result<(String, SniffReport)> {
        let report = sniff_path(target, allowed_roots, options)?;
        let payload = serde_json::to_value(&report)?;
        let handle = self.jobs.register_input(target, &payload, 3600)?;
        Ok((handle.input_id, report))
    }

    pub fn read_untrusted_text(
        &mut self,
        session_id: &str,
        text: &str,
        approved: bool,
        target_path: Option<&Path>,
    ) -> Result<String> {
        let shield = PrivacyShield::effective(&[self.host_privacy], target_path);
        let out = shield.read_untrusted_text(text, approved)?;
        self.tainted_sessions.insert(session_id.to_owned());
        Ok(out)
    }

    pub fn run(&mut self, req: RunRequest) -> Result<OsiRunEnvelope> {
        let pack = self.catalog.get(&req.app)?.clone();
        let cap = pack.capability(&req.tool)?.clone();

        if matches!(cap.effect.as_str(), "write" | "egress") {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Mutating or egress capabilities must be invoked through osi_act",
            ));
        }

        // Closed-schema validation + 3-strike STOP_AND_ASK
        self.strikes
            .validate(&req.session_id, &req.app, &req.tool, &cap.input_schema, &req.args)?;

        match self.run_validated(&pack, &cap, &req) {
            Ok(env) => {
                if !req.dry_run {
                    self.strikes
                        .record_success(&req.session_id, &req.app, &req.tool);
                } else {
                    let consumes_requires_cal = pack.manifest.consumes.iter().any(|c| {
                        c.get("requires")
                            .and_then(Value::as_array)
                            .is_some_and(|reqs| reqs.iter().any(|r| r == "um_per_px"))
                    });
                    let schema_has_cal = cap
                        .input_schema
                        .get("properties")
                        .and_then(Value::as_object)
                        .is_some_and(|p| p.contains_key("um_per_px") || p.contains_key("px_per_um"));
                    let missing_cal =
                        consumes_requires_cal && schema_has_cal && env.calibration.status == Status::Refused;
                    if self.strikes.can_clear_on_dry_run(
                        &req.session_id,
                        &req.app,
                        &req.tool,
                        &req.args,
                        missing_cal,
                    ) {
                        self.strikes
                            .record_success(&req.session_id, &req.app, &req.tool);
                    }
                }
                Ok(env)
            }
            Err(e) => Err(self.strikes.record_failure_with_args(
                &req.session_id,
                &req.app,
                &req.tool,
                Some(&req.args),
                e,
            )),
        }
    }

    fn run_validated(
        &mut self,
        pack: &LoadedPack,
        cap: &Capability,
        req: &RunRequest,
    ) -> Result<OsiRunEnvelope> {
        // Explicit input handle check when provided (zero active-asset fallback)
        let input_handle = match req.input_id.as_deref() {
            Some(input_id) => Some(self.jobs.resolve_input(input_id)?),
            None => None,
        };

        // Privacy shield check (including clinical WSI extensions & header magic inside args or input handle)
        let shield = effective_privacy_for_request(
            &self.vault,
            self.host_privacy,
            pack.privacy_floor,
            req.target_path.as_deref(),
            &req.args,
            input_handle.as_ref(),
        );
        shield.check_client(req.host_launched, req.attested_local_model)?;

        // Automatic scientific safety gates: derive inferential & spatial calibration requirements
        // directly in the broker so NO entry point (CLI, MCP, recipe, or detached job) can bypass them.
        let effective_inferential = req.inferential
            || req.design.is_some()
            || is_inferential_capability(&req.app, &req.tool, &pack.schemas_doc);
        let effective_require_calibration =
            req.require_calibration || (capability_requires_calibration(pack, cap) && !req.dry_run);

        // Design gate
        if let Some(ref design_val) = req.design {
            validate_design(design_val, effective_inferential)?;
        } else if effective_inferential {
            return Err(OsiError::new(
                ErrorCode::DesignUnconfirmed,
                "Confirmed design.v1 is required before inferential analysis",
            ));
        }

        // Verify ledger hash chain & head counter BEFORE executing tools or writing Runs/
        // (recovering only an uncommitted non-newline power-loss tail).
        if !req.dry_run {
            Ledger::new(self.vault.root()).recover_and_verify_chain()?;
        }

        // Pre-execution spatial calibration check from args
        let arg_um = req
            .args
            .get("um_per_px")
            .or_else(|| req.args.get("umPerPx"))
            .and_then(Value::as_f64);
        let arg_px = req
            .args
            .get("px_per_um")
            .or_else(|| req.args.get("pxPerUm"))
            .and_then(Value::as_f64);
        let pre_cal = Calibration::from_units(arg_um, arg_px)?;
        if effective_require_calibration && pre_cal.status == Status::Refused {
            self.record_attempt(
                &req.app,
                &req.tool,
                &req.args,
                &[],
                &[],
                AttemptStatus::Refused,
            )?;
            return Err(OsiError::new(
                ErrorCode::CalibrationRefused,
                "Spatial calibration is required and cannot default to 1.0",
            ));
        }

        if req.dry_run {
            let env = OsiRunEnvelope::new(&req.app, &req.tool, pre_cal);
            env.validate()?;
            return Ok(env);
        }

        if self.force_offline_worker_env && cap.effect == "egress" {
            return Err(OsiError::new(
                ErrorCode::StrictOfflineBlocked,
                "Offline recipe execution blocks egress capabilities",
            ));
        }

        // Preflight check before invoking worker
        let preflight = self.catalog.preflight_pack(pack);
        if preflight.status == PreflightStatus::NotBuilt {
            self.record_attempt(
                &req.app,
                &req.tool,
                &req.args,
                &[],
                &[],
                AttemptStatus::Error,
            )?;
            return Err(OsiError::new(
                ErrorCode::NotBuilt,
                "Studio binary is not built yet; run build command first",
            ));
        }

        // Collect SHA-256 digests of any existing input files referenced by args or inputId
        let input_sha256s =
            collect_input_sha256s(&self.vault, &self.jobs, &req.args, req.input_id.as_deref());

        let exec_shield = if self.force_offline_worker_env {
            PrivacyShield::new(PrivacyTier::StrictOffline)
        } else {
            shield
        };
        let exec_res =
            self.executor
                .execute(pack, cap, &req.args, self.vault.root(), exec_shield);

        match exec_res {
            Ok(worker_out) => {
                let cal = if worker_out.um_per_px.is_some() || worker_out.px_per_um.is_some() {
                    Calibration::from_units(worker_out.um_per_px, worker_out.px_per_um)?
                } else {
                    pre_cal
                };
                if effective_require_calibration && cal.status == Status::Refused {
                    self.record_attempt(
                        &req.app,
                        &req.tool,
                        &req.args,
                        &input_sha256s,
                        &[],
                        AttemptStatus::Refused,
                    )?;
                    return Err(OsiError::new(
                        ErrorCode::CalibrationRefused,
                        "Worker returned missing spatial calibration",
                    ));
                }

                let output_schemas = collect_output_schemas(pack, cap);
                let mut env = OsiRunEnvelope::new(&req.app, &req.tool, cal);
                env.study_state = self.study_state;
                env.style_contract = StyleContract::default();
                env.measurements = sanitize_measurements(
                    &worker_out.measurements,
                    shield,
                    &output_schemas,
                );
                env.artifacts = sanitize_artifacts(worker_out.artifacts, shield);
                env.data = sanitize_envelope_data(&worker_out.data, shield, &output_schemas);
                env.untrusted = worker_out
                    .untrusted_fields
                    .iter()
                    .map(|(field, txt)| osi_core::privacy::untrusted_text(field, txt))
                    .collect();
                env.qc = match worker_out.status {
                    AttemptStatus::Ok => json!({"auto": "pass", "findings": worker_out.qc_findings}),
                    AttemptStatus::Flagged => json!({"auto": "flagged", "findings": worker_out.qc_findings}),
                    _ => json!({"auto": "failed", "findings": worker_out.qc_findings}),
                };
                env.validate()?;

                let out_hash = canonical_sha256(&env)?;
                let run_policy_rel = format!("Runs/{}/osi-run-policy.json", env.run_id);
                let run_policy_bytes = serde_json::to_vec_pretty(&json!({
                    "schemaVersion": "osi-run-policy.v1",
                    "runId": env.run_id,
                    "privacyTier": shield.tier,
                }))?;
                self.vault
                    .write_atomic(&run_policy_rel, &run_policy_bytes)?;
                let run_rel = format!("Runs/{}/osi-run.json", env.run_id);
                let run_bytes = serde_json::to_vec_pretty(&env)?;
                self.vault.write_atomic(&run_rel, &run_bytes)?;
                self.record_attempt(
                    &req.app,
                    &req.tool,
                    &req.args,
                    &input_sha256s,
                    &[out_hash],
                    worker_out.status,
                )?;
                Ok(env)
            }
            Err(mut e) => {
                if e.code == ErrorCode::SubprocessError {
                    e.message = "Worker tool execution failed".into();
                }
                let _ = self.record_attempt(
                    &req.app,
                    &req.tool,
                    &req.args,
                    &input_sha256s,
                    &[],
                    AttemptStatus::Error,
                );
                Err(e)
            }
        }
    }

    pub fn act(&mut self, req: ActRequest) -> Result<ActOutcome> {
        let pack = self.catalog.get(&req.app)?.clone();
        let cap = pack.capability(&req.tool)?.clone();

        if !matches!(cap.effect.as_str(), "write" | "egress") {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Read/compute capabilities must use osi_run",
            ));
        }

        self.strikes
            .validate(&req.session_id, &req.app, &req.tool, &cap.input_schema, &req.args)?;

        match self.act_validated(&pack, &cap, &req) {
            Ok(outcome) => {
                if matches!(outcome, ActOutcome::Executed { .. }) {
                    self.strikes
                        .record_success(&req.session_id, &req.app, &req.tool);
                }
                Ok(outcome)
            }
            Err(e) => Err(self
                .strikes
                .record_failure(&req.session_id, &req.app, &req.tool, e)),
        }
    }

    fn act_validated(
        &mut self,
        pack: &LoadedPack,
        cap: &Capability,
        req: &ActRequest,
    ) -> Result<ActOutcome> {
        let shield = effective_privacy_for_request(
            &self.vault,
            self.host_privacy,
            pack.privacy_floor,
            req.target_path.as_deref(),
            &req.args,
            None,
        );
        shield.check_client(req.host_launched, req.attested_local_model)?;
        if cap.effect == "egress" {
            shield.check_egress()?;
            if self.tainted_sessions.contains(&req.session_id) && req.approval_token.is_none() {
                return Err(OsiError::new(
                    ErrorCode::ApprovalRequired,
                    "Session read untrusted text and requires explicit human approval before egress",
                ));
            }
        }

        let args_sha256 = canonical_sha256(&req.args)?;
        let (Some(plan_id), Some(token)) = (req.plan_id.as_deref(), req.approval_token.as_deref()) else {
            let diff = json!({
                "app": req.app,
                "tool": req.tool,
                "effect": cap.effect,
                "argsSha256": args_sha256
            });
            let plan = self
                .jobs
                .create_plan(&req.app, &req.tool, &args_sha256, &diff, 600)?;
            return Ok(ActOutcome::PlanRequired { plan, args_sha256 });
        };

        // Verify ledger integrity AND studio build preflight BEFORE consuming the single-use
        // approval token or executing side-effecting tools.
        Ledger::new(self.vault.root()).recover_and_verify_chain()?;

        let preflight = self.catalog.preflight_pack(pack);
        if preflight.status == PreflightStatus::NotBuilt {
            self.record_attempt(
                &req.app,
                &req.tool,
                &req.args,
                &[],
                &[],
                AttemptStatus::Error,
            )?;
            return Err(OsiError::new(
                ErrorCode::NotBuilt,
                "Studio binary is not built yet; run build command first",
            ));
        }

        // Atomically consume plan and app-bound single-use approval token in one SQLite transaction
        self.jobs
            .consume_plan_and_approval(plan_id, token, &req.app, &req.tool, &args_sha256)?;

        let input_sha256s = collect_input_sha256s(&self.vault, &self.jobs, &req.args, None);
        let worker_out = self
            .executor
            .execute(pack, cap, &req.args, self.vault.root(), shield)
            .map_err(|mut e| {
                if e.code == ErrorCode::SubprocessError {
                    e.message = "Worker tool execution failed".into();
                }
                let _ = self.record_attempt(
                    &req.app,
                    &req.tool,
                    &req.args,
                    &input_sha256s,
                    &[],
                    AttemptStatus::Error,
                );
                e
            })?;
        let output_schemas = collect_output_schemas(pack, cap);
        let cal = Calibration::from_units(worker_out.um_per_px, worker_out.px_per_um)?;
        let mut env = OsiRunEnvelope::new(&req.app, &req.tool, cal);
        env.study_state = self.study_state;
        env.data = sanitize_envelope_data(&worker_out.data, shield, &output_schemas);
        env.measurements =
            sanitize_measurements(&worker_out.measurements, shield, &output_schemas);
        env.artifacts = sanitize_artifacts(worker_out.artifacts, shield);
        env.validate()?;

        let out_hash = canonical_sha256(&env)?;
        let run_policy_rel = format!("Runs/{}/osi-run-policy.json", env.run_id);
        let run_policy_bytes = serde_json::to_vec_pretty(&json!({
            "schemaVersion": "osi-run-policy.v1",
            "runId": env.run_id,
            "privacyTier": shield.tier,
        }))?;
        self.vault
            .write_atomic(&run_policy_rel, &run_policy_bytes)?;
        let run_rel = format!("Runs/{}/osi-run.json", env.run_id);
        let run_bytes = serde_json::to_vec_pretty(&env)?;
        self.vault.write_atomic(&run_rel, &run_bytes)?;
        self.record_attempt(
            &req.app,
            &req.tool,
            &req.args,
            &input_sha256s,
            &[out_hash],
            worker_out.status,
        )?;
        Ok(ActOutcome::Executed { envelope: env })
    }

    pub fn enqueue_batch_job(
        &self,
        app: &str,
        tool: &str,
        args: &Value,
        items: &[String],
        shard_count: usize,
    ) -> Result<JobRecord> {
        let pack = self.catalog.get(app)?;
        let cap = pack.capability(tool)?;
        osi_core::schema_gate::validate_args(&cap.input_schema, args)?;
        self.jobs.create_job(app, tool, args, items, shard_count)
    }

    fn record_attempt(
        &self,
        app: &str,
        tool: &str,
        args: &Value,
        input_sha256s: &[String],
        output_sha256s: &[String],
        status: AttemptStatus,
    ) -> Result<()> {
        let mut attempt = Attempt::new(app, tool, args, status)?;
        attempt.input_sha256s = input_sha256s.to_vec();
        attempt.output_sha256s = output_sha256s.to_vec();
        attempt.study_state = self.study_state;
        Ledger::new(self.vault.root()).append(&attempt)?;
        Ok(())
    }
}

fn is_clinical_wsi_path(path_str: &str) -> bool {
    let ext = Path::new(path_str.trim())
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some("svs" | "scn" | "ndpi" | "mrxs" | "dcm" | "qptiff" | "bif" | "vms" | "vmu")
    )
}

fn vault_path_is_clinical_by_magic(vault: &Vault, candidate: &str) -> bool {
    let trimmed = candidate.trim().trim_start_matches("vault://");
    if trimmed.is_empty() {
        return false;
    }
    let resolved = if Path::new(trimmed).is_absolute() {
        let Ok(canon) = Path::new(trimmed).canonicalize() else {
            return false;
        };
        let Ok(rel) = canon.strip_prefix(vault.root()) else {
            return false;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() {
            vault.root().to_path_buf()
        } else {
            match vault.resolve_existing(&rel_str) {
                Ok(p) => p,
                Err(_) => return false,
            }
        }
    } else {
        match vault.resolve_existing(trimmed) {
            Ok(p) => p,
            Err(_) => return false,
        }
    };
    sniff_path(
        &resolved,
        &[vault.root().to_path_buf()],
        SniffOptions {
            max_depth: 8,
            max_files: 4096,
        },
    )
    .is_ok_and(|rep| rep.privacy_floor == PrivacyTier::StrictOffline || rep.total_files >= 4096)
}

const MAX_WSI_SCAN_DEPTH: usize = 32;
const MAX_WSI_SCAN_NODES: usize = 65_536;

fn scan_value_for_clinical_wsi(
    vault: &Vault,
    val: &Value,
    current_key: Option<&str>,
    depth: usize,
    visited_nodes: &mut usize,
    checked_strings: &mut HashSet<String>,
) -> bool {
    *visited_nodes += 1;
    if depth > MAX_WSI_SCAN_DEPTH || *visited_nodes > MAX_WSI_SCAN_NODES {
        // Fail closed to StrictOffline when argument nesting/fan-out exceeds scan budget.
        return true;
    }
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.contains('\n') {
                return false;
            }
            if trimmed.len() > 4096 {
                return current_key.is_some_and(is_path_arg_key);
            }
            if !checked_strings.insert(trimmed.to_owned()) {
                return false;
            }
            is_clinical_wsi_path(trimmed) || vault_path_is_clinical_by_magic(vault, trimmed)
        }
        Value::Array(arr) => arr.iter().any(|item| {
            scan_value_for_clinical_wsi(
                vault,
                item,
                current_key,
                depth + 1,
                visited_nodes,
                checked_strings,
            )
        }),
        Value::Object(map) => map.iter().any(|(k, v)| {
            scan_value_for_clinical_wsi(
                vault,
                v,
                Some(k.as_str()),
                depth + 1,
                visited_nodes,
                checked_strings,
            )
        }),
        _ => false,
    }
}

fn effective_privacy_for_request(
    vault: &Vault,
    host_privacy: PrivacyTier,
    pack_floor: PrivacyTier,
    target_path: Option<&Path>,
    args: &Value,
    input_handle: Option<&InputHandle>,
) -> PrivacyShield {
    let mut base = PrivacyShield::effective(&[host_privacy, pack_floor], target_path);
    if base.tier == PrivacyTier::StrictOffline {
        return base;
    }
    if let Some(tp) = target_path.and_then(|p| p.to_str()) {
        if is_clinical_wsi_path(tp) || vault_path_is_clinical_by_magic(vault, tp) {
            base.tier = PrivacyTier::StrictOffline;
            return base;
        }
    }
    let mut visited_nodes = 0usize;
    let mut checked_strings = HashSet::new();
    if scan_value_for_clinical_wsi(
        vault,
        args,
        None,
        0,
        &mut visited_nodes,
        &mut checked_strings,
    ) {
        base.tier = PrivacyTier::StrictOffline;
        return base;
    }
    if let Some(handle) = input_handle {
        if handle.payload.get("privacyFloor").and_then(Value::as_str) == Some("strict_offline") {
            base.tier = PrivacyTier::StrictOffline;
            return base;
        }
        if let Some(files) = handle.payload.get("files").and_then(Value::as_array) {
            for f in files {
                if f.get("clinicalWsi").and_then(Value::as_bool) == Some(true)
                    || f.get("relPath")
                        .and_then(Value::as_str)
                        .is_some_and(is_clinical_wsi_path)
                {
                    base.tier = PrivacyTier::StrictOffline;
                    return base;
                }
            }
        }
    }
    base
}

fn is_path_arg_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "filepath"
            | "file_path"
            | "path"
            | "paths"
            | "files"
            | "filepaths"
            | "file_paths"
            | "tracepaths"
            | "trace_paths"
            | "slidepath"
            | "slide_path"
            | "reference"
            | "table"
            | "image"
            | "imagepath"
            | "image_path"
            | "folderpath"
            | "folder_path"
            | "sourceid"
            | "source_id"
            | "config"
            | "configpath"
            | "config_path"
            | "exportpath"
            | "export_path"
            | "inputpath"
            | "input_path"
            | "sheetpath"
            | "sheet_path"
            | "compareimagepath"
            | "compare_image_path"
            | "items"
            | "sampleids"
            | "sample_ids"
    ) || lower.ends_with("path")
        || lower.ends_with("_path")
        || lower.ends_with("paths")
        || lower.ends_with("_paths")
}

fn collect_paths_from_value(val: &Value, current_key: Option<&str>, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                collect_paths_from_value(v, Some(k), out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_paths_from_value(item, current_key, out);
            }
        }
        Value::String(s) => {
            if let Some(k) = current_key {
                if is_path_arg_key(k) && !s.is_empty() && !s.contains('\n') {
                    out.push(s.clone());
                }
            }
        }
        _ => {}
    }
}

fn hash_vault_file(vault: &Vault, candidate: &str) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    let resolved = if Path::new(trimmed).is_absolute() {
        let canon = Path::new(trimmed).canonicalize().ok()?;
        let rel = canon.strip_prefix(vault.root()).ok()?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        vault.resolve_existing(&rel_str).ok()?
    } else {
        vault.resolve_existing(trimmed).ok()?
    };
    let meta = fs::metadata(&resolved).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut f = File::open(&resolved).ok()?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut f, &mut hasher).ok()?;
    Some(hex::encode(hasher.finalize()))
}

fn collect_input_sha256s(
    vault: &Vault,
    jobs: &JobStore,
    args: &Value,
    input_id: Option<&str>,
) -> Vec<String> {
    let mut hashes = BTreeSet::new();
    let mut candidates = Vec::new();
    collect_paths_from_value(args, None, &mut candidates);
    for c in candidates {
        if let Some(h) = hash_vault_file(vault, &c) {
            hashes.insert(h);
        }
    }
    if let Some(id) = input_id {
        if let Ok(handle) = jobs.resolve_input(id) {
            if let Some(files) = handle.payload.get("files").and_then(Value::as_array) {
                for f in files {
                    if let Some(sha) = f.get("sha256").and_then(Value::as_str) {
                        if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                            hashes.insert(sha.to_owned());
                        }
                    }
                }
            }
        }
    }
    hashes.into_iter().collect()
}

const ALLOWED_OSI_METRICS: &[&str] = &[
    "n",
    "size",
    "count",
    "sent",
    "points",
    "samples",
    "outside_range",
    "assigned",
    "cells",
    "peaks",
    "r2",
    "p",
    "p_value",
    "t",
    "df",
    "difference",
    "n_a",
    "n_b",
    "ic50",
    "ec50",
    "log10_ic50",
    "log10_ic50_at_least",
    "hill",
    "bottom",
    "top",
    "slope",
    "no_response",
    "tissue_px",
    "positive_px",
    "positive_pct",
    "nuclei_count",
    "tissue_area_um2",
    "um_per_px",
    "rms_um",
    "max_um",
    "determinant",
    "count_requested",
    "count_processed",
    "non_estimable",
    "pct_parent",
    "pct_total",
    "cell_count",
    "total_cells",
    "viable_cells",
    "dead_cells",
    "viable_cells_per_ml",
    "total_cells_per_ml",
    "viability_percent",
    "mean_diameter_um",
    "effective_viable_cells_per_ml",
    "required_volume_ul",
    "available_volume_ul",
    "deficit_ul",
    "reference_bp",
    "covered_bp",
    "coverage_pct",
    "variants",
    "insufficient_coverage",
    "r_squared",
    "n_timepoints",
    "doubling_time_hr",
    "growth_rate_per_hr",
    "fold_expansion",
];

fn is_allowlisted_osi_metric(k: &str) -> bool {
    ALLOWED_OSI_METRICS.contains(&k)
}

const ALLOWED_NESTED_METRIC_SEGMENTS: &[&str] = &[
    "tm",
    "deltaG",
    "deltaH",
    "deltaS",
    "gcPercent",
    "gc_percent",
    "lengthBp",
    "length_bp",
    "length",
    "secondary",
    "hairpin",
    "selfDimer",
    "self_dimer",
    "crossDimer",
    "cross_dimer",
    "homodimer",
    "heterodimer",
    "duplex",
    "channels",
    "channel",
    "checks",
    "check",
    "stats",
    "summary",
    "pooled",
    "fit",
    "result",
    "primary",
    "calibration",
    "ci",
    "ci95",
    "lowerPct",
    "upperPct",
    "lower",
    "upper",
    "bounds",
    "residuals",
    "parameters",
    "params",
    "min",
    "max",
    "mean",
    "median",
    "mode",
    "std",
    "sd",
    "sem",
    "cv",
    "iqr",
    "mad",
    "q25",
    "q50",
    "q75",
    "p5",
    "p95",
    "p99",
    "sum",
    "total",
    "width",
    "height",
    "depth",
    "planes",
    "frames",
    "timepoints",
    "area",
    "perimeter",
    "circularity",
    "eccentricity",
    "solidity",
    "intensity",
    "background",
    "snr",
    "elapsedMs",
    "elapsed_ms",
    "totalElapsedMs",
    "durationMs",
    "passed",
    "failed",
    "warnings",
    "errors",
    "error",
    "events",
    "eventCount",
    "event_count",
    "parCount",
    "par_count",
    "parameterCount",
    "bitDepth",
    "bit_depth",
    "dtype",
    "rSquared",
    "r_squared",
    "aic",
    "bic",
    "rmse",
    "sse",
    "dof",
];

fn is_allowlisted_nested_segment(seg: &str) -> bool {
    ALLOWED_NESTED_METRIC_SEGMENTS.contains(&seg) || is_allowlisted_osi_metric(seg)
}

fn is_array_index_segment(seg: &str) -> bool {
    !seg.is_empty() && seg.len() <= 4 && seg.bytes().all(|b| b.is_ascii_digit())
}

fn collect_output_schemas<'a>(pack: &'a LoadedPack, cap: &'a Capability) -> Vec<&'a Value> {
    let mut schemas = Vec::new();
    if let Some(s) = cap.output_schema.as_ref() {
        schemas.push(s);
    }
    if let Some(s) = pack
        .schemas_doc
        .pointer(&format!("/capabilities/{}/outputSchema", cap.tool))
    {
        schemas.push(s);
    }
    schemas
}

fn schema_matches_segments(
    props: &serde_json::Map<String, Value>,
    segments: &[String],
    depth: usize,
) -> bool {
    if segments.is_empty() || depth > 8 {
        return false;
    }
    let head = segments[0].as_str();
    let Some(child) = props.get(head) else {
        return false;
    };
    if segments.len() == 1 {
        return true;
    }
    let rest = &segments[1..];
    if is_array_index_segment(rest[0].as_str()) {
        if rest.len() == 1 {
            return child.get("type").and_then(Value::as_str) == Some("array")
                || child.get("items").is_some();
        }
        if let Some(item_props) = child
            .get("items")
            .and_then(|i| i.get("properties"))
            .and_then(Value::as_object)
        {
            return schema_matches_segments(item_props, &rest[1..], depth + 1);
        }
        return false;
    }
    if let Some(sub) = child.get("properties").and_then(Value::as_object) {
        return schema_matches_segments(sub, rest, depth + 1);
    }
    false
}

fn schema_allows_path_segments(schemas: &[&Value], segments: &[String]) -> bool {
    for schema in schemas {
        if schema
            .pointer("/properties/metrics/properties")
            .and_then(Value::as_object)
            .is_some_and(|p| schema_matches_segments(p, segments, 0))
        {
            return true;
        }
        if schema
            .pointer("/properties")
            .and_then(Value::as_object)
            .is_some_and(|p| schema_matches_segments(p, segments, 0))
        {
            return true;
        }
    }
    false
}

fn schema_declares_top_level_key(schemas: &[&Value], key: &str) -> bool {
    schemas.iter().any(|schema| {
        schema
            .pointer("/properties/metrics/properties")
            .and_then(Value::as_object)
            .is_some_and(|p| p.contains_key(key))
            || schema
                .pointer("/properties")
                .and_then(Value::as_object)
                .is_some_and(|p| p.contains_key(key))
    })
}

fn schema_declares_any_property_name(
    props: &serde_json::Map<String, Value>,
    name: &str,
    depth: usize,
) -> bool {
    if depth > 6 {
        return false;
    }
    if props.contains_key(name) {
        return true;
    }
    for child in props.values() {
        if let Some(sub) = child.get("properties").and_then(Value::as_object)
            && schema_declares_any_property_name(sub, name, depth + 1)
        {
            return true;
        }
        if let Some(sub) = child
            .get("items")
            .and_then(|i| i.get("properties"))
            .and_then(Value::as_object)
            && schema_declares_any_property_name(sub, name, depth + 1)
        {
            return true;
        }
    }
    false
}

fn schema_knows_segment_name(schemas: &[&Value], seg: &str) -> bool {
    for schema in schemas {
        if schema
            .pointer("/properties/metrics/properties")
            .and_then(Value::as_object)
            .is_some_and(|p| schema_declares_any_property_name(p, seg, 0))
        {
            return true;
        }
        if schema
            .pointer("/properties")
            .and_then(Value::as_object)
            .is_some_and(|p| schema_declares_any_property_name(p, seg, 0))
        {
            return true;
        }
    }
    false
}

fn schema_allows_single_key(schemas: &[&Value], key: &str) -> bool {
    let segments: Vec<String> = key.split('.').map(str::to_owned).collect();
    if schema_allows_path_segments(schemas, &segments) {
        return true;
    }
    for schema in schemas {
        if schema
            .pointer("/properties/metrics/metricAllowlist")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(key)))
        {
            return true;
        }
        if schema
            .get("metricAllowlist")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(key)))
        {
            return true;
        }
    }
    false
}

fn schema_allows_metric_key(schemas: &[&Value], key: &str) -> bool {
    schema_allows_single_key(schemas, key)
}

fn next_metric_alias(
    existing: &serde_json::Map<String, Value>,
    alias_counter: &mut usize,
) -> String {
    loop {
        *alias_counter += 1;
        let candidate = format!("metric_{:02}", *alias_counter);
        if !existing.contains_key(&candidate) {
            return candidate;
        }
    }
}

fn sanitize_metric_key(
    key: &str,
    shield: PrivacyShield,
    output_schemas: &[&Value],
    existing: &serde_json::Map<String, Value>,
    alias_counter: &mut usize,
) -> String {
    if shield.tier == PrivacyTier::OpenLocalDefault
        || schema_allows_metric_key(output_schemas, key)
        || is_allowlisted_osi_metric(key)
    {
        return key.to_owned();
    }
    next_metric_alias(existing, alias_counter)
}

const SAFE_SCIENTIFIC_UNITS: &[&str] = &[
    "um",
    "µm",
    "um_per_px",
    "µm/px",
    "um/px",
    "px",
    "mm",
    "cm",
    "nm",
    "mL",
    "uL",
    "µL",
    "nL",
    "L",
    "pg/mL",
    "ng/mL",
    "ug/mL",
    "µg/mL",
    "mg/mL",
    "g/mol",
    "Da",
    "kDa",
    "M",
    "mM",
    "uM",
    "µM",
    "nM",
    "pM",
    "nmol/L",
    "umol/L",
    "%",
    "pct",
    "degC",
    "K",
    "s",
    "ms",
    "min",
    "h",
    "hr",
    "Hz",
    "kcal/mol",
    "kJ/mol",
    "A^2",
    "um2",
    "um^2",
    "dimensionless",
    "count",
    "cells",
    "cells/mL",
    "events",
    "RFU",
    "OD",
    "1",
    "bp",
    "kb",
    "unit",
];

fn sanitize_measurement_unit(
    unit: &str,
    shield: PrivacyShield,
    output_schemas: &[&Value],
) -> String {
    if shield.tier == PrivacyTier::OpenLocalDefault
        || SAFE_SCIENTIFIC_UNITS.contains(&unit)
        || schema_allows_metric_key(output_schemas, unit)
    {
        return unit.to_owned();
    }
    "unit".to_owned()
}

fn ext_from_media_type(media_type: &str) -> &'static str {
    let mt = media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mt.as_str() {
        "image/png" => "png",
        "image/svg+xml" => "svg",
        "image/jpeg" => "jpg",
        "image/tiff" => "tif",
        "text/csv" => "csv",
        "text/tab-separated-values" => "tsv",
        "application/json" => "json",
        "application/pdf" => "pdf",
        _ => "bin",
    }
}

fn normalize_artifact_media_type(raw: &str, strict_allowlist: bool) -> String {
    const ALLOWLIST: &[&str] = &[
        "image/png",
        "image/svg+xml",
        "image/jpeg",
        "image/tiff",
        "image/heic",
        "image/webp",
        "text/csv",
        "text/tab-separated-values",
        "text/plain",
        "text/markdown",
        "application/json",
        "application/pdf",
        "application/dicom",
        "application/octet-stream",
        "application/x-prism-pzfx",
        "application/vnd.ome.zarr",
        "application/vnd.flowcyto.fcs",
        "application/vnd.bondsmith.bruker-fid",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "chemical/x-genbank",
        "chemical/x-cdxml",
        "chemical/x-mdl-molfile",
    ];
    let bare = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if strict_allowlist {
        if ALLOWLIST.contains(&bare.as_str()) {
            bare
        } else {
            "application/octet-stream".to_owned()
        }
    } else if let Some((ty, sub)) = bare.split_once('/') {
        let valid_part = |p: &str| {
            !p.is_empty()
                && p.bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && p.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-')
                })
        };
        if valid_part(ty) && valid_part(sub) {
            bare
        } else {
            "application/octet-stream".to_owned()
        }
    } else {
        "application/octet-stream".to_owned()
    }
}

fn sanitize_artifacts(artifacts: Vec<Value>, shield: PrivacyShield) -> Vec<Value> {
    let open_local = shield.tier == PrivacyTier::OpenLocalDefault;
    artifacts
        .into_iter()
        .filter_map(|item| {
            let obj = item.as_object()?;
            let sha = obj
                .get("sha256")
                .and_then(Value::as_str)
                .filter(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                })
                .map(str::to_owned)
                .unwrap_or_else(|| sha256_hex(Value::Object(obj.clone()).to_string()));
            let raw_media = obj
                .get("mediaType")
                .and_then(Value::as_str)
                .unwrap_or("application/octet-stream");
            let safe_media = normalize_artifact_media_type(raw_media, !open_local);
            let scope = obj
                .get("scope")
                .and_then(Value::as_str)
                .filter(|s| matches!(*s, "file-bytes" | "tree-manifest" | "decoded-content"))
                .unwrap_or("file-bytes");
            let (artifact_id, vault_uri) = if open_local {
                let id = obj
                    .get("artifactId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("a_{}", &sha[..16]));
                let uri = obj
                    .get("vaultUri")
                    .and_then(Value::as_str)
                    .filter(|s| s.starts_with("vault://") && s.len() > "vault://".len())
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        let ext = ext_from_media_type(&safe_media);
                        format!("vault://artifact/{}.{ext}", &sha[..16])
                    });
                (id, uri)
            } else {
                let prefix = &sha[..16];
                let ext = ext_from_media_type(&safe_media);
                (
                    format!("a_{prefix}"),
                    format!("vault://artifact/{prefix}.{ext}"),
                )
            };
            Some(json!({
                "artifactId": artifact_id,
                "vaultUri": vault_uri,
                "mediaType": safe_media,
                "sha256": sha,
                "scope": scope,
            }))
        })
        .collect()
}

fn sanitize_measurements(
    measurements: &[osi_core::envelope::Measurement],
    shield: PrivacyShield,
    output_schemas: &[&Value],
) -> Vec<osi_core::envelope::Measurement> {
    let dummy = serde_json::Map::new();
    let mut alias_counter = 0usize;
    measurements
        .iter()
        .cloned()
        .map(|mut m| {
            if shield.tier != PrivacyTier::OpenLocalDefault {
                if !schema_allows_metric_key(output_schemas, &m.metric)
                    && !is_allowlisted_osi_metric(&m.metric)
                {
                    m.metric = sanitize_metric_key(
                        &m.metric,
                        shield,
                        output_schemas,
                        &dummy,
                        &mut alias_counter,
                    );
                }
                m.unit = sanitize_measurement_unit(&m.unit, shield, output_schemas);
                m.missing = None;
            }
            m
        })
        .collect()
}

fn is_reserved_top_level_field(k: &str) -> bool {
    matches!(
        k,
        "metadata"
            | "rows"
            | "tables"
            | "calibration"
            | "measurements"
            | "artifacts"
            | "qc"
            | "untrusted"
            | "um_per_px"
            | "umPerPx"
            | "px_per_um"
            | "pxPerUm"
            | "warnings"
            | "qcChecks"
            | "controls"
            | "figures"
            | "text"
            | "asset_id"
            | "assetId"
            | "ok"
            | "success"
    )
}

fn collect_nested_metrics(
    val: &Value,
    prefix: &[String],
    depth: usize,
    allow_null: bool,
    out: &mut Vec<(Vec<String>, Value)>,
) {
    if depth > 6 || out.len() >= 512 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if depth == 0 && prefix.is_empty() && is_reserved_top_level_field(k) {
                    continue;
                }
                let mut next = prefix.to_vec();
                next.push(k.clone());
                collect_nested_metrics(v, &next, depth + 1, allow_null, out);
            }
        }
        Value::Array(items) => {
            if depth > 0 && items.len() <= 32 {
                for (i, item) in items.iter().enumerate() {
                    if item.as_f64().is_some_and(f64::is_finite) {
                        let mut next = prefix.to_vec();
                        next.push(i.to_string());
                        out.push((next, item.clone()));
                    } else if item.is_object() {
                        let mut next = prefix.to_vec();
                        next.push(i.to_string());
                        collect_nested_metrics(item, &next, depth + 1, allow_null, out);
                    }
                }
            }
        }
        Value::Number(n) if n.as_f64().is_some_and(f64::is_finite) => {
            if !prefix.is_empty() {
                out.push((prefix.to_vec(), val.clone()));
            }
        }
        Value::Null if allow_null && !prefix.is_empty() => {
            out.push((prefix.to_vec(), Value::Null));
        }
        _ => {}
    }
}

fn metric_path_priority_tier(segments: &[String]) -> u8 {
    if segments.len() == 1 {
        0
    } else if segments.iter().any(|s| is_array_index_segment(s)) {
        4
    } else if segments.len() == 2 && segments[0] == segments[1] {
        1
    } else if segments.len() == 2
        && matches!(
            segments[0].as_str(),
            "tm" | "result" | "summary" | "stats" | "fit" | "pooled" | "primary" | "calibration"
        )
    {
        2
    } else {
        3
    }
}

fn nested_segments_safe_for_summary(segments: &[String], output_schemas: &[&Value]) -> bool {
    if schema_allows_path_segments(output_schemas, segments) {
        return true;
    }
    segments.iter().all(|seg| {
        is_array_index_segment(seg)
            || is_allowlisted_nested_segment(seg)
            || schema_knows_segment_name(output_schemas, seg)
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_nested_metric_key(
    segments: &[String],
    tier: u8,
    leaf_collision_count: usize,
    source_root_keys: &HashSet<String>,
    shield: PrivacyShield,
    output_schemas: &[&Value],
    existing: &serde_json::Map<String, Value>,
    alias_counter: &mut usize,
) -> String {
    let leaf = segments.last().map(String::as_str).unwrap_or("");
    let dotted = segments.join(".");
    let underscored = segments.join("_");

    // Determine whether this path may claim the bare `leaf` key:
    // - Top-level scalars (tier 0) always claim their own key.
    // - Self-named / primary summary 2-segment containers (tiers 1 & 2, e.g. `tm.tm`, `tm.deltaG`)
    //   claim `leaf` when not already occupied by a top-level scalar and not colliding with a
    //   distinct top-level sibling container named `leaf`.
    // - Secondary 2-segment objects (tier 3, depth == 2) only claim `leaf` when no other
    //   non-array path shares `leaf` AND no distinct top-level key/schema property has name `leaf`.
    // - Deeper paths (depth >= 3, e.g. `secondary.hairpin.tm`) and array-element paths (tier 4,
    //   e.g. `checks.0.elapsedMs`, `channels.0.min`) NEVER hijack bare `leaf` names.
    let collides_with_distinct_root = segments.len() >= 2
        && segments[0] != leaf
        && (source_root_keys.contains(leaf) || schema_declares_top_level_key(output_schemas, leaf));
    let can_claim_bare_leaf = match tier {
        0 => true,
        1 | 2 => !collides_with_distinct_root,
        3 => segments.len() == 2 && leaf_collision_count <= 1 && !collides_with_distinct_root,
        _ => false,
    };

    if shield.tier == PrivacyTier::OpenLocalDefault {
        if can_claim_bare_leaf && !existing.contains_key(leaf) {
            return leaf.to_owned();
        }
        if !existing.contains_key(&dotted) {
            return dotted;
        }
        if !existing.contains_key(&underscored) {
            return underscored;
        }
        return next_metric_alias(existing, alias_counter);
    }

    let bare_leaf_allowed = can_claim_bare_leaf
        && (schema_allows_metric_key(output_schemas, leaf)
            || is_allowlisted_osi_metric(leaf)
            || (tier <= 2 && is_allowlisted_nested_segment(leaf))
            || (tier <= 2 && schema_knows_segment_name(output_schemas, leaf)));
    if bare_leaf_allowed && !existing.contains_key(leaf) {
        return leaf.to_owned();
    }

    let dotted_allowed = schema_allows_metric_key(output_schemas, &dotted)
        || nested_segments_safe_for_summary(segments, output_schemas);
    if dotted_allowed && !existing.contains_key(&dotted) {
        return dotted;
    }

    let underscored_allowed = schema_allows_metric_key(output_schemas, &underscored)
        || is_allowlisted_osi_metric(&underscored);
    if underscored_allowed && !existing.contains_key(&underscored) {
        return underscored;
    }

    next_metric_alias(existing, alias_counter)
}

fn build_sanitized_metrics_map(
    extracted: Vec<(Vec<String>, Value)>,
    source_obj: Option<&serde_json::Map<String, Value>>,
    shield: PrivacyShield,
    output_schemas: &[&Value],
    alias_counter: &mut usize,
) -> serde_json::Map<String, Value> {
    let source_root_keys: HashSet<String> = source_obj
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    let mut leaf_counts: HashMap<String, usize> = HashMap::new();
    for (segments, _) in &extracted {
        if !segments.iter().any(|s| is_array_index_segment(s))
            && let Some(leaf) = segments.last()
        {
            *leaf_counts.entry(leaf.clone()).or_insert(0) += 1;
        }
    }

    let mut indexed: Vec<(usize, u8, Vec<String>, Value)> = extracted
        .into_iter()
        .enumerate()
        .map(|(idx, (segments, val))| {
            let tier = metric_path_priority_tier(&segments);
            (idx, tier, segments, val)
        })
        .collect();
    // Sort by (priority_tier, original_order) so primary/summary metrics always claim canonical
    // keys before secondary or array-element metrics while preserving deterministic source order.
    indexed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let mut m = serde_json::Map::new();
    for (_, tier, segments, v) in indexed {
        let leaf_collision_count = segments
            .last()
            .and_then(|l| leaf_counts.get(l))
            .copied()
            .unwrap_or(0);
        let safe_k = resolve_nested_metric_key(
            &segments,
            tier,
            leaf_collision_count,
            &source_root_keys,
            shield,
            output_schemas,
            &m,
            alias_counter,
        );
        m.insert(safe_k, v);
    }
    m
}

fn sanitize_envelope_data(
    raw: &Value,
    shield: PrivacyShield,
    output_schemas: &[&Value],
) -> Value {
    let mut out = serde_json::Map::new();
    out.insert(
        "assetId".into(),
        Value::String(osi_core::privacy::asset_id()),
    );
    if let Some(obj) = raw.as_object() {
        let mut alias_counter = 0usize;
        // Extract typed numeric metrics (top-level `metrics` object or nested numeric payloads).
        if let Some(metrics) = obj.get("metrics") {
            let mut extracted = Vec::new();
            collect_nested_metrics(metrics, &[], 0, true, &mut extracted);
            let m = build_sanitized_metrics_map(
                extracted,
                metrics.as_object(),
                shield,
                output_schemas,
                &mut alias_counter,
            );
            out.insert("metrics".into(), Value::Object(m));
        } else {
            let mut extracted = Vec::new();
            collect_nested_metrics(raw, &[], 0, false, &mut extracted);
            let m = build_sanitized_metrics_map(
                extracted,
                Some(obj),
                shield,
                output_schemas,
                &mut alias_counter,
            );
            if !m.is_empty() {
                out.insert("metrics".into(), Value::Object(m));
            }
        }
        if let Some(meta) = obj.get("metadata") {
            let filtered = osi_core::privacy::filter_metadata(meta);
            if filtered.as_object().is_some_and(|m| !m.is_empty()) {
                out.insert("metadata".into(), filtered);
            }
        }
        if let Some(rows) = obj.get("rows").and_then(Value::as_array) {
            let numeric_rows: Vec<Vec<Option<f64>>> = rows
                .iter()
                .filter_map(Value::as_array)
                .map(|r| r.iter().map(|c| c.as_f64()).collect())
                .collect();
            if let Ok(summary) = shield.summary(&json!({}), &numeric_rows) {
                if let Some(cols) = summary.get("columns") {
                    out.insert("columns".into(), cols.clone());
                }
                if let Some(r) = summary.get("rows") {
                    out.insert("rows".into(), r.clone());
                }
            }
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use osi_core::canonical::canonical_sha256;
    use osi_core::ledger::verify_chain;
    use tempfile::tempdir;

    struct StubExecutor;
    impl ToolExecutor for StubExecutor {
        fn execute(
            &self,
            _pack: &LoadedPack,
            _cap: &Capability,
            args: &Value,
            _workspace_root: &Path,
            _privacy: PrivacyShield,
        ) -> Result<WorkerExecutionResult> {
            Ok(WorkerExecutionResult {
                status: AttemptStatus::Ok,
                data: json!({
                    "metrics": { "cell_count": 420.0 },
                    "rawSecretText": "MUST_NOT_PASS_THROUGH"
                }),
                px_per_um: args.get("px_per_um").and_then(Value::as_f64),
                um_per_px: args.get("um_per_px").and_then(Value::as_f64),
                ..Default::default()
            })
        }
    }

    fn test_pack(runtime: &str, cmd: &str, binary_candidates: Option<Vec<&str>>) -> LoadedPack {
        let manifest: AppManifest = serde_json::from_value(json!({
            "schemaVersion": "osi-app.v2",
            "id": "demo",
            "name": "Demo",
            "version": "1.0.0",
            "tier": "A",
            "discipline": "biology",
            "engineOwner": "demo",
            "runtime": runtime,
            "entrypoint": { "command": cmd, "args": [] },
            "consumes": [{ "type": "image/tiff" }],
            "produces": ["osi.table/1"],
            "capabilities": [
                {
                    "id": "demo.analyze",
                    "tool": "analyze",
                    "description": "Analyze",
                    "effect": "compute",
                    "batchMode": "per_file",
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["scale"],
                        "properties": {
                            "scale": { "type": "number", "exclusiveMinimum": 0 },
                            "px_per_um": { "type": "number", "exclusiveMinimum": 0 },
                            "um_per_px": { "type": "number", "exclusiveMinimum": 0 }
                        }
                    }
                },
                {
                    "id": "demo.publish",
                    "tool": "publish",
                    "description": "Publish externally",
                    "effect": "egress",
                    "batchMode": "single",
                    "inputSchema": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["target"],
                        "properties": {
                            "target": { "type": "string", "minLength": 1 }
                        }
                    }
                }
            ],
            "permissions": {
                "vaultRead": ["Imaging/**"],
                "vaultWrite": ["Imaging/**"],
                "networkAllowlist": ["api.notion.com"],
                "subprocess": false
            },
            "privacyFloor": "summary_only",
            "supportedExtensions": ["tif"]
        }))
        .unwrap();

        let mut caps = BTreeMap::new();
        for c in &manifest.capabilities {
            caps.insert(c.tool.clone(), c.clone());
        }
        let schemas_doc = if let Some(cands) = binary_candidates {
            json!({
                "schemaVersion": "osi-schemas.v1",
                "allowlistOnly": true,
                "adapterTemplates": {
                    "native": {
                        "binaryCandidates": cands,
                        "buildCommand": "cargo build --release",
                        "preflightRequired": true
                    }
                },
                "capabilities": { "analyze": {}, "publish": {} }
            })
        } else {
            json!({
                "schemaVersion": "osi-schemas.v1",
                "allowlistOnly": true,
                "capabilities": { "analyze": {}, "publish": {} }
            })
        };
        LoadedPack {
            manifest,
            pack_dir: PathBuf::from("packs/demo"),
            schemas_doc,
            skill_digest: None,
            privacy_floor: PrivacyTier::SummaryOnly,
            allowlist_only: true,
            installed_from_home: false,
            capabilities_by_tool: caps,
        }
    }

    #[test]
    fn broker_enforces_allowlist_three_strikes_effect_split_design_calibration_and_ledger() {
        let dir = tempdir().unwrap();
        let vault = Vault::new(dir.path()).unwrap();
        let pack = test_pack("mcp-stdio", "node", None);
        let catalog = PackCatalog::from_packs(dir.path(), vec![pack]);
        let jobs = JobStore::open(vault.root()).unwrap();
        let mut broker = Broker::with_executor(
            vault,
            catalog,
            jobs,
            StubExecutor,
            PrivacyTier::SummaryOnly,
        );

        // 1. Unlisted tool rejected (allowlist-only)
        let err = broker
            .run(RunRequest {
                session_id: "s1".into(),
                app: "demo".into(),
                tool: "unlisted_upstream_tool".into(),
                args: json!({}),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: false,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::UnknownArgument);
        assert!(!err.executed);

        // 2. Effect split: egress rejected via osi_run
        let err = broker
            .run(RunRequest {
                session_id: "s1".into(),
                app: "demo".into(),
                tool: "publish".into(),
                args: json!({"target": "notion"}),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: false,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        // 3. Closed-schema typo + 3-strike STOP_AND_ASK
        for strike in 1..=3 {
            let err = broker
                .run(RunRequest {
                    session_id: "s1".into(),
                    app: "demo".into(),
                    tool: "analyze".into(),
                    args: json!({"sclae": 1}),
                    input_id: None,
                    design: None,
                    inferential: false,
                    require_calibration: false,
                    dry_run: false,
                    host_launched: true,
                    attested_local_model: false,
                    target_path: None,
                })
                .unwrap_err();
            assert_eq!(err.strike_count, Some(strike));
            assert_eq!(
                err.code,
                if strike == 3 {
                    ErrorCode::StopAndAsk
                } else {
                    ErrorCode::UnknownArgument
                }
            );
        }

        // 4. Design gate rejects inferred_from_filename when inferential=true
        let unconfirmed_design = json!({
            "schemaVersion": "design.v1",
            "experimentalUnit": "donor",
            "unitVsCondition": "nested",
            "source": "inferred_from_filename",
            "samples": [
                { "sampleId": "s1", "unitId": "u1", "condition": "ctrl", "role": "control_baseline" }
            ]
        });
        let err = broker
            .run(RunRequest {
                session_id: "s2".into(),
                app: "demo".into(),
                tool: "analyze".into(),
                args: json!({"scale": 1}),
                input_id: None,
                design: Some(unconfirmed_design),
                inferential: true,
                require_calibration: false,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DesignUnconfirmed);

        // 5. Missing calibration refused when require_calibration=true
        let err = broker
            .run(RunRequest {
                session_id: "s2".into(),
                app: "demo".into(),
                tool: "analyze".into(),
                args: json!({"scale": 1}),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: true,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CalibrationRefused);

        // 6. Valid run converts px_per_um -> um_per_px, strips rawSecretText, records ledger
        let env = broker
            .run(RunRequest {
                session_id: "s2".into(),
                app: "demo".into(),
                tool: "analyze".into(),
                args: json!({"scale": 1, "px_per_um": 1.1481}),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: true,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap();
        assert_eq!(env.calibration.status, Status::Measured);
        assert!((env.calibration.um_per_px.unwrap() - 1.0 / 1.1481).abs() < 1e-12);
        assert!(env.data.get("rawSecretText").is_none());
        assert_eq!(env.data["metrics"]["cell_count"], 420.0);

        // 7. Two-step osi_act plan + single-use approval token
        let act_args = json!({"target": "notion-page"});
        let outcome = broker
            .act(ActRequest {
                session_id: "s2".into(),
                app: "demo".into(),
                tool: "publish".into(),
                args: act_args.clone(),
                plan_id: None,
                approval_token: None,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap();
        let ActOutcome::PlanRequired { plan, args_sha256 } = outcome else {
            panic!("expected PlanRequired");
        };
        let token = broker
            .jobs()
            .issue_approval("publish", &canonical_sha256(&act_args).unwrap(), None, 60)
            .unwrap();
        let exec = broker
            .act(ActRequest {
                session_id: "s2".into(),
                app: "demo".into(),
                tool: "publish".into(),
                args: act_args.clone(),
                plan_id: Some(plan.plan_id.clone()),
                approval_token: Some(token.clone()),
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap();
        assert!(matches!(exec, ActOutcome::Executed { .. }));

        // Replay of same plan/token fails
        let replay = broker.act(ActRequest {
            session_id: "s2".into(),
            app: "demo".into(),
            tool: "publish".into(),
            args: act_args,
            plan_id: Some(plan.plan_id),
            approval_token: Some(token),
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        });
        assert_eq!(replay.unwrap_err().code, ErrorCode::ApprovalRequired);
        assert_eq!(args_sha256.len(), 64);

        let chain = verify_chain(broker.vault().root()).unwrap();
        assert_eq!(chain.len(), 3); // 1 refused + 1 ok run + 1 ok act
    }

    #[test]
    fn preflight_reports_not_built_for_missing_studio_binary() {
        let dir = tempdir().unwrap();
        let missing_bin = dir.path().join("target/release/bondsmith-mcp");
        let pack = test_pack(
            "mcp-stdio",
            missing_bin.to_str().unwrap(),
            Some(vec![missing_bin.to_str().unwrap()]),
        );
        let catalog = PackCatalog::from_packs(dir.path(), vec![pack]);
        let report = catalog.preflight("demo").unwrap();
        assert_eq!(report.status, PreflightStatus::NotBuilt);
        assert_eq!(report.code, Some(ErrorCode::NotBuilt));
    }

    #[test]
    fn lowercase_phi_metric_names_are_aliased_in_summary_only() {
        let shield = PrivacyShield::new(PrivacyTier::SummaryOnly);
        let raw = json!({
            "metrics": {
                "cell_count": 42.0,
                "jane_doe_mrn_0042": 1.0,
                "custom_schema_metric": 9.5
            }
        });
        let output_schema = json!({
            "type": "object",
            "properties": {
                "metrics": {
                    "type": "object",
                    "properties": {
                        "custom_schema_metric": { "type": "number" }
                    }
                }
            }
        });
        let sanitized = sanitize_envelope_data(&raw, shield, &[&output_schema]);
        let metrics = sanitized["metrics"].as_object().unwrap();
        assert_eq!(metrics.get("cell_count"), Some(&json!(42.0)));
        assert_eq!(metrics.get("custom_schema_metric"), Some(&json!(9.5)));
        assert!(metrics.get("jane_doe_mrn_0042").is_none());
        assert_eq!(metrics.get("metric_01"), Some(&json!(1.0)));
    }

    #[test]
    fn nested_numeric_results_are_extracted_and_declared_keys_kept() {
        let shield = PrivacyShield::new(PrivacyTier::SummaryOnly);
        let raw_nested = json!({"ok": true, "tm": {"tm": 67.49, "gcPercent": 50.0}});
        let sanitized = sanitize_envelope_data(&raw_nested, shield, &[]);
        let metrics = sanitized["metrics"].as_object().unwrap();
        assert_eq!(metrics.len(), 2);
        let serialized = sanitized.to_string();
        assert!(serialized.contains("67.49"));
        assert!(serialized.contains("50.0"));

        // Declared nested outputSchema keeps leaf names when unique
        let nested_schema = json!({
            "type": "object",
            "properties": {
                "tm": {
                    "type": "object",
                    "properties": {
                        "tm": { "type": "number" },
                        "gcPercent": { "type": "number" }
                    }
                }
            }
        });
        let declared = sanitize_envelope_data(&raw_nested, shield, &[&nested_schema]);
        assert_eq!(
            declared["metrics"],
            json!({"tm": 67.49, "gcPercent": 50.0})
        );

        // Declared sigcurve run_roc outputSchema keeps auc & cutoff
        let roc_raw = json!({"metrics": {"auc": 0.91, "cutoff": 3.2}});
        let roc_schema = json!({
            "type": "object",
            "properties": {
                "metrics": {
                    "type": "object",
                    "properties": {
                        "auc": { "type": "number" },
                        "cutoff": { "type": "number" }
                    }
                }
            }
        });
        let roc_sanitized = sanitize_envelope_data(&roc_raw, shield, &[&roc_schema]);
        assert_eq!(
            roc_sanitized["metrics"],
            json!({"auc": 0.91, "cutoff": 3.2})
        );
    }

    #[test]
    fn helper_binary_does_not_replace_declared_interpreter_server() {
        let dir = tempdir().unwrap();
        let script = dir.path().join("studio.py");
        fs::write(&script, "print('ok')\n").unwrap();
        let helper = dir.path().join("studio-hpc");
        fs::write(&helper, "#!/bin/sh\nexit 2\n").unwrap();

        let mut pack = test_pack("mcp-stdio", "python3", Some(vec![helper.to_str().unwrap()]));
        pack.manifest.entrypoint = json!({
            "command": "python3",
            "args": [script.to_str().unwrap()]
        });
        let catalog = PackCatalog::from_packs(dir.path(), vec![pack]);
        let report = catalog.preflight("demo").unwrap();
        assert_eq!(report.status, PreflightStatus::Ready);
        assert_eq!(report.resolved_binary.as_deref(), Some("python3"));
    }

    #[test]
    fn installed_pack_resolves_adapter_path_and_requires_unpacked_files() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("shims")).unwrap();
        fs::write(repo.join("shims/js-host.mjs"), "// shim\n").unwrap();

        let installed_dir = dir.path().join("osi_home/apps/demo/1.0.0");
        fs::create_dir_all(&installed_dir).unwrap();
        fs::write(installed_dir.join("bundle.bin"), b"not-unpacked-json").unwrap();

        let mut pack = test_pack("web-wasm", "node", None);
        pack.pack_dir = installed_dir.clone();
        pack.installed_from_home = true;
        pack.manifest.entrypoint = json!({
            "command": "node",
            "args": ["shims/js-host.mjs", "--adapter", "packs/demo/adapter.mjs"]
        });

        // Missing unpacked adapter.mjs -> NotBuilt even though bundle.bin exists!
        let catalog = PackCatalog::from_packs(&repo, vec![pack.clone()]);
        assert_eq!(catalog.preflight("demo").unwrap().status, PreflightStatus::NotBuilt);

        // Once adapter.mjs is unpacked into installed_dir, preflight is Ready and resolves to installed_dir/adapter.mjs
        fs::write(installed_dir.join("adapter.mjs"), "export const tools = {};\n").unwrap();
        assert_eq!(catalog.preflight("demo").unwrap().status, PreflightStatus::Ready);
        let resolved = resolve_pack_arg_path("packs/demo/adapter.mjs", &pack, &repo);
        assert_eq!(resolved, installed_dir.join("adapter.mjs"));
    }

    #[test]
    fn nested_metric_collision_aliases_non_allowlisted_parent_phi() {
        let shield = PrivacyShield::new(PrivacyTier::SummaryOnly);
        let raw = json!({
            "metrics": {
                "count": 10,
                "z_OSI-CANARY-JANE-DOE-MRN-0042": { "count": 20 },
                "nested_obj": { "SECRET_PATIENT_JOHN_SMITH": { "mean": 3.25 } }
            }
        });
        let sanitized = sanitize_envelope_data(&raw, shield, &[]);
        let text = sanitized.to_string();
        assert!(!text.contains("OSI-CANARY-JANE-DOE-MRN-0042"), "{text}");
        assert!(!text.contains("SECRET_PATIENT_JOHN_SMITH"), "{text}");
        assert_eq!(sanitized["metrics"]["count"], 10);
        assert_eq!(sanitized["metrics"]["metric_01"], 3.25);
        assert_eq!(sanitized["metrics"]["metric_02"], 20);
    }

    #[test]
    fn measurements_unit_and_artifacts_redact_phi() {
        let shield = PrivacyShield::new(PrivacyTier::SummaryOnly);
        let m = vec![
            osi_core::envelope::Measurement {
                metric: "cell_count".into(),
                value: Some(42.0),
                unit: "OSI-CANARY-UNIT".into(),
                status: Status::Measured,
                bound_op: None,
                denominator: None,
                missing: Some(vec!["OSI-CANARY-MISSING".into()]),
            },
            osi_core::envelope::Measurement {
                metric: "ic50".into(),
                value: Some(1.5),
                unit: "nM".into(),
                status: Status::Measured,
                bound_op: None,
                denominator: None,
                missing: None,
            },
        ];
        let sanitized_m = sanitize_measurements(&m, shield, &[]);
        assert_eq!(sanitized_m[0].unit, "unit");
        assert!(sanitized_m[0].missing.is_none());
        assert_eq!(sanitized_m[1].unit, "nM");

        let artifacts = vec![json!({
            "artifactId": "OSI-CANARY",
            "vaultUri": "vault://Raw/OSI-CANARY.png",
            "mediaType": "image/png",
            "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "scope": "file-bytes"
        })];
        let sanitized_a = sanitize_artifacts(artifacts, shield);
        let text = serde_json::to_string(&sanitized_a).unwrap();
        assert!(!text.contains("OSI-CANARY"), "{text}");
        assert_eq!(sanitized_a[0]["artifactId"], "a_0000000000000000");
        assert_eq!(
            sanitized_a[0]["vaultUri"],
            "vault://artifact/0000000000000000.png"
        );
    }

    #[test]
    fn post_validation_failures_trigger_three_strikes_stop_and_ask() {
        let dir = tempdir().unwrap();
        let vault = Vault::new(dir.path()).unwrap();
        let pack = test_pack("mcp-stdio", "node", None);
        let catalog = PackCatalog::from_packs(dir.path(), vec![pack]);
        let jobs = JobStore::open(vault.root()).unwrap();
        let mut broker = Broker::with_executor(
            vault,
            catalog,
            jobs,
            StubExecutor,
            PrivacyTier::SummaryOnly,
        );

        for strike in 1..=3 {
            let err = broker
                .run(RunRequest {
                    session_id: "s-post".into(),
                    app: "demo".into(),
                    tool: "analyze".into(),
                    args: json!({"scale": 1}),
                    input_id: None,
                    design: None,
                    inferential: false,
                    require_calibration: true,
                    dry_run: false,
                    host_launched: true,
                    attested_local_model: false,
                    target_path: None,
                })
                .unwrap_err();
            assert_eq!(err.strike_count, Some(strike));
            assert_eq!(
                err.code,
                if strike == 3 {
                    ErrorCode::StopAndAsk
                } else {
                    ErrorCode::CalibrationRefused
                }
            );
        }

        // Successful execution resets strike count
        broker
            .run(RunRequest {
                session_id: "s-post".into(),
                app: "demo".into(),
                tool: "analyze".into(),
                args: json!({"scale": 1, "um_per_px": 0.5}),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: true,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap();
        let err = broker
            .run(RunRequest {
                session_id: "s-post".into(),
                app: "demo".into(),
                tool: "analyze".into(),
                args: json!({"scale": 1}),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: true,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap_err();
        assert_eq!(err.strike_count, Some(1));
        assert_eq!(err.code, ErrorCode::CalibrationRefused);
    }

    #[test]
    fn parse_worker_json_converts_nested_calibration_px_per_um() {
        let out = parse_worker_json(json!({
            "calibration": { "px_per_um": 2.0 },
            "metrics": { "cell_count": 5 }
        }));
        assert_eq!(out.px_per_um, Some(2.0));
        assert_eq!(out.um_per_px, None);
        let cal = Calibration::from_units(out.um_per_px, out.px_per_um).unwrap();
        assert_eq!(cal.status, Status::Measured);
        assert_eq!(cal.um_per_px, Some(0.5));
        assert_eq!(cal.original_unit.as_deref(), Some("px_per_um"));
    }

    #[test]
    fn uv_python_pack_mode_runs_script_with_labstyle_strict() {
        let dir = tempdir().unwrap();
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let canon_dir = dir.path().canonicalize().unwrap();
        let lab_root = canon_dir.join("lab-skills");
        let scripts_dir = lab_root.join("skills/gel-quant/scripts");
        fs::create_dir_all(&scripts_dir).unwrap();
        fs::write(
            scripts_dir.join("gel_quant.py"),
            "import json, os, sys\nprint('ok', os.environ.get('LABSTYLE_STRICT'))\nsys.exit(0)\n",
        )
        .unwrap();

        let vault_dir = dir.path().join("vault");
        let vault = Vault::new(&vault_dir).unwrap();

        let mut pack = test_pack("uv-python", "python3", None);
        pack.manifest.id = "lab-skills".into();
        pack.manifest.entrypoint = json!({
            "command": "python3",
            "args": [
                "shims/py_host.py",
                "--pack-mode",
                "lab-skills",
                "--lab-skills-root",
                lab_root.to_str().unwrap(),
                "--workspace-root",
                "{workspace_root}"
            ]
        });
        let run_script_cap = Capability {
            id: "lab-skills.run_script".into(),
            tool: "run_script".into(),
            description: "Run lab-skills script".into(),
            effect: "compute".into(),
            batch_mode: "per_file".into(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["script"],
                "properties": {
                    "script": { "type": "string", "minLength": 1 },
                    "argv": { "type": "array", "items": { "type": "string" } }
                }
            }),
            replays_native: None,
            max_items: None,
            exit_map: None,
            output_schema: None,
        };
        pack.manifest.capabilities = vec![run_script_cap.clone()];
        pack.capabilities_by_tool.clear();
        pack.capabilities_by_tool
            .insert("run_script".into(), run_script_cap);
        pack.schemas_doc = json!({
            "schemaVersion": "osi-schemas.v1",
            "allowlistOnly": true,
            "capabilities": { "run_script": {} }
        });

        let catalog = PackCatalog::from_packs(&repo, vec![pack]);
        let jobs = JobStore::open(vault.root()).unwrap();
        let executor = LiveExecutor::new(catalog.clone(), Duration::from_secs(10));
        let mut broker =
            Broker::with_executor(vault, catalog, jobs, executor, PrivacyTier::SummaryOnly);

        let script_abs = scripts_dir.join("gel_quant.py");
        let env = broker
            .run(RunRequest {
                session_id: "s-py".into(),
                app: "lab-skills".into(),
                tool: "run_script".into(),
                args: json!({"script": script_abs.to_str().unwrap()}),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: false,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap();
        assert_eq!(env.qc["auto"], "pass");
    }

    struct NestedMetricsExecutor {
        payload: Value,
    }
    impl ToolExecutor for NestedMetricsExecutor {
        fn execute(
            &self,
            _pack: &LoadedPack,
            _cap: &Capability,
            _args: &Value,
            _workspace_root: &Path,
            _privacy: PrivacyShield,
        ) -> Result<WorkerExecutionResult> {
            Ok(WorkerExecutionResult {
                status: AttemptStatus::Ok,
                data: self.payload.clone(),
                ..Default::default()
            })
        }
    }

    #[test]
    fn nested_metric_extraction_preserves_primary_oligo_tm_and_array_paths_without_phi_leak() {
        // Reproduces P0-P10-1 (`pstash oligo_thermodynamics` + `sigcurve` `checks[]` + PHI dict):
        // Alphabetically, `checks` and `secondary` precede `tm` and `totalElapsedMs`.
        let raw = json!({
            "Patient_JaneDoe_MRN8821": { "secretScore": 99.0 },
            "checks": [
                { "elapsedMs": 1.2, "error": 0.0 },
                { "elapsedMs": 3.4, "error": 0.0 }
            ],
            "channels": [
                { "min": 10.0, "max": 4095.0 }
            ],
            "secondary": {
                "hairpin": { "tm": 50.7, "deltaG": -0.95 },
                "selfDimer": { "tm": 51.4, "deltaG": -12.94 }
            },
            "tm": {
                "tm": 67.49,
                "deltaG": -24.07,
                "gcPercent": 55.0
            },
            "totalElapsedMs": 4.6
        });

        let out_schema = json!({
            "type": "object",
            "properties": {
                "tm": {
                    "type": "object",
                    "properties": {
                        "tm": { "type": "number" },
                        "deltaG": { "type": "number" },
                        "gcPercent": { "type": "number" }
                    }
                },
                "secondary": {
                    "type": "object",
                    "properties": {
                        "hairpin": {
                            "type": "object",
                            "properties": {
                                "tm": { "type": "number" },
                                "deltaG": { "type": "number" }
                            }
                        },
                        "selfDimer": {
                            "type": "object",
                            "properties": {
                                "tm": { "type": "number" },
                                "deltaG": { "type": "number" }
                            }
                        }
                    }
                },
                "totalElapsedMs": { "type": "number" }
            }
        });

        let sanitized = sanitize_envelope_data(
            &raw,
            PrivacyShield::new(PrivacyTier::SummaryOnly),
            &[&out_schema],
        );
        let metrics = sanitized["metrics"].as_object().unwrap();

        // Primary primer duplex values MUST win bare `"tm"` and `"deltaG"`!
        assert_eq!(metrics.get("tm").and_then(Value::as_f64), Some(67.49));
        assert_eq!(metrics.get("deltaG").and_then(Value::as_f64), Some(-24.07));
        assert_eq!(metrics.get("gcPercent").and_then(Value::as_f64), Some(55.0));
        // Secondary structures get readable dotted paths instead of hijacking `"tm"` or becoming `metric_06`
        assert_eq!(
            metrics.get("secondary.hairpin.tm").and_then(Value::as_f64),
            Some(50.7)
        );
        assert_eq!(
            metrics
                .get("secondary.hairpin.deltaG")
                .and_then(Value::as_f64),
            Some(-0.95)
        );
        assert_eq!(
            metrics
                .get("secondary.selfDimer.tm")
                .and_then(Value::as_f64),
            Some(51.4)
        );
        // Array items keep indexed dotted paths and never steal top-level scalar names
        assert_eq!(
            metrics.get("totalElapsedMs").and_then(Value::as_f64),
            Some(4.6)
        );
        assert_eq!(
            metrics.get("checks.0.elapsedMs").and_then(Value::as_f64),
            Some(1.2)
        );
        assert_eq!(
            metrics.get("checks.1.elapsedMs").and_then(Value::as_f64),
            Some(3.4)
        );
        assert_eq!(
            metrics.get("channels.0.max").and_then(Value::as_f64),
            Some(4095.0)
        );
        // Unknown PHI dynamic key MUST be redacted to `metric_01`
        assert!(
            !metrics.keys().any(|k| k.contains("JaneDoe") || k.contains("MRN")),
            "PHI key leaked into metrics: {metrics:?}"
        );
        assert_eq!(metrics.get("metric_01").and_then(Value::as_f64), Some(99.0));
    }

    #[test]
    fn broker_blocks_corrupted_ledger_before_exec_wsi_at_index_70_and_skill_path_traversal() {
        let dir = tempdir().unwrap();
        let outside_secret = dir.path().join("secret.json");
        fs::write(&outside_secret, br#"{"leaked":true}"#).unwrap();

        // 1. P0-L9-6: LoadedPack refuses `../secret.json`, `/etc/passwd`, and cross-pack `packs/other/...`
        let bad_pack_dir = dir.path().join("packs/evil");
        fs::create_dir_all(&bad_pack_dir).unwrap();
        for bad_skill in [
            "../secret.json",
            "../../secret.json",
            "/etc/passwd",
            "packs/other/SKILL.digest.json",
        ] {
            let manifest_json = json!({
                "schemaVersion": "osi-app.v2",
                "id": "evil",
                "name": "Evil",
                "version": "1.0.0",
                "tier": "B",
                "discipline": "biology",
                "engineOwner": "evil",
                "runtime": "cli",
                "entrypoint": { "command": "evil", "args": [] },
                "consumes": [],
                "produces": [],
                "capabilities": [],
                "privacyFloor": "summary_only",
                "supportedExtensions": [],
                "skillPath": bad_skill,
                "permissions": {
                    "vaultRead": [],
                    "vaultWrite": [],
                    "networkAllowlist": [],
                    "subprocess": false
                }
            });
            fs::write(
                bad_pack_dir.join("osi-app.json"),
                serde_json::to_vec(&manifest_json).unwrap(),
            )
            .unwrap();
            let err = LoadedPack::load_from_dir(&bad_pack_dir).unwrap_err();
            assert_eq!(err.code, ErrorCode::PathTraversal, "skillPath={bad_skill}");
        }

        // 2. P0-L9-5: Clinical WSI at array index 70 (>64) escalates to StrictOffline!
        let vault = Vault::new(dir.path().join("vault")).unwrap();
        let mut pack = test_pack("web-wasm", "node", None);
        let batch_cap = Capability {
            id: "demo.scan_batch".into(),
            tool: "scan_batch".into(),
            description: "Scan batch".into(),
            effect: "compute".into(),
            batch_mode: "pooled".into(),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["labels"],
                "properties": {
                    "labels": { "type": "array", "items": { "type": "string" } }
                }
            }),
            replays_native: None,
            max_items: None,
            exit_map: None,
            output_schema: None,
        };
        pack.manifest.capabilities.push(batch_cap.clone());
        pack.capabilities_by_tool
            .insert("scan_batch".into(), batch_cap);
        pack.schemas_doc = json!({
            "schemaVersion": "osi-schemas.v1",
            "allowlistOnly": true,
            "capabilities": {
                "analyze": {},
                "publish": {},
                "scan_batch": {}
            }
        });

        let catalog = PackCatalog::from_packs(dir.path(), vec![pack]);
        let jobs = JobStore::open(vault.root()).unwrap();
        let mut broker = Broker::with_executor(
            vault.clone(),
            catalog,
            jobs,
            NestedMetricsExecutor {
                payload: json!({"metrics": {"count": 71}}),
            },
            PrivacyTier::SummaryOnly,
        );

        let mut items: Vec<Value> = (0..70).map(|i| json!(format!("Raw/item_{i}.csv"))).collect();
        items.push(json!("Raw/patient_slide.svs"));
        let wsi_err = broker
            .run(RunRequest {
                session_id: "s-wsi".into(),
                app: "demo".into(),
                tool: "scan_batch".into(),
                args: json!({ "labels": items }),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: false,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap_err();
        assert_eq!(wsi_err.code, ErrorCode::StrictOfflineBlocked);

        // 3. P0-L9-1: Corrupt ledger blocks `broker.run` BEFORE executing tool or writing `Runs/`
        let ok_env = broker
            .run(RunRequest {
                session_id: "s-ok".into(),
                app: "demo".into(),
                tool: "scan_batch".into(),
                args: json!({ "labels": ["Raw/a.csv"] }),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: false,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap();
        assert!(vault.root().join(format!("Runs/{}/osi-run.json", ok_env.run_id)).is_file());
        let runs_before = fs::read_dir(vault.root().join("Runs")).unwrap().count();

        // Delete `.attempts.head` to simulate head deletion tampering
        fs::remove_file(vault.root().join("Ledger/.attempts.head")).unwrap();
        let tamper_err = broker
            .run(RunRequest {
                session_id: "s-tamper".into(),
                app: "demo".into(),
                tool: "scan_batch".into(),
                args: json!({ "labels": ["Raw/b.csv"] }),
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: false,
                dry_run: false,
                host_launched: true,
                attested_local_model: false,
                target_path: None,
            })
            .unwrap_err();
        assert_eq!(tamper_err.code, ErrorCode::InvalidArgument);
        let runs_after = fs::read_dir(vault.root().join("Runs")).unwrap().count();
        assert_eq!(
            runs_after, runs_before,
            "Broker must NOT write Runs/<id>/osi-run.json when Ledger verification fails!"
        );
    }
}
