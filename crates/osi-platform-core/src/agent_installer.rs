//! Unified atomic (`0600`) agent installer behind `openscienceinfra connect` and the Hub.

use osi_core::canonical::uuid_v7;
use osi_core::privacy::PrivacyTier;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use time::macros::format_description;
use toml_edit::{Array as TomlArray, DocumentMut, Item, Table, value as toml_value};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// `tools/list` of the 8 Meta-MCP tools is a few KiB; a longer line is not a usable server.
const MAX_HANDSHAKE_LINE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum AI client config file size read during `connect`/`doctor` (4 MiB).
const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
const OSI_OWNED_ENV_KEYS: [&str; 5] = [
    "OSI_VAULT_ROOT",
    "OSI_PRIVACY_TIER",
    "OSI_PINNED_APPS",
    "OSI_HOME",
    "OSI_REPO_ROOT",
];

const REQUIRED_META_TOOLS: [&str; 8] = [
    "osi_inspect",
    "osi_find",
    "osi_run",
    "osi_act",
    "osi_job",
    "osi_vault",
    "osi_open_gui",
    "osi_install",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentTarget {
    ClaudeDesktop,
    ClaudeCode,
    Chatgpt,
    Codex,
    Cursor,
    Vscode,
    Antigravity,
    GeminiCli,
    T3Code,
}

impl AgentTarget {
    pub fn all() -> [AgentTarget; 9] {
        [
            AgentTarget::ClaudeDesktop,
            AgentTarget::ClaudeCode,
            AgentTarget::Chatgpt,
            AgentTarget::Codex,
            AgentTarget::Cursor,
            AgentTarget::Vscode,
            AgentTarget::Antigravity,
            AgentTarget::GeminiCli,
            AgentTarget::T3Code,
        ]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AgentTarget::ClaudeDesktop => "claude-desktop",
            AgentTarget::ClaudeCode => "claude-code",
            AgentTarget::Chatgpt => "chatgpt",
            AgentTarget::Codex => "codex",
            AgentTarget::Cursor => "cursor",
            AgentTarget::Vscode => "vscode",
            AgentTarget::Antigravity => "antigravity",
            AgentTarget::GeminiCli => "gemini-cli",
            AgentTarget::T3Code => "t3-code",
        }
    }

    pub fn parse(raw: &str) -> Result<Vec<AgentTarget>> {
        let norm = raw.trim().to_ascii_lowercase();
        if norm == "all" {
            return Ok(Self::all().to_vec());
        }
        let one = match norm.as_str() {
            "claude-desktop" => AgentTarget::ClaudeDesktop,
            "claude-code" => AgentTarget::ClaudeCode,
            "chatgpt" => AgentTarget::Chatgpt,
            "codex" => AgentTarget::Codex,
            "cursor" => AgentTarget::Cursor,
            "vscode" => AgentTarget::Vscode,
            "antigravity" => AgentTarget::Antigravity,
            "gemini-cli" => AgentTarget::GeminiCli,
            "t3-code" | "t3code" => AgentTarget::T3Code,
            _ => {
                return Err(OsiError::new(
                    ErrorCode::InvalidArgument,
                    "Unknown connect target; expected all, claude-desktop, claude-code, chatgpt, codex, cursor, vscode, antigravity, gemini-cli, or t3-code",
                ));
            }
        };
        Ok(vec![one])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClientBackupStatus {
    pub path: String,
    pub is_symlink: bool,
    pub permissions_octal: Option<String>,
    pub permissions_secure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientStatus {
    pub target: String,
    pub config_path: String,
    pub exists: bool,
    pub is_symlink: bool,
    pub symlink_in_ancestors: bool,
    pub configured: bool,
    pub permissions_octal: Option<String>,
    pub permissions_secure: bool,
    pub backups: Vec<ClientBackupStatus>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetInstallOutcome {
    pub target: String,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub mcpb_manifest_path: Option<PathBuf>,
    pub written: bool,
    pub permissions_octal: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeProof {
    pub executed: bool,
    pub verified: bool,
    pub command: String,
    pub tools_count: usize,
    pub tool_names: Vec<String>,
    pub stray_stdout_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectReport {
    pub ok: bool,
    pub dry_run: bool,
    pub targets: Vec<TargetInstallOutcome>,
    pub handshake: HandshakeProof,
}

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub targets: Vec<AgentTarget>,
    pub dry_run: bool,
    pub command: String,
    pub vault_root: PathBuf,
    pub privacy: PrivacyTier,
    pub pinned_slugs: Vec<String>,
    pub repo_root: PathBuf,
    pub include_repo_arg: bool,
    pub osi_home_override: Option<PathBuf>,
    pub mcpb_out: Option<PathBuf>,
    pub home_override: Option<PathBuf>,
    pub claude_config_dir_override: Option<PathBuf>,
    pub codex_home_override: Option<PathBuf>,
    pub gemini_cli_home_override: Option<PathBuf>,
    pub t3_home_override: Option<PathBuf>,
    pub target_path_overrides: BTreeMap<String, PathBuf>,
}

impl ConnectOptions {
    pub fn for_targets(targets: Vec<AgentTarget>, vault_root: PathBuf, repo_root: PathBuf) -> Self {
        let cmd = std::env::current_exe()
            .ok()
            .filter(|p| p.file_name().and_then(|s| s.to_str()) == Some("openscienceinfra"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "openscienceinfra".to_owned());
        Self {
            targets,
            dry_run: false,
            command: cmd,
            vault_root,
            privacy: PrivacyTier::SummaryOnly,
            pinned_slugs: parse_pinned_slugs(None),
            repo_root,
            include_repo_arg: false,
            osi_home_override: None,
            mcpb_out: None,
            home_override: None,
            claude_config_dir_override: None,
            codex_home_override: None,
            gemini_cli_home_override: None,
            t3_home_override: None,
            target_path_overrides: BTreeMap::new(),
        }
    }

    /// Config directory named by an environment variable. An explicit home stands for a complete
    /// sandbox, so there the variables of the real user are ignored.
    fn env_dir(&self, key: &str) -> Option<PathBuf> {
        if self.home_override.is_some() {
            return None;
        }
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    fn resolve_home(&self) -> Result<PathBuf> {
        if let Some(ref h) = self.home_override {
            return Ok(h.clone());
        }
        let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| OsiError::invalid("Home directory unavailable for connect"))
    }

    pub fn resolve_config_path(&self, target: AgentTarget) -> Result<PathBuf> {
        if let Some(p) = self.target_path_overrides.get(target.as_str()) {
            return Ok(p.clone());
        }
        let home = self.resolve_home()?;
        let path = match target {
            AgentTarget::ClaudeDesktop => {
                if cfg!(target_os = "macos") {
                    home.join("Library/Application Support/Claude/claude_desktop_config.json")
                } else if cfg!(windows) {
                    let appdata = self
                        .env_dir("APPDATA")
                        .unwrap_or_else(|| home.join("AppData/Roaming"));
                    appdata.join("Claude/claude_desktop_config.json")
                } else {
                    let xdg = self
                        .env_dir("XDG_CONFIG_HOME")
                        .unwrap_or_else(|| home.join(".config"));
                    xdg.join("Claude/claude_desktop_config.json")
                }
            }
            AgentTarget::ClaudeCode => {
                let claude_dir = self
                    .claude_config_dir_override
                    .clone()
                    .or_else(|| self.env_dir("CLAUDE_CONFIG_DIR"));
                match claude_dir {
                    Some(dir) => dir.join(".claude.json"),
                    None => home.join(".claude.json"),
                }
            }
            AgentTarget::Chatgpt => {
                if cfg!(target_os = "macos") {
                    home.join("Library/Application Support/ChatGPT/mcp.json")
                } else if cfg!(windows) {
                    let appdata = self
                        .env_dir("APPDATA")
                        .unwrap_or_else(|| home.join("AppData/Roaming"));
                    appdata.join("ChatGPT/mcp.json")
                } else {
                    let xdg = self
                        .env_dir("XDG_CONFIG_HOME")
                        .unwrap_or_else(|| home.join(".config"));
                    xdg.join("ChatGPT/mcp.json")
                }
            }
            AgentTarget::Codex => {
                let codex_home = self
                    .codex_home_override
                    .clone()
                    .or_else(|| self.env_dir("CODEX_HOME"))
                    .unwrap_or_else(|| home.join(".codex"));
                codex_home.join("config.toml")
            }
            AgentTarget::Cursor => home.join(".cursor/mcp.json"),
            AgentTarget::Vscode => {
                if cfg!(target_os = "macos") {
                    home.join("Library/Application Support/Code/User/mcp.json")
                } else if cfg!(windows) {
                    let appdata = self
                        .env_dir("APPDATA")
                        .unwrap_or_else(|| home.join("AppData/Roaming"));
                    appdata.join("Code/User/mcp.json")
                } else {
                    let xdg = self
                        .env_dir("XDG_CONFIG_HOME")
                        .unwrap_or_else(|| home.join(".config"));
                    xdg.join("Code/User/mcp.json")
                }
            }
            AgentTarget::Antigravity => home.join(".gemini/antigravity/mcp_config.json"),
            AgentTarget::GeminiCli => {
                let gemini_home = self
                    .gemini_cli_home_override
                    .clone()
                    .or_else(|| self.env_dir("GEMINI_CLI_HOME"))
                    .unwrap_or(home);
                gemini_home.join(".gemini/settings.json")
            }
            AgentTarget::T3Code => {
                let t3_home = self
                    .t3_home_override
                    .clone()
                    .or_else(|| self.env_dir("T3_HOME"))
                    .unwrap_or_else(|| home.join(".t3"));
                t3_home.join("userdata/settings.json")
            }
        };
        Ok(path)
    }

    fn build_mcp_args(&self) -> Vec<String> {
        let mut args = vec![
            "mcp".to_owned(),
            "--stdio".to_owned(),
            "--vault".to_owned(),
            self.vault_root.to_string_lossy().into_owned(),
            "--privacy".to_owned(),
            privacy_str(self.privacy).to_owned(),
        ];
        if self.include_repo_arg {
            args.push("--repo".to_owned());
            args.push(self.repo_root.to_string_lossy().into_owned());
        }
        if let Some(ref home) = self.osi_home_override {
            args.push("--osi-home".to_owned());
            args.push(home.to_string_lossy().into_owned());
        }
        if !self.pinned_slugs.is_empty() {
            args.push("--pin".to_owned());
            args.push(self.pinned_slugs.join(","));
        }
        args
    }

    fn default_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert(
            "OSI_VAULT_ROOT".into(),
            self.vault_root.to_string_lossy().into_owned(),
        );
        env.insert(
            "OSI_PRIVACY_TIER".into(),
            privacy_str(self.privacy).to_owned(),
        );
        if self.include_repo_arg {
            env.insert(
                "OSI_REPO_ROOT".into(),
                self.repo_root.to_string_lossy().into_owned(),
            );
        }
        if let Some(ref home) = self.osi_home_override {
            env.insert("OSI_HOME".into(), home.to_string_lossy().into_owned());
        }
        if !self.pinned_slugs.is_empty() {
            env.insert("OSI_PINNED_APPS".into(), self.pinned_slugs.join(","));
        }
        env
    }
}

fn privacy_str(t: PrivacyTier) -> &'static str {
    match t {
        PrivacyTier::SummaryOnly => "summary_only",
        PrivacyTier::StrictOffline => "strict_offline",
        PrivacyTier::OpenLocalDefault => "open_local_default",
    }
}

/// Deduplicated sorted list of pinned slugs from `--pin a,b` and `OSI_PINNED_APPS`.
pub fn parse_pinned_slugs(raw: Option<&str>) -> Vec<String> {
    let env_val = std::env::var("OSI_PINNED_APPS").ok();
    let slugs: BTreeSet<&str> = raw
        .or(env_val.as_deref())
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    slugs.into_iter().map(str::to_owned).collect()
}

/// Inspect all 9 AI client config locations, optionally below another home directory.
pub fn inspect_all_clients_with_home(
    vault_root: &Path,
    repo_root: &Path,
    home_override: Option<&Path>,
) -> Vec<ClientStatus> {
    let mut opts = ConnectOptions::for_targets(
        AgentTarget::all().to_vec(),
        vault_root.to_path_buf(),
        repo_root.to_path_buf(),
    );
    if let Some(home) = home_override {
        opts.home_override = Some(home.to_path_buf());
        opts.claude_config_dir_override = Some(home.to_path_buf());
        opts.codex_home_override = Some(home.join(".codex"));
        opts.gemini_cli_home_override = Some(home.to_path_buf());
        opts.t3_home_override = Some(home.join(".t3"));
    }
    AgentTarget::all()
        .into_iter()
        .map(|target| {
            let Ok(path) = opts.resolve_config_path(target) else {
                return ClientStatus {
                    target: target.as_str().to_owned(),
                    config_path: String::new(),
                    exists: false,
                    is_symlink: false,
                    symlink_in_ancestors: false,
                    configured: false,
                    permissions_octal: None,
                    permissions_secure: true,
                    backups: Vec::new(),
                    issues: Vec::new(),
                };
            };
            let meta = fs::symlink_metadata(&path).ok();
            let exists = meta.is_some();
            let is_symlink = meta.as_ref().is_some_and(|m| m.file_type().is_symlink());
            let symlink_in_ancestors = !is_symlink && reject_symlinks_in_path(&path).is_err();
            let perms = file_mode_octal(&path);
            let permissions_secure = if is_symlink || symlink_in_ancestors {
                false
            } else if exists {
                is_owner_only_mode(&path)
            } else {
                true
            };
            let configured = if exists && !is_symlink && !symlink_in_ancestors {
                is_target_configured(target, &path)
            } else {
                false
            };

            let mut issues = Vec::new();
            if is_symlink {
                issues.push(format!(
                    "SYMLINK_CONFIG: {} config '{}' is a symlink",
                    target.as_str(),
                    path.display()
                ));
            } else if symlink_in_ancestors {
                issues.push(format!(
                    "SYMLINK_CONFIG_ANCESTOR: {} config '{}' has a symlinked parent directory",
                    target.as_str(),
                    path.display()
                ));
            } else if exists && !permissions_secure {
                issues.push(format!(
                    "INSECURE_CONFIG_PERMISSIONS: {} config '{}' has mode {} (expected 0600)",
                    target.as_str(),
                    path.display(),
                    perms.as_deref().unwrap_or("unknown")
                ));
            }

            let (backups, backup_issues) = inspect_client_backups(target, &path);
            issues.extend(backup_issues);

            ClientStatus {
                target: target.as_str().to_owned(),
                config_path: path.to_string_lossy().into_owned(),
                exists,
                is_symlink,
                symlink_in_ancestors,
                configured,
                permissions_octal: perms,
                permissions_secure,
                backups,
                issues,
            }
        })
        .collect()
}

fn is_owner_only_mode(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink() && (m.permissions().mode() & 0o077) == 0)
    }
    #[cfg(not(unix))]
    {
        fs::symlink_metadata(path)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink())
    }
}

fn inspect_client_backups(
    target: AgentTarget,
    config_path: &Path,
) -> (Vec<ClientBackupStatus>, Vec<String>) {
    let mut backups = Vec::new();
    let mut issues = Vec::new();
    let Some(parent) = config_path.parent() else {
        return (backups, issues);
    };
    let Some(base_name) = config_path.file_name().and_then(|s| s.to_str()) else {
        return (backups, issues);
    };
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return (backups, issues);
    };
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return (backups, issues);
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return (backups, issues);
    };
    let exact_bak = format!("{base_name}.bak");
    let prefix_bak = format!("{base_name}.bak.");
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|de| de.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n == exact_bak || n.starts_with(&prefix_bak))
        })
        .collect();
    paths.sort();

    for bpath in paths {
        let Ok(meta) = fs::symlink_metadata(&bpath) else {
            continue;
        };
        let is_symlink = meta.file_type().is_symlink();
        let perms = file_mode_octal(&bpath);
        let secure = !is_symlink && is_owner_only_mode(&bpath);
        if is_symlink {
            issues.push(format!(
                "SYMLINK_BACKUP: {} backup '{}' is a symlink",
                target.as_str(),
                bpath.display()
            ));
        } else if !secure {
            issues.push(format!(
                "INSECURE_BACKUP_PERMISSIONS: {} backup '{}' has mode {} (expected 0600)",
                target.as_str(),
                bpath.display(),
                perms.as_deref().unwrap_or("unknown")
            ));
        }
        backups.push(ClientBackupStatus {
            path: bpath.to_string_lossy().into_owned(),
            is_symlink,
            permissions_octal: perms,
            permissions_secure: secure,
        });
    }
    (backups, issues)
}

/// Read a regular file with `O_NOFOLLOW | O_NONBLOCK` and a strict byte cap so FIFOs, devices,
/// symlinks, or huge files can never hang or OOM `connect` / `doctor`.
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    reject_symlinks_in_path(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return OsiError::new(
                ErrorCode::PathTraversal,
                "Refusing to follow symlink while reading config file",
            );
        }
        OsiError::from(e)
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Refusing to read non-regular config file (FIFO, device, or directory)",
        ));
    }
    let mut buf = Vec::new();
    let limit = max_bytes as u64;
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Config file exceeds maximum allowed size",
        ));
    }
    Ok(buf)
}

/// Strip `//` line comments, `/* ... */` block comments, and trailing commas outside string
/// literals so VS Code / Cursor / Gemini CLI JSONC configs parse cleanly.
fn strip_jsonc(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_comments.push(b'\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    // Second pass: drop trailing commas before `}` or `]` outside string literals.
    let mut cleaned = Vec::with_capacity(no_comments.len());
    let mut j = 0usize;
    in_string = false;
    escaped = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_string {
            cleaned.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            cleaned.push(b);
            j += 1;
        } else if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && matches!(no_comments[k], b' ' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            if k < no_comments.len() && matches!(no_comments[k], b'}' | b']') {
                j += 1;
            } else {
                cleaned.push(b);
                j += 1;
            }
        } else {
            cleaned.push(b);
            j += 1;
        }
    }
    String::from_utf8_lossy(&cleaned).into_owned()
}

fn ensure_toml_table<'a>(item: &'a mut Item, err_msg: &'static str) -> Result<&'a mut Table> {
    if item.is_none() {
        *item = Item::Table(Table::new());
    } else if item.is_inline_table() {
        let old = std::mem::replace(item, Item::None);
        let inline = match old.into_value() {
            Ok(toml_edit::Value::InlineTable(t)) => t,
            _ => return Err(OsiError::invalid(err_msg)),
        };
        *item = Item::Table(inline.into_table());
    }
    item.as_table_mut()
        .ok_or_else(|| OsiError::invalid(err_msg))
}

fn is_target_configured(target: AgentTarget, path: &Path) -> bool {
    let Ok(bytes) = read_regular_file_bounded(path, MAX_CONFIG_FILE_BYTES) else {
        return false;
    };
    let Ok(raw) = String::from_utf8(bytes) else {
        return false;
    };
    if target == AgentTarget::Codex {
        return raw
            .parse::<DocumentMut>()
            .ok()
            .and_then(|d| {
                d.get("mcp_servers")
                    .and_then(Item::as_table_like)
                    .and_then(|s| s.get("openscienceinfra"))
                    .map(|_| true)
            })
            .unwrap_or(false);
    }
    let stripped = strip_jsonc(&raw);
    let Ok(doc) = serde_json::from_str::<Value>(&stripped) else {
        return false;
    };
    let root_key = if target == AgentTarget::Vscode {
        "servers"
    } else {
        "mcpServers"
    };
    doc.get(root_key)
        .and_then(|m| m.get("openscienceinfra"))
        .is_some()
}

fn file_mode_octal(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .ok()
            .map(|m| format!("{:04o}", m.permissions().mode() & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Reject symlinks on the target file itself and along directory components below OS-level root
/// links (e.g., `/var -> private/var`, `/tmp -> private/tmp` on macOS).
pub fn reject_symlinks_in_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(OsiError::new(
                ErrorCode::PathTraversal,
                "Refusing to follow or overwrite symlink in agent config path",
            ));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }

    let mut cur = PathBuf::new();
    let mut normal_depth: usize = 0;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Parent traversal (..) is not allowed in config paths",
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                normal_depth += 1;
                let is_os_root_link = path.is_absolute()
                    && cfg!(target_os = "macos")
                    && normal_depth == 1
                    && matches!(seg.to_str(), Some("var" | "tmp" | "etc"));
                if is_os_root_link {
                    continue;
                }
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(OsiError::new(
                            ErrorCode::PathTraversal,
                            "Refusing to follow or overwrite symlink in agent config path",
                        ));
                    }
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    reject_symlinks_in_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| OsiError::new(ErrorCode::PathTraversal, "Missing parent directory"))?;
    fs::create_dir_all(parent)?;

    let tmp = parent.join(format!(".osi-connect-{}.tmp", uuid_v7()));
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn backup_existing_0600(path: &Path) -> Result<Option<PathBuf>> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    let raw = read_regular_file_bounded(path, MAX_CONFIG_FILE_BYTES)?;
    let stamp = OffsetDateTime::now_utc()
        .format(format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .unwrap_or_else(|_| "bak".into());
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let mut backup = path.with_file_name(format!("{file_name}.bak.{stamp}"));
    if backup.try_exists()? {
        backup = path.with_file_name(format!("{file_name}.bak.{stamp}.{}", uuid_v7()));
    }
    atomic_write_0600(&backup, &raw)?;
    Ok(Some(backup))
}

fn merge_json_config(
    existing: Option<&str>,
    target: AgentTarget,
    opts: &ConnectOptions,
) -> Result<Vec<u8>> {
    let mut root: Value = match existing {
        Some(text) if !text.trim().is_empty() => {
            let cleaned = strip_jsonc(text);
            if cleaned.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&cleaned)?
            }
        }
        _ => json!({}),
    };
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| OsiError::invalid("Existing MCP config root is not a JSON object"))?;

    let container_key = if target == AgentTarget::Vscode {
        "servers"
    } else {
        "mcpServers"
    };

    if !root_obj.contains_key(container_key) {
        root_obj.insert(container_key.into(), Value::Object(Map::new()));
    }
    let servers = root_obj
        .get_mut(container_key)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| OsiError::invalid("MCP servers field is not an object"))?;

    let existing_entry = servers
        .get("openscienceinfra")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let mut entry = existing_entry.clone();
    if target == AgentTarget::Vscode {
        entry.insert("type".into(), Value::String("stdio".into()));
    }
    entry.insert("command".into(), Value::String(opts.command.clone()));
    entry.insert(
        "args".into(),
        Value::Array(
            opts.build_mcp_args()
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
    );

    // Preserve non-OSI user env keys, while always updating/pruning OSI-owned keys so privacy
    // tightening, vault moves, and unpinning take effect immediately on reconnect.
    let mut merged_env = existing_entry
        .get("env")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for owned in OSI_OWNED_ENV_KEYS {
        merged_env.remove(owned);
    }
    for (k, v) in opts.default_env() {
        merged_env.insert(k, Value::String(v));
    }
    entry.insert("env".into(), Value::Object(merged_env));

    // Preserve existing timeout keys (`timeout`, `startupTimeout`, `toolTimeout`, etc.)
    // automatically because `entry` was cloned from `existing_entry`.

    servers.insert("openscienceinfra".into(), Value::Object(entry));
    let mut out = serde_json::to_vec_pretty(&root)?;
    out.push(b'\n');
    Ok(out)
}

fn merge_codex_toml(existing: Option<&str>, opts: &ConnectOptions) -> Result<Vec<u8>> {
    let mut doc: DocumentMut = match existing {
        Some(text) if !text.trim().is_empty() => text
            .parse()
            .map_err(|_| OsiError::invalid("Invalid existing Codex config.toml"))?,
        _ => DocumentMut::new(),
    };

    if !doc.as_table().contains_key("mcp_servers") {
        doc["mcp_servers"] = Item::Table(Table::new());
    }
    let mcp_servers = ensure_toml_table(&mut doc["mcp_servers"], "Codex mcp_servers is not a TOML table")?;

    if !mcp_servers.contains_key("openscienceinfra") {
        mcp_servers.insert("openscienceinfra", Item::Table(Table::new()));
    }
    let entry = ensure_toml_table(
        &mut mcp_servers["openscienceinfra"],
        "Codex mcp_servers.openscienceinfra is not a TOML table",
    )?;

    entry["command"] = toml_value(opts.command.clone());
    let mut args_arr = TomlArray::new();
    for a in opts.build_mcp_args() {
        args_arr.push(a);
    }
    entry["args"] = toml_value(args_arr);

    // Preserve non-OSI user env keys & timeout keys; always update/prune OSI-owned keys.
    if !entry.contains_key("env") {
        entry.insert("env", Item::Table(Table::new()));
    }
    let env_table = ensure_toml_table(
        &mut entry["env"],
        "Codex mcp_servers.openscienceinfra.env is not a TOML table",
    )?;
    for owned in OSI_OWNED_ENV_KEYS {
        env_table.remove(owned);
    }
    for (k, v) in opts.default_env() {
        env_table[&k] = toml_value(v);
    }

    Ok(doc.to_string().into_bytes())
}

/// `manifest.json` of the `.mcpb` bundle: from `mcpb_out` when built there, else from the repo.
pub fn locate_mcpb_manifest(opts: &ConnectOptions) -> Option<PathBuf> {
    if let Some(ref out_dir) = opts.mcpb_out {
        let p = out_dir.join("manifest.json");
        if p.is_file() {
            return Some(p);
        }
    }
    let repo_manifest = opts.repo_root.join("dist/mcpb/manifest.json");
    if repo_manifest.is_file() {
        return Some(repo_manifest);
    }
    None
}

/// Minimal MCP stdio client for the handshake proof. The supervisor's `StdioRpcClient` builds on
/// this crate, so it cannot be used here.
struct HandshakeProbe {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    stray_lines: usize,
}

impl HandshakeProbe {
    fn spawn(
        command: &str,
        args: &[String],
        cwd: &Path,
        extra_env: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let root = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
        let mut cmd = Command::new(command);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .env("OSI_VAULT_ROOT", &root)
            .env("OSI_VAULT", &root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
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
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|_| {
            OsiError::new(ErrorCode::SubprocessError, "Failed to start the MCP server")
        })?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or_else(|| {
            OsiError::new(ErrorCode::SubprocessError, "Missing MCP server stdout pipe")
        })?;
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match (&mut reader)
                    .take(MAX_HANDSHAKE_LINE_BYTES)
                    .read_line(&mut line)
                {
                    Ok(n) if n > 0 => {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            lines,
            stray_lines: 0,
        })
    }

    fn send(&mut self, message: &Value) -> Result<()> {
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            OsiError::new(ErrorCode::SubprocessError, "MCP server stdin is closed")
        })?;
        writeln!(stdin, "{message}")
            .and_then(|()| stdin.flush())
            .map_err(|_| OsiError::new(ErrorCode::SubprocessError, "MCP server stopped reading"))
    }

    fn request(&mut self, id: u64, method: &str, params: Value) -> Result<Value> {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(left).map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => {
                    OsiError::new(ErrorCode::JobTimeout, "MCP handshake timed out")
                }
                mpsc::RecvTimeoutError::Disconnected => OsiError::new(
                    ErrorCode::SubprocessError,
                    "MCP server closed stdout during the handshake",
                ),
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                self.stray_lines += 1;
                continue;
            };
            if message["jsonrpc"] != "2.0" || message["id"] != id {
                continue;
            }
            if message.get("error").is_some() {
                return Err(OsiError::new(
                    ErrorCode::SubprocessError,
                    "MCP server refused the handshake",
                ));
            }
            return Ok(message.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

impl Drop for HandshakeProbe {
    /// Closing stdin asks a stdio server to exit. One that stays is killed with its children.
    fn drop(&mut self) {
        self.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        #[cfg(unix)]
        // SAFETY: the unreaped child leads this process group, so its id cannot be reused yet.
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run a live MCP `initialize` + `tools/list` proof against `command` (`mcp --stdio`).
pub fn verify_live_mcp_handshake(
    command: &str,
    args: &[String],
    cwd: &Path,
) -> Result<HandshakeProof> {
    verify_live_mcp_handshake_with_env(command, args, cwd, &BTreeMap::new())
}

fn verify_live_mcp_handshake_with_env(
    command: &str,
    args: &[String],
    cwd: &Path,
    extra_env: &BTreeMap<String, String>,
) -> Result<HandshakeProof> {
    let mut probe = HandshakeProbe::spawn(command, args, cwd, extra_env)?;
    probe.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "openscienceinfra-connect", "version": env!("CARGO_PKG_VERSION")}
        }),
    )?;
    probe.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}))?;
    let list = probe.request(2, "tools/list", json!({}))?;
    let stray_count = probe.stray_lines;
    drop(probe);

    if stray_count > 0 {
        return Err(OsiError::new(
            ErrorCode::SubprocessError,
            "MCP server emitted non-JSON-RPC output to stdout",
        ));
    }

    let tool_names: Vec<String> = list
        .get("tools")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    for req in REQUIRED_META_TOOLS {
        if !tool_names.iter().any(|n| n == req) {
            return Err(OsiError::new(
                ErrorCode::NotFound,
                "MCP handshake tools/list missing required Meta-MCP tool",
            ));
        }
    }

    Ok(HandshakeProof {
        executed: true,
        verified: true,
        command: command.to_owned(),
        tools_count: tool_names.len(),
        tool_names,
        stray_stdout_count: stray_count,
    })
}

/// A config file as it was before `run_connect` wrote to it.
struct ConfigChange {
    path: PathBuf,
    written: Vec<u8>,
    /// The previous file and its permissions. `None` when there was no file.
    previous: Option<(PathBuf, fs::Permissions)>,
}

impl ConfigChange {
    /// Put the previous file back, or remove the one that was added.
    fn undo(&self) -> Result<()> {
        reject_symlinks_in_path(&self.path)?;
        // An AI client may have saved its own settings during the handshake. Those must survive.
        if read_regular_file_bounded(&self.path, MAX_CONFIG_FILE_BYTES)? != self.written {
            return Err(OsiError::invalid("Config changed after it was written"));
        }
        match &self.previous {
            Some((backup, permissions)) => {
                reject_symlinks_in_path(backup)?;
                fs::set_permissions(backup, permissions.clone())?;
                fs::rename(backup, &self.path)?;
            }
            None => fs::remove_file(&self.path)?,
        }
        Ok(())
    }
}

/// Install/update MCP configuration atomically (`0600`) for all selected targets, preserving
/// existing `env`/`timeout` keys, rejecting symlinks, creating timestamped `0600` backups, and
/// running a live MCP `initialize` + `tools/list` proof (unless `dry_run` is true).
///
/// If any step fails, every config file written so far is put back as it was.
pub fn run_connect(opts: &ConnectOptions) -> Result<ConnectReport> {
    let mut changes = Vec::new();
    install_and_verify(opts, &mut changes).map_err(|mut error| {
        // Newest first, so a path that was written twice ends as it began.
        let undone = changes.iter().rev().map(ConfigChange::undo);
        if undone.filter(Result::is_err).count() > 0 {
            error.message.push_str(
                ". Some AI client configs could not be restored; any .bak files were kept",
            );
        }
        error
    })
}

fn install_and_verify(
    opts: &ConnectOptions,
    changes: &mut Vec<ConfigChange>,
) -> Result<ConnectReport> {
    let mut outcomes = Vec::new();

    for &target in &opts.targets {
        let config_path = opts.resolve_config_path(target)?;
        reject_symlinks_in_path(&config_path)?;

        let existing = match fs::symlink_metadata(&config_path) {
            Ok(_) => {
                let bytes = read_regular_file_bounded(&config_path, MAX_CONFIG_FILE_BYTES)?;
                Some(String::from_utf8(bytes).map_err(|_| {
                    OsiError::invalid("Existing AI client config file is not valid UTF-8")
                })?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };

        let next_bytes = if target == AgentTarget::Codex {
            merge_codex_toml(existing.as_deref(), opts)?
        } else {
            merge_json_config(existing.as_deref(), target, opts)?
        };

        let mcpb_manifest_path = if target == AgentTarget::ClaudeDesktop {
            locate_mcpb_manifest(opts)
        } else {
            None
        };

        let (backup_path, written, perms) = if opts.dry_run {
            (None, false, file_mode_octal(&config_path))
        } else {
            let bak = backup_existing_0600(&config_path)?;
            let previous = match &bak {
                Some(backup) => Some((backup.clone(), fs::metadata(&config_path)?.permissions())),
                None => None,
            };
            atomic_write_0600(&config_path, &next_bytes)?;
            changes.push(ConfigChange {
                path: config_path.clone(),
                written: next_bytes,
                previous,
            });
            (bak, true, file_mode_octal(&config_path))
        };

        outcomes.push(TargetInstallOutcome {
            target: target.as_str().to_owned(),
            config_path,
            backup_path,
            mcpb_manifest_path,
            written,
            permissions_octal: perms,
        });
    }

    let handshake = if opts.dry_run {
        HandshakeProof {
            executed: false,
            verified: false,
            command: opts.command.clone(),
            tools_count: 0,
            tool_names: Vec::new(),
            stray_stdout_count: 0,
        }
    } else {
        osi_core::vault::Vault::new(&opts.vault_root)?;
        let args = opts.build_mcp_args();
        let mut probe_env = opts.default_env();
        probe_env
            .entry("OSI_REPO_ROOT".into())
            .or_insert_with(|| opts.repo_root.to_string_lossy().into_owned());
        verify_live_mcp_handshake_with_env(&opts.command, &args, &opts.vault_root, &probe_env)?
    };

    Ok(ConnectReport {
        ok: true,
        dry_run: opts.dry_run,
        targets: outcomes,
        handshake,
    })
}
