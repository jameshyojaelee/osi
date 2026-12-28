//! Discovery and launch specs for BYOS ACP agents and local loopback Ollama.

use osi_platform_core::proxy::{
    ALLOWED_OLLAMA_HOST, ALLOWED_OLLAMA_PORT, OllamaApiRequest, ProxyState, ProxyTransport,
    execute_ollama_request,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentProviderKind {
    OllamaLocal,
    ClaudeCodeAcp,
    CodexAcp,
    GeminiCliAcp,
    AntigravityAcp,
    OpenCodeAcp,
}

impl AgentProviderKind {
    pub fn all() -> [AgentProviderKind; 6] {
        [
            AgentProviderKind::OllamaLocal,
            AgentProviderKind::ClaudeCodeAcp,
            AgentProviderKind::CodexAcp,
            AgentProviderKind::GeminiCliAcp,
            AgentProviderKind::AntigravityAcp,
            AgentProviderKind::OpenCodeAcp,
        ]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OllamaLocal => "ollama-local",
            Self::ClaudeCodeAcp => "claude-code-acp",
            Self::CodexAcp => "codex-acp",
            Self::GeminiCliAcp => "gemini-cli-acp",
            Self::AntigravityAcp => "antigravity-acp",
            Self::OpenCodeAcp => "opencode-acp",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::OllamaLocal => "Local Ollama (Strict Offline Ready)",
            Self::ClaudeCodeAcp => "Claude Code (ACP)",
            Self::CodexAcp => "Codex (ACP)",
            Self::GeminiCliAcp => "Gemini CLI (ACP)",
            Self::AntigravityAcp => "Antigravity (ACP)",
            Self::OpenCodeAcp => "OpenCode (ACP)",
        }
    }

    pub fn is_local_offline_attested(self) -> bool {
        matches!(self, Self::OllamaLocal)
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ollama-local" | "ollama" => Some(Self::OllamaLocal),
            "claude-code-acp" | "claude-code" | "claude" => Some(Self::ClaudeCodeAcp),
            "codex-acp" | "codex" => Some(Self::CodexAcp),
            "gemini-cli-acp" | "gemini-cli" | "gemini" => Some(Self::GeminiCliAcp),
            "antigravity-acp" | "antigravity" => Some(Self::AntigravityAcp),
            "opencode-acp" | "opencode" => Some(Self::OpenCodeAcp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcpCommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredProvider {
    pub kind: AgentProviderKind,
    pub display_name: String,
    pub available: bool,
    pub local_offline_attested: bool,
    pub command: Option<String>,
    pub models: Vec<String>,
    pub unavailable_reason: Option<String>,
}

/// Optional explicit command overrides (primarily for tests or custom binary locations).
#[derive(Debug, Clone, Default)]
pub struct ProviderOverrides {
    pub acp_commands: BTreeMap<AgentProviderKind, AcpCommandSpec>,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Search `PATH` plus common macOS/Linux user bin directories without invoking a shell.
pub fn find_binary(name: &str) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') {
        let p = PathBuf::from(name);
        return is_executable_file(&p).then_some(p);
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(path_var) = env::var_os("PATH") {
        dirs.extend(env::split_paths(&path_var));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home = PathBuf::from(home);
        for rel in [
            ".local/bin",
            ".cargo/bin",
            ".npm-global/bin",
            ".nvm/current/bin",
            ".bun/bin",
            ".t3/bin",
        ] {
            dirs.push(home.join(rel));
        }
    }
    for extra in ["/opt/homebrew/bin", "/usr/local/bin"] {
        dirs.push(PathBuf::from(extra));
    }
    for dir in dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn resolve_acp_command(
    kind: AgentProviderKind,
    overrides: &ProviderOverrides,
) -> Option<AcpCommandSpec> {
    if let Some(spec) = overrides.acp_commands.get(&kind) {
        return Some(spec.clone());
    }
    match kind {
        AgentProviderKind::OllamaLocal => None,
        AgentProviderKind::ClaudeCodeAcp => find_binary("claude-agent-acp").map(|p| AcpCommandSpec {
            program: p,
            args: Vec::new(),
        }),
        AgentProviderKind::CodexAcp => find_binary("codex-acp").map(|p| AcpCommandSpec {
            program: p,
            args: Vec::new(),
        }),
        AgentProviderKind::GeminiCliAcp => find_binary("gemini").map(|p| AcpCommandSpec {
            program: p,
            args: vec!["--acp".into()],
        }),
        AgentProviderKind::AntigravityAcp => find_binary("antigravity-acp").map(|p| AcpCommandSpec {
            program: p,
            args: Vec::new(),
        }),
        AgentProviderKind::OpenCodeAcp => find_binary("opencode").map(|p| AcpCommandSpec {
            program: p,
            args: vec!["acp".into()],
        }),
    }
}

/// Probe local Ollama models safely through `osi_platform_core::proxy::execute_ollama_request`
/// (loopback `127.0.0.1:11434/api/tags`, allowed even in `StrictOffline` mode).
pub async fn probe_local_ollama_models<T: ProxyTransport>(
    proxy: &ProxyState,
    transport: &T,
) -> Result<Vec<String>, String> {
    let req = OllamaApiRequest {
        url: format!("http://{ALLOWED_OLLAMA_HOST}:{ALLOWED_OLLAMA_PORT}/api/tags"),
        method: "GET".into(),
        headers: BTreeMap::new(),
        body: None,
        body_base64: None,
    };
    let resp = execute_ollama_request(proxy, transport, &req)
        .await
        .map_err(|e| e.message)?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("Local Ollama returned HTTP {}", resp.status));
    }
    let parsed: Value = serde_json::from_str(&resp.text)
        .map_err(|_| "Invalid JSON from Ollama /api/tags".to_owned())?;
    let mut models = Vec::new();
    if let Some(arr) = parsed.get("models").and_then(Value::as_array) {
        for item in arr {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                let clean = name.trim();
                if !clean.is_empty() && !clean.to_ascii_lowercase().ends_with(":cloud") {
                    models.push(clean.to_owned());
                }
            }
        }
    }
    Ok(models)
}

pub async fn discover_providers<T: ProxyTransport>(
    proxy: &ProxyState,
    transport: &T,
    overrides: &ProviderOverrides,
    strict_offline: bool,
) -> Vec<DiscoveredProvider> {
    let mut out = Vec::new();

    // 1. Local Ollama (always probed on loopback, allowed in StrictOffline)
    match probe_local_ollama_models(proxy, transport).await {
        Ok(models) => {
            let has_models = !models.is_empty();
            out.push(DiscoveredProvider {
                kind: AgentProviderKind::OllamaLocal,
                display_name: AgentProviderKind::OllamaLocal.display_name().into(),
                available: has_models,
                local_offline_attested: true,
                command: Some(format!("http://{ALLOWED_OLLAMA_HOST}:{ALLOWED_OLLAMA_PORT}")),
                models,
                unavailable_reason: (!has_models)
                    .then(|| "Ollama is running, but no local models are installed (run `ollama pull qwen2.5:14b`).".into()),
            });
        }
        Err(_) => {
            out.push(DiscoveredProvider {
                kind: AgentProviderKind::OllamaLocal,
                display_name: AgentProviderKind::OllamaLocal.display_name().into(),
                available: false,
                local_offline_attested: true,
                command: Some(format!("http://{ALLOWED_OLLAMA_HOST}:{ALLOWED_OLLAMA_PORT}")),
                models: Vec::new(),
                unavailable_reason: Some(
                    "Local Ollama server not detected at 127.0.0.1:11434.".into(),
                ),
            });
        }
    }

    // 2. BYOS ACP CLI adapters (blocked whenever strict_offline is active)
    for kind in [
        AgentProviderKind::ClaudeCodeAcp,
        AgentProviderKind::CodexAcp,
        AgentProviderKind::GeminiCliAcp,
        AgentProviderKind::AntigravityAcp,
        AgentProviderKind::OpenCodeAcp,
    ] {
        let resolved = resolve_acp_command(kind, overrides);
        let (available, command, reason) = match resolved {
            Some(spec) if strict_offline => (
                false,
                Some(spec.program.to_string_lossy().into_owned()),
                Some("Blocked by Strict Offline Mode (use Local Ollama instead).".into()),
            ),
            Some(spec) => (
                true,
                Some(spec.program.to_string_lossy().into_owned()),
                None,
            ),
            None => (
                false,
                None,
                Some(format!("ACP adapter binary not found on PATH for {}.", kind.display_name())),
            ),
        };
        out.push(DiscoveredProvider {
            kind,
            display_name: kind.display_name().into(),
            available,
            local_offline_attested: false,
            command,
            models: Vec::new(),
            unavailable_reason: reason,
        });
    }

    out
}
