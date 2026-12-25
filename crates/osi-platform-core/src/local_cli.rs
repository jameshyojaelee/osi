//! Shared local AI CLI model catalog, `--model` validation, and `0600` user preferences.
//!
//! Allows researchers to pin specific model series (e.g., Claude 5.5 / 5.0 / 4.5, Codex, Gemini,
//! or any custom snapshot ID) so they are never locked into a CLI default that may trigger
//! false-positive bio/science refusals on routine laboratory data analysis.

use osi_core::canonical::uuid_v7;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MAX_MODEL_ID_LEN: usize = 128;
pub const MODEL_PREFERENCES_FILENAME: &str = "model-preferences.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalCliId {
    Claude,
    Codex,
    Gemini,
}

impl LocalCliId {
    pub fn all() -> [LocalCliId; 3] {
        [LocalCliId::Claude, LocalCliId::Codex, LocalCliId::Gemini]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LocalCliId::Claude => "claude",
            LocalCliId::Codex => "codex",
            LocalCliId::Gemini => "gemini",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            LocalCliId::Claude => "Claude Code CLI",
            LocalCliId::Codex => "Codex CLI",
            LocalCliId::Gemini => "Gemini CLI",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(LocalCliId::Claude),
            "codex" => Ok(LocalCliId::Codex),
            "gemini" | "gemini-cli" => Ok(LocalCliId::Gemini),
            _ => Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Unknown local AI CLI; expected claude, codex, or gemini",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelPreset {
    pub id: &'static str,
    pub label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

/// Curated presets per local CLI. Any custom snapshot ID or alias is also accepted by
/// [`validate_model_id`].
pub fn model_presets_for(cli: LocalCliId) -> Vec<ModelPreset> {
    match cli {
        LocalCliId::Claude => vec![
            ModelPreset {
                id: "",
                label: "CLI default",
                note: None,
            },
            ModelPreset {
                id: "claude-sonnet-5-5",
                label: "Claude Sonnet 5.5",
                note: Some("Recommended science-friendly series when newer defaults over-warn"),
            },
            ModelPreset {
                id: "claude-opus-5-5",
                label: "Claude Opus 5.5",
                note: Some("Recommended science-friendly series when newer defaults over-warn"),
            },
            ModelPreset {
                id: "claude-sonnet-5-0",
                label: "Claude Sonnet 5.0",
                note: None,
            },
            ModelPreset {
                id: "claude-opus-5-0",
                label: "Claude Opus 5.0",
                note: None,
            },
            ModelPreset {
                id: "claude-sonnet-4-5",
                label: "Claude Sonnet 4.5",
                note: None,
            },
            ModelPreset {
                id: "claude-opus-4-5",
                label: "Claude Opus 4.5",
                note: None,
            },
            ModelPreset {
                id: "claude-sonnet-4-0",
                label: "Claude Sonnet 4.0",
                note: None,
            },
            ModelPreset {
                id: "claude-opus-4-0",
                label: "Claude Opus 4.0",
                note: None,
            },
            ModelPreset {
                id: "sonnet",
                label: "Sonnet (latest CLI alias)",
                note: None,
            },
            ModelPreset {
                id: "opus",
                label: "Opus (latest CLI alias)",
                note: None,
            },
            ModelPreset {
                id: "haiku",
                label: "Haiku (fast)",
                note: None,
            },
        ],
        LocalCliId::Codex => vec![
            ModelPreset {
                id: "",
                label: "CLI default",
                note: None,
            },
            ModelPreset {
                id: "gpt-5.4",
                label: "GPT-5.4",
                note: None,
            },
            ModelPreset {
                id: "gpt-5.3-codex",
                label: "GPT-5.3 Codex",
                note: None,
            },
            ModelPreset {
                id: "gpt-5.2",
                label: "GPT-5.2",
                note: None,
            },
            ModelPreset {
                id: "o3",
                label: "o3",
                note: None,
            },
            ModelPreset {
                id: "o4-mini",
                label: "o4-mini",
                note: None,
            },
        ],
        LocalCliId::Gemini => vec![
            ModelPreset {
                id: "",
                label: "CLI default",
                note: None,
            },
            ModelPreset {
                id: "gemini-2.5-pro",
                label: "Gemini 2.5 Pro",
                note: None,
            },
            ModelPreset {
                id: "gemini-2.5-flash",
                label: "Gemini 2.5 Flash",
                note: None,
            },
            ModelPreset {
                id: "gemini-3-pro-preview",
                label: "Gemini 3 Pro Preview",
                note: None,
            },
        ],
    }
}

/// Strictly validates a user-supplied model identifier before forwarding to `--model`
/// (prevents CLI flag injection, whitespace splitting, and shell metacharacters).
pub fn validate_model_id(raw: Option<&str>) -> Result<Option<String>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_MODEL_ID_LEN {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Model identifier exceeds maximum length of 128 characters",
        ));
    }
    if trimmed.starts_with('-') {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Model identifier must not start with '-'",
        ));
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@')
    }) {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Model identifier contains invalid characters (allowed: A-Z, a-z, 0-9, -, _, ., :, /, @)",
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Build safe argv for a headless local CLI prompt with optional `--model <id>`.
pub fn build_local_cli_args(cli: LocalCliId, model: Option<&str>) -> Result<Vec<String>> {
    build_local_cli_args_with_streaming(cli, model, false)
}

/// Build safe argv for a streaming headless local CLI prompt with optional `--model <id>`.
///
/// For Claude Code CLI, enables real-time NDJSON partial streaming via
/// `--output-format stream-json --verbose --include-partial-messages`.
pub fn build_local_cli_stream_args(cli: LocalCliId, model: Option<&str>) -> Result<Vec<String>> {
    build_local_cli_args_with_streaming(cli, model, true)
}

fn build_local_cli_args_with_streaming(
    cli: LocalCliId,
    model: Option<&str>,
    stream_claude_json: bool,
) -> Result<Vec<String>> {
    let validated = validate_model_id(model)?;
    let mut args = match cli {
        LocalCliId::Claude if stream_claude_json => vec![
            "-p".to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
            "--verbose".to_string(),
            "--include-partial-messages".to_string(),
        ],
        LocalCliId::Claude => vec![
            "-p".to_string(),
            "--output-format".to_string(),
            "text".to_string(),
        ],
        LocalCliId::Codex => vec!["exec".to_string()],
        LocalCliId::Gemini => Vec::new(),
    };
    if let Some(m) = validated {
        args.push("--model".to_string());
        args.push(m);
    }
    match cli {
        LocalCliId::Claude => {}
        LocalCliId::Codex => args.push("-".to_string()),
        LocalCliId::Gemini => {
            args.push("-p".to_string());
            args.push(String::new());
        }
    }
    Ok(args)
}

/// Parsed event from a single stdout line emitted by `claude -p --output-format stream-json
/// --verbose --include-partial-messages` (or a legacy plain-text / single-JSON mock binary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClaudeStreamLine {
    /// Incremental assistant text token delta.
    TextDelta { text: String },
    /// Incremental extended-thinking / reasoning delta.
    ThinkingDelta { thinking: String },
    /// Live tool / MCP invocation started by Claude.
    ToolUseStart { name: String },
    /// Completed assistant message snapshot (`type == "assistant"`).
    AssistantSnapshot { text: String },
    /// Final result frame (`type == "result"`).
    Result { text: String, is_error: bool },
    /// Recognized Claude stream-json protocol frame carrying no user-visible text.
    Control,
    /// Non-protocol plain text line (legacy CLI or test mock output).
    PlainText { line: String },
}

/// Parse one stdout line from Claude CLI streaming mode without leaking raw JSON control frames.
pub fn parse_claude_stream_json_line(raw_line: &str) -> ClaudeStreamLine {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return ClaudeStreamLine::PlainText {
            line: String::new(),
        };
    }
    if !trimmed.starts_with('{') {
        return ClaudeStreamLine::PlainText {
            line: raw_line.trim_end_matches(['\r', '\n']).to_string(),
        };
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return ClaudeStreamLine::PlainText {
            line: raw_line.trim_end_matches(['\r', '\n']).to_string(),
        };
    };
    let Some(frame_type) = val.get("type").and_then(|v| v.as_str()) else {
        return ClaudeStreamLine::PlainText {
            line: raw_line.trim_end_matches(['\r', '\n']).to_string(),
        };
    };

    match frame_type {
        "stream_event" => {
            let Some(event) = val.get("event") else {
                return ClaudeStreamLine::Control;
            };
            match event.get("type").and_then(|v| v.as_str()) {
                Some("content_block_delta") => {
                    let Some(delta) = event.get("delta") else {
                        return ClaudeStreamLine::Control;
                    };
                    match delta.get("type").and_then(|v| v.as_str()) {
                        Some("text_delta") => {
                            if let Some(text) = delta.get("text").and_then(|v| v.as_str()) {
                                if !text.is_empty() {
                                    return ClaudeStreamLine::TextDelta {
                                        text: text.to_string(),
                                    };
                                }
                            }
                            ClaudeStreamLine::Control
                        }
                        Some("thinking_delta") => {
                            let thinking = delta
                                .get("thinking")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_string();
                            ClaudeStreamLine::ThinkingDelta { thinking }
                        }
                        _ => ClaudeStreamLine::Control,
                    }
                }
                Some("content_block_start") => {
                    let Some(cb) = event.get("content_block") else {
                        return ClaudeStreamLine::Control;
                    };
                    if cb.get("type").and_then(|v| v.as_str()) == Some("tool_use") {
                        if let Some(name) = cb.get("name").and_then(|v| v.as_str()) {
                            if !name.is_empty() {
                                return ClaudeStreamLine::ToolUseStart {
                                    name: name.to_string(),
                                };
                            }
                        }
                    }
                    ClaudeStreamLine::Control
                }
                _ => ClaudeStreamLine::Control,
            }
        }
        "assistant" => {
            if let Some(blocks) = val
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_array())
            {
                let mut combined = String::new();
                for block in blocks {
                    if block.get("type").and_then(|v| v.as_str()) == Some("text") {
                        if let Some(text) = block.get("text").and_then(|v| v.as_str()) {
                            combined.push_str(text);
                        }
                    }
                }
                if !combined.is_empty() {
                    return ClaudeStreamLine::AssistantSnapshot { text: combined };
                }
            }
            ClaudeStreamLine::Control
        }
        "result" => {
            let text = val
                .get("result")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let is_error = val
                .get("is_error")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            ClaudeStreamLine::Result { text, is_error }
        }
        "system" | "user" | "rate_limit_event" => ClaudeStreamLine::Control,
        _ => ClaudeStreamLine::PlainText {
            line: raw_line.trim_end_matches(['\r', '\n']).to_string(),
        },
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelPreferences {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub models: BTreeMap<String, String>,
}

fn default_schema_version() -> u32 {
    1
}

pub fn model_preferences_path(osi_home: &Path) -> PathBuf {
    osi_home.join(MODEL_PREFERENCES_FILENAME)
}

pub fn load_model_preferences(osi_home: &Path) -> Result<ModelPreferences> {
    crate::agent_installer::reject_symlinks_in_path(osi_home)?;
    let path = model_preferences_path(osi_home);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(OsiError::new(
                    ErrorCode::PathTraversal,
                    "Refusing non-regular or symlinked model preferences file",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ModelPreferences {
                schema_version: 1,
                models: BTreeMap::new(),
            });
        }
        Err(e) => return Err(e.into()),
    }
    let bytes = crate::agent_installer::read_regular_file_bounded(&path, 64 * 1024)?;
    let raw = String::from_utf8(bytes).map_err(|_| {
        OsiError::new(
            ErrorCode::InvalidArgument,
            "Malformed model preferences UTF-8",
        )
    })?;
    let parsed: ModelPreferences = serde_json::from_str(&raw).map_err(|_| {
        OsiError::new(
            ErrorCode::InvalidArgument,
            "Malformed model preferences JSON",
        )
    })?;
    Ok(parsed)
}

/// Atomically persist model preferences with strict `0600` owner-only permissions.
pub fn save_model_preferences(osi_home: &Path, prefs: &ModelPreferences) -> Result<PathBuf> {
    crate::agent_installer::reject_symlinks_in_path(osi_home)?;
    fs::create_dir_all(osi_home)?;
    let target = model_preferences_path(osi_home);
    crate::agent_installer::reject_symlinks_in_path(&target)?;
    let mut rendered = serde_json::to_string_pretty(prefs)?;
    rendered.push('\n');

    let tmp = osi_home.join(format!(".{MODEL_PREFERENCES_FILENAME}.{}.tmp", uuid_v7()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(rendered.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.flush()?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp, &target)?;
    Ok(target)
}

pub fn set_preferred_model(
    osi_home: &Path,
    cli: LocalCliId,
    model: &str,
) -> Result<(ModelPreferences, PathBuf)> {
    let validated = validate_model_id(Some(model))?.ok_or_else(|| {
        OsiError::new(
            ErrorCode::InvalidArgument,
            "Model identifier cannot be empty (use reset to restore CLI default)",
        )
    })?;
    let mut prefs = load_model_preferences(osi_home)?;
    prefs.schema_version = 1;
    prefs.models.insert(cli.as_str().to_string(), validated);
    let path = save_model_preferences(osi_home, &prefs)?;
    Ok((prefs, path))
}

pub fn clear_preferred_model(
    osi_home: &Path,
    cli: LocalCliId,
) -> Result<(ModelPreferences, PathBuf)> {
    let mut prefs = load_model_preferences(osi_home)?;
    prefs.schema_version = 1;
    prefs.models.remove(cli.as_str());
    let path = save_model_preferences(osi_home, &prefs)?;
    Ok((prefs, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn presets_cover_claude_5_5_and_5_0_and_4_5_series_and_all_clis() {
        let claude = model_presets_for(LocalCliId::Claude);
        let ids: Vec<&str> = claude.iter().map(|p| p.id).collect();
        assert!(ids.contains(&"claude-sonnet-5-5"));
        assert!(ids.contains(&"claude-opus-5-5"));
        assert!(ids.contains(&"claude-sonnet-5-0"));
        assert!(ids.contains(&"claude-opus-5-0"));
        assert!(ids.contains(&"claude-sonnet-4-5"));
        assert!(ids.contains(&"claude-opus-4-5"));

        assert!(!model_presets_for(LocalCliId::Codex).is_empty());
        assert!(!model_presets_for(LocalCliId::Gemini).is_empty());
    }

    #[test]
    fn builds_safe_cli_args_and_blocks_flag_injection() {
        assert_eq!(
            build_local_cli_args(LocalCliId::Claude, Some("claude-sonnet-5-5")).unwrap(),
            vec!["-p", "--output-format", "text", "--model", "claude-sonnet-5-5"]
        );
        assert_eq!(
            build_local_cli_args(LocalCliId::Codex, Some("gpt-5.4")).unwrap(),
            vec!["exec", "--model", "gpt-5.4", "-"]
        );
        assert_eq!(
            build_local_cli_args(LocalCliId::Gemini, Some("gemini-2.5-pro")).unwrap(),
            vec!["--model", "gemini-2.5-pro", "-p", ""]
        );
        assert_eq!(
            build_local_cli_args(LocalCliId::Claude, Some("   ")).unwrap(),
            vec!["-p", "--output-format", "text"]
        );

        assert!(validate_model_id(Some("--dangerously-skip-permissions")).is_err());
        assert!(validate_model_id(Some("-m")).is_err());
        assert!(validate_model_id(Some("claude; rm -rf /")).is_err());
        assert!(validate_model_id(Some("claude\n--evil")).is_err());
        let too_long = "x".repeat(MAX_MODEL_ID_LEN + 1);
        assert!(validate_model_id(Some(&too_long)).is_err());
    }

    #[test]
    fn persists_model_preferences_atomically_with_0600_mode() {
        let dir = tempdir().unwrap();
        let (prefs, path) =
            set_preferred_model(dir.path(), LocalCliId::Claude, "claude-opus-5-5").unwrap();
        assert_eq!(
            prefs.models.get("claude").map(String::as_str),
            Some("claude-opus-5-5")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_model_preferences(dir.path()).unwrap();
        assert_eq!(loaded, prefs);

        let (cleared, _) = clear_preferred_model(dir.path(), LocalCliId::Claude).unwrap();
        assert!(!cleared.models.contains_key("claude"));
    }

    #[test]
    fn builds_claude_stream_json_args_and_parses_ndjson_events() {
        assert_eq!(
            build_local_cli_stream_args(LocalCliId::Claude, Some("claude-sonnet-5-5")).unwrap(),
            vec![
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--include-partial-messages",
                "--model",
                "claude-sonnet-5-5",
            ]
        );
        assert_eq!(
            build_local_cli_stream_args(LocalCliId::Codex, Some("gpt-5.4")).unwrap(),
            vec!["exec", "--model", "gpt-5.4", "-"]
        );

        assert_eq!(
            parse_claude_stream_json_line(
                r#"{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"Hello "}}}"#
            ),
            ClaudeStreamLine::TextDelta {
                text: "Hello ".to_string()
            }
        );
        assert_eq!(
            parse_claude_stream_json_line(
                r#"{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"step 1"}}}"#
            ),
            ClaudeStreamLine::ThinkingDelta {
                thinking: "step 1".to_string()
            }
        );
        assert_eq!(
            parse_claude_stream_json_line(
                r#"{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use","name":"mcp__figsmith__create_journal_plate"}}}"#
            ),
            ClaudeStreamLine::ToolUseStart {
                name: "mcp__figsmith__create_journal_plate".to_string()
            }
        );
        assert_eq!(
            parse_claude_stream_json_line(
                r#"{"type":"result","subtype":"success","is_error":false,"result":"Done"}"#
            ),
            ClaudeStreamLine::Result {
                text: "Done".to_string(),
                is_error: false
            }
        );
        assert_eq!(
            parse_claude_stream_json_line(r#"{"type":"system","subtype":"init"}"#),
            ClaudeStreamLine::Control
        );
        assert_eq!(
            parse_claude_stream_json_line("plain mock output"),
            ClaudeStreamLine::PlainText {
                line: "plain mock output".to_string()
            }
        );
    }
}
