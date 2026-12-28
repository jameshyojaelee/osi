//! ACP v1 JSON-RPC 2.0 client over child process stdio.
//!
//! Spawns BYOS ACP adapters (`claude-agent-acp`, `codex-acp`, `gemini --acp`, `antigravity-acp`,
//! `opencode acp`) in dedicated Unix process groups, automatically mounts the OSI MCP server for
//! the active Study Vault, enforces Vault confinement on `fs/*` callbacks, and routes
//! `session/request_permission` through [`ApprovalBroker`].

use crate::approvals::ApprovalBroker;
use crate::events::{AgentStreamEvent, EventSink, PlanStep};
use crate::policy_guard::{ActiveProcessRegistry, check_path_allowed_for_provider};
use crate::providers::{AcpCommandSpec, AgentProviderKind};
use osi_core::privacy::PrivacyTier;
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

const MAX_ACP_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_FS_READ_BYTES: u64 = 2 * 1024 * 1024;
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(600);
const RPC_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone)]
pub struct AcpTurnRequest {
    pub thread_id: String,
    pub provider: AgentProviderKind,
    pub command: AcpCommandSpec,
    pub osi_cli_command: String,
    pub vault_root: PathBuf,
    pub working_dir: PathBuf,
    pub host_tier: PrivacyTier,
    pub project_tier: PrivacyTier,
    pub effective_tier: PrivacyTier,
    pub existing_session_id: Option<String>,
    pub prompt: String,
    pub attached_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AcpTurnOutcome {
    pub session_id: String,
    pub stop_reason: String,
    pub final_text: String,
}

fn privacy_str(tier: PrivacyTier) -> &'static str {
    match tier {
        PrivacyTier::OpenLocalDefault => "open_local_default",
        PrivacyTier::SummaryOnly => "summary_only",
        PrivacyTier::StrictOffline => "strict_offline",
    }
}

struct ProcessCleanupGuard {
    registry: ActiveProcessRegistry,
    thread_id: String,
}

impl Drop for ProcessCleanupGuard {
    fn drop(&mut self) {
        self.registry.unregister(&self.thread_id);
    }
}

/// Extract a widget payload if an ACP `tool_call_update` carries an `osi_open_gui` MCP-Apps result.
fn try_extract_widget_payload(update: &Value) -> Option<(String, String, Value)> {
    let raw = update
        .get("rawOutput")
        .or_else(|| update.get("result"))
        .or_else(|| update.get("content"))?;

    let candidate = if raw.is_object() {
        raw.clone()
    } else if let Some(arr) = raw.as_array() {
        arr.iter()
            .find(|item| item.pointer("/_meta/ui/resourceUri").is_some() || item.pointer("/structuredContent/widget").is_some())
            .cloned()?
    } else {
        return None;
    };

    let uri = candidate
        .pointer("/_meta/ui/resourceUri")
        .or_else(|| candidate.pointer("/structuredContent/widget/uri"))
        .or_else(|| candidate.pointer("/widget/uri"))
        .and_then(Value::as_str)?;
    if !uri.starts_with("ui://") {
        return None;
    }
    let kind = candidate
        .pointer("/_meta/ui/widgetKind")
        .or_else(|| candidate.pointer("/structuredContent/widget/kind"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| uri.rsplit('/').next().unwrap_or("studio-viewer"))
        .to_owned();
    Some((uri.to_owned(), kind, candidate))
}

async fn write_json_line<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &Value,
) -> Result<()> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<String>> {
    buf.clear();
    let n = reader.read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_ACP_LINE_BYTES {
        return Err(OsiError::new(
            ErrorCode::SubprocessError,
            "ACP subprocess line exceeded size limit",
        ));
    }
    Ok(Some(String::from_utf8_lossy(buf).trim().to_owned()))
}

fn resolve_confined_vault_path(vault: &Vault, raw_path: &str, must_exist: bool) -> Result<PathBuf> {
    let path = Path::new(raw_path);
    let rel = if path.is_absolute() {
        path.strip_prefix(vault.root())
            .map_err(|_| {
                OsiError::new(
                    ErrorCode::PathTraversal,
                    "ACP filesystem access must stay inside the active Study Vault",
                )
            })?
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        raw_path.replace('\\', "/")
    };
    if must_exist {
        vault.resolve_existing(&rel)
    } else {
        vault.resolve_for_write(&rel)
    }
}

/// Run a single prompt turn against a BYOS ACP subprocess.
pub async fn run_acp_turn(
    req: AcpTurnRequest,
    processes: ActiveProcessRegistry,
    approvals: ApprovalBroker,
    sink: EventSink,
) -> Result<AcpTurnOutcome> {
    let vault = Vault::new(&req.vault_root)?;
    let mut cmd = Command::new(&req.command.program);
    cmd.args(&req.command.args)
        .current_dir(&req.working_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|_| {
        OsiError::new(
            ErrorCode::SubprocessError,
            "Failed to launch ACP agent adapter",
        )
    })?;

    let pgid = child.id().map(|pid| pid as i32).unwrap_or(0);
    processes.register(
        req.thread_id.clone(),
        pgid,
        req.provider.is_local_offline_attested(),
    );
    let _guard = ProcessCleanupGuard {
        registry: processes.clone(),
        thread_id: req.thread_id.clone(),
    };

    let mut stdin = child.stdin.take().ok_or_else(|| {
        OsiError::new(ErrorCode::SubprocessError, "ACP child stdin unavailable")
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        OsiError::new(ErrorCode::SubprocessError, "ACP child stdout unavailable")
    })?;
    let mut reader = BufReader::new(stdout);
    let mut line_buf = Vec::with_capacity(4096);

    let mut next_id: u64 = 1;
    let mut final_text = String::new();

    // Helper closure-style macro to pump incoming messages until a target response ID arrives.
    macro_rules! rpc_call {
        ($method:expr, $params:expr) => {{
            let call_id = next_id;
            next_id += 1;
            write_json_line(
                &mut stdin,
                &json!({
                    "jsonrpc": "2.0",
                    "id": call_id,
                    "method": $method,
                    "params": $params,
                }),
            )
            .await?;

            loop {
                let maybe_line =
                    tokio::time::timeout(RPC_TIMEOUT, read_bounded_line(&mut reader, &mut line_buf))
                        .await
                        .map_err(|_| {
                            OsiError::new(
                                ErrorCode::SubprocessError,
                                "ACP agent timed out waiting for reply",
                            )
                        })??;
                let Some(line) = maybe_line else {
                    return Err(OsiError::new(
                        ErrorCode::SubprocessError,
                        "ACP agent exited before completing the turn",
                    ));
                };
                if line.is_empty() {
                    continue;
                }
                let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                    // Ignore stray non-JSON stdout noise cleanly.
                    continue;
                };

                // 1. Response to our outgoing request
                if msg.get("id").and_then(Value::as_u64) == Some(call_id)
                    && (msg.get("result").is_some() || msg.get("error").is_some())
                {
                    if let Some(err) = msg.get("error") {
                        let emsg = err
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("ACP request failed");
                        let mut e = OsiError::new(ErrorCode::SubprocessError, "ACP request failed");
                        e.message = emsg.chars().take(256).collect();
                        return Err(e);
                    }
                    break msg.get("result").cloned().unwrap_or(Value::Null);
                }

                // 2. Agent -> Client notification (`session/update`)
                if msg.get("id").is_none()
                    && msg.get("method").and_then(Value::as_str) == Some("session/update")
                {
                    handle_session_update(&req.thread_id, &msg["params"], &sink, &mut final_text);
                    continue;
                }

                // 3. Agent -> Client request (`session/request_permission`, `fs/*`)
                if let (Some(req_id), Some(method)) =
                    (msg.get("id").cloned(), msg.get("method").and_then(Value::as_str))
                {
                    let reply = handle_agent_request(
                        &req,
                        &vault,
                        method,
                        &msg["params"],
                        &approvals,
                    )
                    .await;
                    let response_envelope = match reply {
                        Ok(result) => json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                        Err(e) => json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": { "code": -32000, "message": e.message },
                        }),
                    };
                    write_json_line(&mut stdin, &response_envelope).await?;
                }
            }
        }};
    }

    // 1. ACP initialize
    let _init = rpc_call!(
        "initialize",
        json!({
            "protocolVersion": 1,
            "clientCapabilities": {
                "fs": { "readTextFile": true, "writeTextFile": true },
                "terminal": false
            },
            "clientInfo": { "name": "osi-hub", "version": env!("CARGO_PKG_VERSION") }
        })
    );

    // 2. Build OSI MCP server spec auto-mounted into the ACP session
    let tier_str = privacy_str(req.effective_tier);
    let vault_str = req.vault_root.to_string_lossy().into_owned();
    let mcp_servers = json!([
        {
            "name": "openscienceinfra",
            "command": req.osi_cli_command,
            "args": ["mcp", "--stdio", "--vault", vault_str, "--privacy", tier_str],
            "env": [
                { "name": "OSI_VAULT_ROOT", "value": vault_str },
                { "name": "OSI_PRIVACY_TIER", "value": tier_str },
                { "name": "OSI_HOST_LAUNCHED", "value": "1" }
            ]
        }
    ]);

    // 3. session/new (or session/load when resuming)
    let session_id = if let Some(existing) = req.existing_session_id.as_deref() {
        let _ = rpc_call!(
            "session/load",
            json!({
                "sessionId": existing,
                "cwd": req.working_dir.to_string_lossy(),
                "mcpServers": mcp_servers,
            })
        );
        existing.to_owned()
    } else {
        let created = rpc_call!(
            "session/new",
            json!({
                "cwd": req.working_dir.to_string_lossy(),
                "mcpServers": mcp_servers,
            })
        );
        created
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or("acp_session")
            .to_owned()
    };

    // 4. session/prompt
    let mut prompt_blocks = vec![json!({ "type": "text", "text": req.prompt })];
    if !req.attached_paths.is_empty() {
        prompt_blocks.push(json!({
            "type": "text",
            "text": format!(
                "Attached Vault references (summary-only handles): {}",
                req.attached_paths.join(", ")
            )
        }));
    }

    let prompt_result = rpc_call!(
        "session/prompt",
        json!({
            "sessionId": session_id,
            "prompt": prompt_blocks,
        })
    );

    let stop_reason = prompt_result
        .get("stopReason")
        .and_then(Value::as_str)
        .unwrap_or("end_turn")
        .to_owned();
    let _ = next_id;

    // Best-effort graceful shutdown of the short-lived turn process
    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
    let _ = child.kill().await;

    Ok(AcpTurnOutcome {
        session_id,
        stop_reason,
        final_text,
    })
}

fn handle_session_update(
    thread_id: &str,
    params: &Value,
    sink: &EventSink,
    final_text: &mut String,
) {
    let update = params.get("update").unwrap_or(params);
    let kind = update
        .get("sessionUpdate")
        .or_else(|| update.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match kind {
        "agent_message_chunk" => {
            if let Some(text) = update
                .pointer("/content/text")
                .or_else(|| update.get("text"))
                .and_then(Value::as_str)
            {
                final_text.push_str(text);
                sink(AgentStreamEvent::MessageDelta {
                    thread_id: thread_id.to_owned(),
                    delta: text.to_owned(),
                });
            }
        }
        "agent_thought_chunk" | "thought_chunk" => {
            if let Some(text) = update
                .pointer("/content/text")
                .or_else(|| update.get("text"))
                .and_then(Value::as_str)
            {
                sink(AgentStreamEvent::ThoughtDelta {
                    thread_id: thread_id.to_owned(),
                    delta: text.to_owned(),
                });
            }
        }
        "plan" => {
            let entries = update
                .get("entries")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| {
                            Some(PlanStep {
                                content: e.get("content")?.as_str()?.to_owned(),
                                status: e
                                    .get("status")
                                    .and_then(Value::as_str)
                                    .unwrap_or("pending")
                                    .to_owned(),
                                priority: e
                                    .get("priority")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned),
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            sink(AgentStreamEvent::PlanUpdated {
                thread_id: thread_id.to_owned(),
                entries,
            });
        }
        "tool_call" => {
            let tool_call_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .unwrap_or("tc_0")
                .to_owned();
            let title = update
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let tool_kind = update
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("other")
                .to_owned();
            let input = update.get("rawInput").cloned().unwrap_or(Value::Null);
            sink(AgentStreamEvent::ToolCallStarted {
                thread_id: thread_id.to_owned(),
                tool_call_id,
                title,
                kind: tool_kind,
                input,
            });
        }
        "tool_call_update" => {
            let tool_call_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .unwrap_or("tc_0")
                .to_owned();
            let status = update
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("in_progress")
                .to_owned();
            let output = update.get("rawOutput").cloned();
            sink(AgentStreamEvent::ToolCallUpdated {
                thread_id: thread_id.to_owned(),
                tool_call_id,
                status,
                output,
            });
            if let Some((resource_uri, widget_kind, tool_result)) =
                try_extract_widget_payload(update)
            {
                sink(AgentStreamEvent::WidgetPayload {
                    thread_id: thread_id.to_owned(),
                    resource_uri,
                    widget_kind,
                    tool_result,
                });
            }
        }
        _ => {}
    }
}

async fn handle_agent_request(
    req: &AcpTurnRequest,
    vault: &Vault,
    method: &str,
    params: &Value,
    approvals: &ApprovalBroker,
) -> Result<Value> {
    match method {
        "session/request_permission" => {
            let title = params
                .pointer("/toolCall/title")
                .and_then(Value::as_str)
                .unwrap_or("Agent permission request");
            let options = params
                .get("options")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let allow_option = options
                .iter()
                .find(|o| {
                    matches!(
                        o.get("kind").and_then(Value::as_str),
                        Some("allow_once" | "allow")
                    )
                })
                .or_else(|| options.first())
                .and_then(|o| o.get("optionId").and_then(Value::as_str))
                .map(str::to_owned);

            let (_rec, decision) = approvals
                .request_and_wait(
                    &req.thread_id,
                    "acp_permission",
                    title,
                    params,
                    APPROVAL_TIMEOUT,
                )
                .await?;

            if decision.approved {
                let chosen = decision
                    .option_id
                    .or(allow_option)
                    .unwrap_or_else(|| "allow_once".into());
                Ok(json!({
                    "outcome": {
                        "outcome": "selected",
                        "optionId": chosen,
                    }
                }))
            } else {
                Ok(json!({
                    "outcome": {
                        "outcome": "cancelled"
                    }
                }))
            }
        }
        "fs/read_text_file" => {
            let raw_path = params
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| OsiError::invalid("Missing path for fs/read_text_file"))?;
            let resolved = resolve_confined_vault_path(vault, raw_path, true)?;
            check_path_allowed_for_provider(
                req.host_tier,
                req.project_tier,
                req.provider,
                &resolved,
            )?;
            let bytes = osi_core::vault::read_regular_nofollow(&resolved, MAX_FS_READ_BYTES)?
                .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "File not found"))?;
            let content = String::from_utf8(bytes)
                .map_err(|_| OsiError::invalid("File is not UTF-8 text"))?;
            Ok(json!({ "content": content }))
        }
        "fs/write_text_file" => {
            let raw_path = params
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| OsiError::invalid("Missing path for fs/write_text_file"))?;
            let content = params
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| OsiError::invalid("Missing content for fs/write_text_file"))?;
            let resolved = resolve_confined_vault_path(vault, raw_path, false)?;
            check_path_allowed_for_provider(
                req.host_tier,
                req.project_tier,
                req.provider,
                &resolved,
            )?;

            let rel = resolved
                .strip_prefix(vault.root())
                .map_err(|_| OsiError::new(ErrorCode::PathTraversal, "Vault path escape"))?
                .to_string_lossy()
                .replace('\\', "/");

            let (_rec, decision) = approvals
                .request_and_wait(
                    &req.thread_id,
                    "acp_permission",
                    &format!("Write file in Study Vault: {rel}"),
                    &json!({
                        "action": "fs/write_text_file",
                        "relativePath": rel,
                        "bytes": content.len(),
                    }),
                    APPROVAL_TIMEOUT,
                )
                .await?;
            if !decision.approved {
                return Err(OsiError::new(
                    ErrorCode::ApprovalRequired,
                    "Human denied file write inside Study Vault",
                ));
            }
            vault.write_atomic(&rel, content.as_bytes())?;
            Ok(json!({}))
        }
        _ => Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Unsupported ACP client method",
        )),
    }
}
