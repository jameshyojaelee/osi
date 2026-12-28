//! Native air-gapped Ollama tool-calling agentic loop (`127.0.0.1:11434/api/chat`).
//!
//! Runs through `osi_platform_core::proxy::execute_ollama_request` (so `StrictOffline` mode
//! remains enforced end-to-end) and executes OSI tools directly via `osi_supervisor::Broker`
//! with `host_launched: true, attested_local_model: true`. Every `osi_act` write/egress step
//! suspends on [`ApprovalBroker`] and consumes a single-use app-bound `ApprovalToken`.

use crate::approvals::ApprovalBroker;
use crate::events::{AgentStreamEvent, EventSink};
use osi_core::canonical::canonical_sha256;
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::vault::Vault;
use osi_core::{ErrorCode, OsiError, Result};
use osi_platform_core::proxy::{
    ALLOWED_OLLAMA_HOST, ALLOWED_OLLAMA_PORT, OllamaApiRequest, ProxyState, ProxyTransport,
    execute_ollama_request,
};
use osi_supervisor::{
    ActOutcome, ActRequest, Broker, JobStore, LiveExecutor, PackCatalog, RunRequest,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

const MAX_AGENT_STEPS: usize = 8;
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct OllamaTurnRequest {
    pub thread_id: String,
    pub model: String,
    pub vault_root: PathBuf,
    pub repo_root: PathBuf,
    pub osi_home: PathBuf,
    pub effective_tier: PrivacyTier,
    pub history: Vec<Value>,
    pub prompt: String,
    pub attached_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OllamaTurnOutcome {
    pub final_text: String,
    pub steps_executed: usize,
}

fn ollama_osi_tools() -> Value {
    json!([
        {
            "type": "function",
            "function": {
                "name": "osi_find",
                "description": "Search installed OpenScienceInfra scientific studios and analysis capabilities.",
                "parameters": {
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": { "type": "string" },
                        "modality": { "type": "string" }
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "osi_run",
                "description": "Execute a read or compute scientific analysis capability through the OSI Broker.",
                "parameters": {
                    "type": "object",
                    "required": ["app", "tool", "args"],
                    "properties": {
                        "app": { "type": "string" },
                        "tool": { "type": "string" },
                        "args": { "type": "object" },
                        "dry_run": { "type": "boolean" }
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "osi_act",
                "description": "Execute a write or egress capability through OSI two-step human approval.",
                "parameters": {
                    "type": "object",
                    "required": ["app", "tool", "args"],
                    "properties": {
                        "app": { "type": "string" },
                        "tool": { "type": "string" },
                        "args": { "type": "object" }
                    }
                }
            }
        }
    ])
}

fn system_prompt(tier: PrivacyTier) -> String {
    let tier_note = match tier {
        PrivacyTier::StrictOffline => {
            "STRICT OFFLINE MODE IS ACTIVE. Never propose external uploads or cloud transfers. Keep all analysis strictly local inside the Study Vault."
        }
        PrivacyTier::SummaryOnly => {
            "Summary-Only privacy tier is active. Raw pixels and identifying filenames stay on device unless explicitly approved."
        }
        PrivacyTier::OpenLocalDefault => "Open Local Default privacy tier is active.",
    };
    format!(
        "You are the OpenScienceInfra Lab Partner running locally on attested Ollama. {tier_note} \
         Never fabricate calibration values (um_per_px must be measured or refused, never 1.0) \
         and never count technical replicates toward biological n."
    )
}

pub async fn run_ollama_turn<T: ProxyTransport>(
    req: OllamaTurnRequest,
    transport: &T,
    approvals: ApprovalBroker,
    sink: EventSink,
) -> Result<OllamaTurnOutcome> {
    let proxy = ProxyState::new();
    proxy.apply_policy(&PrivacyShield::new(req.effective_tier));

    let mut messages: Vec<Value> = vec![json!({
        "role": "system",
        "content": system_prompt(req.effective_tier),
    })];
    messages.extend(req.history.clone());

    let user_content = if req.attached_paths.is_empty() {
        req.prompt.clone()
    } else {
        format!(
            "{}\n\nAttached Study Vault references: {}",
            req.prompt,
            req.attached_paths.join(", ")
        )
    };
    messages.push(json!({ "role": "user", "content": user_content }));

    let tools = ollama_osi_tools();
    let mut final_text = String::new();
    let mut steps_executed = 0usize;

    for step in 0..MAX_AGENT_STEPS {
        steps_executed = step + 1;
        let body = serde_json::to_string(&json!({
            "model": req.model,
            "stream": false,
            "messages": messages,
            "tools": tools,
        }))?;
        let api_req = OllamaApiRequest {
            url: format!("http://{ALLOWED_OLLAMA_HOST}:{ALLOWED_OLLAMA_PORT}/api/chat"),
            method: "POST".into(),
            headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
            body: Some(body),
            body_base64: None,
        };
        let resp = execute_ollama_request(&proxy, transport, &api_req).await?;
        if !(200..300).contains(&resp.status) {
            return Err(OsiError::new(
                ErrorCode::SubprocessError,
                "Local Ollama returned a non-success HTTP status",
            ));
        }

        let parsed: Value = serde_json::from_str(&resp.text).map_err(|_| {
            OsiError::new(ErrorCode::SubprocessError, "Invalid JSON from local Ollama")
        })?;
        let msg = parsed.get("message").cloned().unwrap_or(Value::Null);
        let content = msg
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !content.is_empty() {
            if !final_text.is_empty() {
                final_text.push('\n');
            }
            final_text.push_str(&content);
            sink(AgentStreamEvent::MessageDelta {
                thread_id: req.thread_id.clone(),
                delta: content,
            });
        }

        let tool_calls = msg
            .get("tool_calls")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        messages.push(msg);

        if tool_calls.is_empty() {
            break;
        }

        for (idx, tc) in tool_calls.iter().enumerate() {
            let fn_name = tc
                .pointer("/function/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let fn_args = tc
                .pointer("/function/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let tool_call_id = format!("oll_{step}_{idx}");

            sink(AgentStreamEvent::ToolCallStarted {
                thread_id: req.thread_id.clone(),
                tool_call_id: tool_call_id.clone(),
                title: fn_name.to_owned(),
                kind: "osi_tool".into(),
                input: fn_args.clone(),
            });

            let tool_output =
                execute_local_osi_tool(&req, fn_name, &fn_args, &approvals).await;
            let (status_str, payload_val) = match tool_output {
                Ok(v) => ("completed".to_owned(), v),
                Err(e) => (
                    "failed".to_owned(),
                    json!({ "error": e.code, "message": e.message }),
                ),
            };

            sink(AgentStreamEvent::ToolCallUpdated {
                thread_id: req.thread_id.clone(),
                tool_call_id,
                status: status_str,
                output: Some(payload_val.clone()),
            });

            messages.push(json!({
                "role": "tool",
                "content": serde_json::to_string(&payload_val)?,
            }));
        }
    }

    Ok(OllamaTurnOutcome {
        final_text,
        steps_executed,
    })
}

async fn execute_local_osi_tool(
    req: &OllamaTurnRequest,
    tool_name: &str,
    args: &Value,
    approvals: &ApprovalBroker,
) -> Result<Value> {
    let vault = Vault::new(&req.vault_root)?;
    let catalog = PackCatalog::load_with_osi_home(&req.repo_root, Some(&req.osi_home))?;
    let jobs = JobStore::open(vault.root())?;
    let executor = LiveExecutor::new(catalog.clone(), Duration::from_secs(60));
    let mut broker = Broker::with_executor(vault, catalog, jobs, executor, req.effective_tier);
    if req.effective_tier == PrivacyTier::StrictOffline {
        broker.set_force_offline_worker_env(true);
    }

    match tool_name {
        "osi_find" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let modality = args.get("modality").and_then(Value::as_str);
            let matches = broker.catalog().find(query, modality, 10);
            Ok(serde_json::to_value(matches)?)
        }
        "osi_run" => {
            let app = args
                .get("app")
                .and_then(Value::as_str)
                .ok_or_else(|| OsiError::invalid("osi_run requires app"))?;
            let tool = args
                .get("tool")
                .and_then(Value::as_str)
                .ok_or_else(|| OsiError::invalid("osi_run requires tool"))?;
            let tool_args = args.get("args").cloned().unwrap_or_else(|| json!({}));
            let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            let env = broker.run(RunRequest {
                session_id: req.thread_id.clone(),
                app: app.into(),
                tool: tool.into(),
                args: tool_args,
                input_id: None,
                design: None,
                inferential: false,
                require_calibration: false,
                dry_run,
                host_launched: true,
                attested_local_model: true,
                target_path: None,
            })?;
            Ok(serde_json::to_value(env)?)
        }
        "osi_act" => {
            let app = args
                .get("app")
                .and_then(Value::as_str)
                .ok_or_else(|| OsiError::invalid("osi_act requires app"))?;
            let tool = args
                .get("tool")
                .and_then(Value::as_str)
                .ok_or_else(|| OsiError::invalid("osi_act requires tool"))?;
            let tool_args = args.get("args").cloned().unwrap_or_else(|| json!({}));

            let planned = broker.act(ActRequest {
                session_id: req.thread_id.clone(),
                app: app.into(),
                tool: tool.into(),
                args: tool_args.clone(),
                plan_id: None,
                approval_token: None,
                host_launched: true,
                attested_local_model: true,
                target_path: None,
            })?;

            match planned {
                ActOutcome::PlanRequired { plan, args_sha256 } => {
                    let (_rec, decision) = approvals
                        .request_and_wait(
                            &req.thread_id,
                            "osi_act_plan",
                            &format!("Approve {app}.{tool}"),
                            &json!({
                                "planId": plan.plan_id,
                                "app": app,
                                "tool": tool,
                                "argsSha256": args_sha256,
                                "diff": plan.diff,
                            }),
                            APPROVAL_TIMEOUT,
                        )
                        .await?;
                    if !decision.approved {
                        return Err(OsiError::new(
                            ErrorCode::ApprovalRequired,
                            "Human denied OSI action plan",
                        ));
                    }
                    let computed = canonical_sha256(&tool_args)?;
                    if computed != args_sha256 {
                        return Err(OsiError::new(
                            ErrorCode::PrivacyDenied,
                            "Arguments digest changed before approval consumption",
                        ));
                    }
                    let token =
                        broker
                            .jobs()
                            .issue_app_approval(app, tool, &computed, None, 60)?;
                    let executed = broker.act(ActRequest {
                        session_id: req.thread_id.clone(),
                        app: app.into(),
                        tool: tool.into(),
                        args: tool_args,
                        plan_id: Some(plan.plan_id),
                        approval_token: Some(token),
                        host_launched: true,
                        attested_local_model: true,
                        target_path: None,
                    })?;
                    Ok(serde_json::to_value(executed)?)
                }
                ActOutcome::Executed { envelope } => Ok(serde_json::to_value(envelope)?),
            }
        }
        _ => Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "Unsupported local OSI tool",
        )),
    }
}
