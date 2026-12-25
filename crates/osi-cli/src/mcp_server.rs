//! 8-tool Meta-MCP STDIO/HTTP server + `--pin <slugs>` typed tool mode.
//!
//! Stdout is strictly reserved for line-delimited JSON-RPC 2.0 responses; all logs go to stderr.

pub use crate::connect::parse_pinned_slugs;
use crate::{mcp_apps, resolve_repo_root};
use osi_core::canonical::{canonical_sha256, uuid_v7};
use osi_core::handoff::accept_handoff;
use osi_core::ledger::{generate_methods_summary, verify_chain};
use osi_core::manifest::{parse_registry, TrustedKeys};
use osi_core::privacy::PrivacyTier;
use osi_core::schema_gate::StrikeTracker;
use osi_core::vault::STUDIO_FOLDERS;
use osi_core::{ErrorCode, OsiError, Result};
use osi_supervisor::{
    current_platform_key, default_osi_home, ActOutcome, ActRequest, Broker, DynamicStore,
    HttpMcpServer, LiveExecutor, RunRequest, SniffOptions, StorePackage, ToolExecutor,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

const MAX_WAIT_SECONDS: u64 = 40;
const META_TOOL_COUNT: usize = 8;

#[derive(Debug, Clone)]
pub struct McpServerOptions {
    pub vault_root: PathBuf,
    pub repo_root: PathBuf,
    pub privacy: PrivacyTier,
    pub pinned_slugs: Vec<String>,
    pub allowed_roots: Vec<PathBuf>,
    pub host_launched: bool,
    pub attested_local_model: bool,
    pub session_id: String,
    pub registry_path: Option<PathBuf>,
    pub trusted_keys_path: Option<PathBuf>,
    pub bundle_dir: Option<PathBuf>,
    pub osi_home: Option<PathBuf>,
}

impl Default for McpServerOptions {
    fn default() -> Self {
        Self {
            vault_root: osi_core::vault::default_vault_root(),
            repo_root: resolve_repo_root(None),
            privacy: PrivacyTier::SummaryOnly,
            pinned_slugs: Vec::new(),
            allowed_roots: Vec::new(),
            host_launched: true,
            attested_local_model: false,
            session_id: format!("mcp_{}", uuid_v7()),
            registry_path: std::env::var_os("OSI_REGISTRY_PATH").map(PathBuf::from),
            trusted_keys_path: std::env::var_os("OSI_TRUSTED_KEYS_PATH").map(PathBuf::from),
            bundle_dir: std::env::var_os("OSI_BUNDLE_DIR").map(PathBuf::from),
            osi_home: std::env::var_os("OSI_HOME").map(PathBuf::from),
        }
    }
}

struct MetaToolDef {
    name: &'static str,
    description: &'static str,
    annotations: Value,
    input_schema: Value,
}

fn meta_tool_defs() -> Vec<MetaToolDef> {
    vec![
        MetaToolDef {
            name: "osi_inspect",
            description: "Sniff files and register inputId.",
            annotations: json!({ "readOnlyHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1 },
                    "roots": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "maxDepth": { "type": "integer", "minimum": 1, "maximum": 16 }
                }
            }),
        },
        MetaToolDef {
            name: "osi_find",
            description: "Find packs, schemas, and rules.",
            annotations: json!({ "readOnlyHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "modality": { "type": "string" },
                    "installedOnly": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 20 }
                }
            }),
        },
        MetaToolDef {
            name: "osi_run",
            description: "Run read/compute pack tool.",
            annotations: json!({ "readOnlyHint": false }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["app", "tool", "args"],
                "properties": {
                    "app": { "type": "string", "minLength": 1 },
                    "tool": { "type": "string", "minLength": 1 },
                    "args": {
                        "type": "object",
                        "additionalProperties": false,
                        "patternProperties": { "^": {} }
                    },
                    "inputId": { "type": "string" },
                    "designRef": { "type": "string" },
                    "dryRun": { "type": "boolean" }
                }
            }),
        },
        MetaToolDef {
            name: "osi_act",
            description: "Run write/egress tool via approval.",
            annotations: json!({ "readOnlyHint": false, "destructiveHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["app", "tool"],
                "properties": {
                    "app": { "type": "string", "minLength": 1 },
                    "tool": { "type": "string", "minLength": 1 },
                    "args": {
                        "type": "object",
                        "additionalProperties": false,
                        "patternProperties": { "^": {} }
                    },
                    "planId": { "type": "string" },
                    "approvalToken": { "type": "string" }
                }
            }),
        },
        MetaToolDef {
            name: "osi_job",
            description: "Manage detached jobs.",
            annotations: json!({ "readOnlyHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["status", "wait", "result", "cancel", "resume", "list"] },
                    "jobId": { "type": "string" },
                    "waitSeconds": { "type": "integer", "minimum": 0, "maximum": 40 }
                }
            }),
        },
        MetaToolDef {
            name: "osi_vault",
            description: "Inspect vault summaries and lineage.",
            annotations: json!({ "readOnlyHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "target"],
                "properties": {
                    "action": { "type": "string", "enum": ["list", "read_summary", "provenance", "lineage", "handoff", "read_untrusted_text"] },
                    "target": { "type": "string", "minLength": 1 }
                }
            }),
        },
        MetaToolDef {
            name: "osi_open_gui",
            description: "Open app at vault path or runId.",
            annotations: json!({ "readOnlyHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["app", "target"],
                "properties": {
                    "app": { "type": "string", "minLength": 1 },
                    "target": { "type": "string", "minLength": 1 },
                    "step": { "type": "string" }
                }
            }),
        },
        MetaToolDef {
            name: "osi_install",
            description: "Verify and install signed pack.",
            annotations: json!({ "readOnlyHint": false, "destructiveHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["app"],
                "properties": {
                    "app": { "type": "string", "minLength": 1 },
                    "version": { "type": "string" },
                    "approvalToken": { "type": "string" }
                }
            }),
        },
    ]
}

/// Deterministic conservative token count estimator (3 bytes/token, matching `osi-eval-routing`).
pub fn estimate_json_tokens(value: &Value) -> usize {
    let text = serde_json::to_string(value).unwrap_or_default();
    text.len().div_ceil(3)
}

pub struct McpServer<E: ToolExecutor = LiveExecutor> {
    broker: Broker<E>,
    options: McpServerOptions,
    meta_schemas: BTreeMap<String, Value>,
    pinned_tools: BTreeMap<String, (String, String, String, Value)>,
    meta_strikes: StrikeTracker,
}

impl McpServer<LiveExecutor> {
    pub fn open(options: McpServerOptions) -> Result<Self> {
        let osi_home = options
            .osi_home
            .clone()
            .or_else(|| default_osi_home().ok());
        let vault = osi_core::vault::Vault::new(&options.vault_root)?;
        let catalog = osi_supervisor::PackCatalog::load_with_osi_home(
            &options.repo_root,
            osi_home.as_deref(),
        )?;
        let jobs = osi_supervisor::JobStore::open(vault.root())?;
        let executor = LiveExecutor::new(catalog.clone(), std::time::Duration::from_secs(30));
        let broker = Broker::with_executor(vault, catalog, jobs, executor, options.privacy);
        Self::new(broker, options)
    }
}

impl<E: ToolExecutor> McpServer<E> {
    pub fn new(broker: Broker<E>, options: McpServerOptions) -> Result<Self> {
        let mut meta_schemas = BTreeMap::new();
        for def in meta_tool_defs() {
            meta_schemas.insert(def.name.to_owned(), def.input_schema);
        }

        let mut pinned_tools = BTreeMap::new();
        for raw_slug in &options.pinned_slugs {
            let slug = raw_slug.trim();
            if slug.is_empty() {
                continue;
            }
            let pack = broker.catalog().get(slug)?;
            for (tool_name, cap) in &pack.capabilities_by_tool {
                let exposed = format!("{slug}__{tool_name}");
                let mut schema = cap.input_schema.clone();
                if matches!(cap.effect.as_str(), "write" | "egress") {
                    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut)
                    {
                        props
                            .entry("planId".to_owned())
                            .or_insert_with(|| json!({ "type": "string" }));
                        props
                            .entry("approvalToken".to_owned())
                            .or_insert_with(|| json!({ "type": "string" }));
                    }
                }
                pinned_tools.insert(
                    exposed,
                    (slug.to_owned(), tool_name.clone(), cap.effect.clone(), schema),
                );
            }
        }

        Ok(Self {
            broker,
            options,
            meta_schemas,
            pinned_tools,
            meta_strikes: StrikeTracker::default(),
        })
    }

    pub fn broker(&self) -> &Broker<E> {
        &self.broker
    }

    pub fn broker_mut(&mut self) -> &mut Broker<E> {
        &mut self.broker
    }

    pub fn meta_tool_count() -> usize {
        META_TOOL_COUNT
    }

    pub fn tools_list_payload(&self) -> Value {
        let mut tools: Vec<Value> = meta_tool_defs()
            .into_iter()
            .map(|d| {
                let mut tool = json!({
                    "name": d.name,
                    "description": d.description,
                    "annotations": d.annotations,
                    "inputSchema": d.input_schema
                });
                if d.name == "osi_open_gui" {
                    tool["_meta"] = mcp_apps::tool_meta();
                }
                tool
            })
            .collect();

        for (exposed, (slug, tool_name, effect, schema)) in &self.pinned_tools {
            let desc = self
                .broker
                .catalog()
                .get(slug)
                .ok()
                .and_then(|p| p.capability(tool_name).ok())
                .map(|c| c.description.clone())
                .unwrap_or_else(|| format!("{slug} {tool_name}"));
            let read_only = effect == "read";
            let destructive = matches!(effect.as_str(), "write" | "egress");
            tools.push(json!({
                "name": exposed,
                "description": desc,
                "annotations": {
                    "readOnlyHint": read_only,
                    "destructiveHint": destructive
                },
                "inputSchema": schema
            }));
        }

        json!({ "tools": tools })
    }

    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: Value = match parse_json_no_duplicate_keys(trimmed) {
            Ok(v) => v,
            Err(_) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Parse error" }
                }));
            }
        };
        self.handle_request(req)
    }

    pub fn handle_request(&mut self, req: Value) -> Option<Value> {
        let Some(req_obj) = req.as_object() else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request" }
            }));
        };
        let id = req_obj.get("id").cloned();
        if req_obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": { "code": -32600, "message": "Invalid Request: jsonrpc must be \"2.0\"" }
            }));
        }
        let method = req_obj.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req_obj.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications have no "id"
        if id.is_none() {
            if method == "notifications/initialized" {
                eprintln!("[osi-mcp] client initialized");
            }
            return None;
        }
        let id = id.unwrap_or(Value::Null);

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "extensions": mcp_apps::extension_capability(),
                        "experimental": mcp_apps::extension_capability()
                    },
                    "serverInfo": {
                        "name": "openscienceinfra",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" | "shutdown" => {
                if let Err(err) = validate_closed_params(&params, &[]) {
                    return Some(jsonrpc_error(id, -32602, &err));
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "ok": true }
                })
            }
            "tools/list" => {
                if let Err(err) = validate_closed_params(&params, &["cursor"]) {
                    return Some(jsonrpc_error(id, -32602, &err));
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": self.tools_list_payload()
                })
            }
            "tools/call" => self.handle_tools_call(id, &params),
            "resources/list" => {
                if let Err(err) = validate_closed_params(&params, &["cursor"]) {
                    return Some(jsonrpc_error(id, -32602, &err));
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": mcp_apps::resources_list()
                })
            }
            "resources/read" => {
                if let Err(err) = validate_closed_params(&params, &["uri"]) {
                    return Some(jsonrpc_error(id, -32602, &err));
                }
                handle_resources_read(id, &params)
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "Method not found" }
            }),
        };
        Some(resp)
    }

    fn handle_tools_call(&mut self, id: Value, params: &Value) -> Value {
        if let Err(err) = validate_closed_params(params, &["name", "arguments"]) {
            return jsonrpc_error(id, -32602, &err);
        }
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            let err = OsiError::new(ErrorCode::MissingRequiredArgument, "Missing tool name");
            return jsonrpc_error(id, -32602, &err);
        };
        let args = match params.get("arguments") {
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                let err = OsiError::new(
                    ErrorCode::InvalidArgument,
                    "tools/call arguments must be a JSON object",
                );
                return jsonrpc_error(id, -32602, &err);
            }
            None => json!({}),
        };

        if let Some(schema) = self.meta_schemas.get(name).cloned() {
            let sess = self.options.session_id.clone();
            if let Err(err) = self
                .meta_strikes
                .validate(&sess, "osi-mcp", name, &schema, &args)
            {
                return tool_error_result(id, &err);
            }
            let res = match name {
                "osi_inspect" => self.call_inspect(&args),
                "osi_find" => self.call_find(&args),
                "osi_run" => self.call_run(&args),
                "osi_act" => self.call_act(&args),
                "osi_job" => self.call_job(&args),
                "osi_vault" => self.call_vault(&args),
                "osi_open_gui" => self.call_open_gui(&args),
                "osi_install" => self.call_install(&args),
                _ => Err(OsiError::new(ErrorCode::NotFound, "Unknown Meta-MCP tool")),
            };
            return match res {
                Ok(val) => {
                    let is_dry_run = name == "osi_run"
                        && args.get("dryRun").and_then(Value::as_bool) == Some(true);
                    let is_plan_only = name == "osi_act"
                        && val.get("status").and_then(Value::as_str) == Some("approval_required");
                    if !is_dry_run && !is_plan_only {
                        self.meta_strikes.record_success(&sess, "osi-mcp", name);
                    }
                    if name == "osi_open_gui" {
                        return open_gui_result(id, val);
                    }
                    tool_ok_result(id, val)
                }
                Err(err) => {
                    let tracked = if err.strike_count.is_some() {
                        err
                    } else {
                        self.meta_strikes.record_failure_with_args(
                            &sess,
                            "osi-mcp",
                            name,
                            Some(&args),
                            err,
                        )
                    };
                    tool_error_result(id, &tracked)
                }
            };
        }

        if let Some((slug, tool_name, effect, _)) = self.pinned_tools.get(name).cloned() {
            let res = if matches!(effect.as_str(), "write" | "egress") {
                let mut tool_args = args;
                let mut plan_id: Option<String> = None;
                let mut approval_token: Option<String> = None;
                let orig_props = self
                    .broker
                    .catalog()
                    .get(&slug)
                    .ok()
                    .and_then(|p| p.capability(&tool_name).ok().cloned())
                    .and_then(|c| c.input_schema.get("properties").cloned());
                let has_orig = |k: &str| {
                    orig_props
                        .as_ref()
                        .and_then(Value::as_object)
                        .is_some_and(|p| p.contains_key(k))
                };
                if let Some(obj) = tool_args.as_object_mut() {
                    if let Some(val) = obj.get("planId").and_then(Value::as_str) {
                        plan_id = Some(val.to_owned());
                        if !has_orig("planId") {
                            obj.remove("planId");
                        }
                    }
                    if let Some(val) = obj.get("approvalToken").and_then(Value::as_str) {
                        approval_token = Some(val.to_owned());
                        if !has_orig("approvalToken") {
                            obj.remove("approvalToken");
                        }
                    }
                }
                self.execute_broker_act(&slug, &tool_name, tool_args, plan_id, approval_token)
            } else {
                let mut tool_args = args;
                let mut design_ref: Option<String> = None;
                if let Ok(pack) = self.broker.catalog().get(&slug) {
                    if let Ok(cap) = pack.capability(&tool_name) {
                        let props = cap.input_schema.get("properties").and_then(Value::as_object);
                        if let Some(obj) = tool_args.as_object_mut() {
                            for key in ["designRef", "design_ref"] {
                                if let Some(val) = obj.get(key).and_then(Value::as_str) {
                                    design_ref = Some(val.to_owned());
                                    if !props.is_some_and(|p| p.contains_key(key)) {
                                        obj.remove(key);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                self.execute_broker_run(
                    &slug,
                    &tool_name,
                    tool_args,
                    None,
                    design_ref.as_deref(),
                    false,
                )
            };
            return match res {
                Ok(val) => tool_ok_result(id, val),
                Err(err) => tool_error_result(id, &err),
            };
        }

        let err = OsiError::new(ErrorCode::UnknownArgument, "Tool is not in Meta-MCP or pinned allowlist");
        jsonrpc_error(id, -32602, &err)
    }

    fn enforce_strict_offline_client(&self, target_path: Option<&Path>) -> Result<()> {
        let extra_clinical = if target_path.is_some_and(is_clinical_wsi_extension) {
            PrivacyTier::StrictOffline
        } else {
            PrivacyTier::OpenLocalDefault
        };
        let shield = osi_core::privacy::PrivacyShield::effective(
            &[self.options.privacy, extra_clinical],
            target_path,
        );
        shield.check_client(self.options.host_launched, self.options.attested_local_model)
    }

    fn call_inspect(&self, args: &Value) -> Result<Value> {
        self.enforce_strict_offline_client(None)?;

        let path_str = args["path"].as_str().unwrap_or("");
        let raw_target = PathBuf::from(path_str);
        let target = if raw_target.is_relative() {
            self.options.vault_root.join(&raw_target)
        } else {
            raw_target
        };

        let base_roots: Vec<PathBuf> = if self.options.allowed_roots.is_empty() {
            vec![self.options.vault_root.clone()]
        } else {
            self.options.allowed_roots.clone()
        };
        let canon_bases: Vec<PathBuf> = base_roots
            .iter()
            .filter_map(|r| {
                crate::connect::reject_symlinks_in_path(r).ok()?;
                r.canonicalize().ok()
            })
            .collect();

        let effective_roots = if let Some(arr) = args.get("roots").and_then(Value::as_array) {
            let mut requested = Vec::new();
            for r_str in arr.iter().filter_map(Value::as_str) {
                let rp = PathBuf::from(r_str);
                let resolved_r = if rp.is_relative() {
                    self.options.vault_root.join(&rp)
                } else {
                    rp
                };
                crate::connect::reject_symlinks_in_path(&resolved_r)?;
                let canon_r = resolved_r.canonicalize().map_err(|_| {
                    OsiError::new(ErrorCode::PathTraversal, "Requested root not found or inaccessible")
                })?;
                if !canon_bases.iter().any(|b| canon_r.starts_with(b)) {
                    return Err(OsiError::new(
                        ErrorCode::PathTraversal,
                        "Requested inspect root is outside allowed roots",
                    ));
                }
                requested.push(canon_r);
            }
            if requested.is_empty() {
                base_roots
            } else {
                requested
            }
        } else {
            base_roots
        };

        let max_depth = args
            .get("maxDepth")
            .and_then(Value::as_u64)
            .map(|d| d as usize)
            .unwrap_or(8);

        let (input_id, report) = self.broker.inspect_and_register(
            &target,
            &effective_roots,
            SniffOptions {
                max_depth,
                ..SniffOptions::default()
            },
        )?;

        let effective = osi_core::privacy::PrivacyShield::effective(
            &[self.options.privacy, report.privacy_floor],
            None,
        );
        let allow_raw_names = effective.tier == PrivacyTier::OpenLocalDefault;

        Ok(json!({
            "inputId": input_id,
            "assetId": report.asset_id,
            "totalFiles": report.total_files,
            "modalities": report.modalities,
            "recommendedApps": report.recommended_apps,
            "privacyFloor": report.privacy_floor,
            "files": report.files.iter().map(|f| {
                let mut entry = json!({
                    "assetId": osi_core::privacy::asset_id(),
                    "modality": f.modality,
                    "mimeType": f.mime_type,
                    "sizeBytes": f.size_bytes,
                    "sha256": f.sha256,
                    "headerValid": f.header_valid,
                    "clinicalWsi": f.clinical_wsi,
                    "recommendedApps": f.recommended_apps
                });
                if allow_raw_names {
                    entry["relPath"] = Value::String(f.rel_path.clone());
                }
                entry
            }).collect::<Vec<_>>()
        }))
    }

    fn call_find(&mut self, args: &Value) -> Result<Value> {
        let _ = self.broker.reload_catalog();
        let query = args["query"].as_str().unwrap_or("");
        let modality = args.get("modality").and_then(Value::as_str);
        let installed_only = args
            .get("installedOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(5) as usize;
        let osi_home = self
            .options
            .osi_home
            .clone()
            .or_else(|| default_osi_home().ok());

        let raw_matches = self.broker.catalog().find(query, modality, limit.max(1) * 2);
        let mut matches = Vec::new();
        for m in raw_matches {
            let mut preflight = self.broker.catalog().preflight(&m.app).ok();
            if let Some(p) = preflight.as_mut() {
                p.checked_paths.clear();
                p.resolved_binary = None;
            }
            let bundle_active = osi_home
                .as_ref()
                .is_some_and(|h| crate::active_installed_app_dir(h, &m.app).is_some());
            if installed_only
                && !bundle_active
                && preflight
                    .as_ref()
                    .is_some_and(|p| p.status != osi_supervisor::PreflightStatus::Ready)
            {
                continue;
            }
            let pack = self.broker.catalog().get(&m.app).ok();
            let is_first_party = pack.is_some_and(|p| p.is_verified_first_party());
            let mut top_cap_schema = m.top_capability_schema;
            if let Some(desc) = top_cap_schema
                .as_mut()
                .and_then(Value::as_object_mut)
                .and_then(|o| o.get_mut("description"))
            {
                if let Some(s) = desc.as_str() {
                    *desc = Value::String(sanitize_untrusted_text(s, 400));
                }
            }
            let example = if is_first_party {
                pack.and_then(|p| p.skill_digest.as_ref())
                    .and_then(|d| d.get("workflows"))
                    .and_then(Value::as_array)
                    .and_then(|w| w.first())
                    .and_then(|w| w.get("example"))
                    .map(|v| sanitize_json_strings(v, 300))
            } else {
                None
            };
            let top_skill_rules: Vec<Value> = if is_first_party {
                m.top_skill_rules
                    .into_iter()
                    .map(|v| sanitize_json_strings(&v, 240))
                    .collect()
            } else {
                Vec::new()
            };
            let widgets = mcp_apps::widgets_for_app(&m.app);
            let mut found = json!({
                "app": m.app,
                "name": sanitize_untrusted_text(&m.name, 120),
                "version": m.version,
                "tier": m.tier,
                "discipline": m.discipline,
                "score": m.score,
                "capabilities": m.capabilities,
                "topCapabilitySchema": top_cap_schema,
                "example": example,
                "topSkillRules": top_skill_rules,
                "preflight": preflight
            });
            if !is_first_party {
                found["untrustedMetadata"] = Value::Bool(true);
            }
            if !widgets.is_empty() {
                found["widgets"] = json!(widgets);
            }
            matches.push(found);
            if matches.len() >= limit {
                break;
            }
        }
        Ok(json!({ "matches": matches }))
    }

    fn call_run(&mut self, args: &Value) -> Result<Value> {
        let app = args["app"].as_str().unwrap_or("");
        let tool = args["tool"].as_str().unwrap_or("");
        let tool_args = args["args"].clone();
        let input_id = args.get("inputId").and_then(Value::as_str).map(str::to_owned);
        let design_ref = args.get("designRef").and_then(Value::as_str);
        let dry_run = args.get("dryRun").and_then(Value::as_bool).unwrap_or(false);
        self.execute_broker_run(app, tool, tool_args, input_id, design_ref, dry_run)
    }

    fn execute_broker_run(
        &mut self,
        app: &str,
        tool: &str,
        tool_args: Value,
        input_id: Option<String>,
        design_ref: Option<&str>,
        dry_run: bool,
    ) -> Result<Value> {
        let pack = self.broker.catalog().get(app)?.clone();
        let cap = pack.capability(tool)?.clone();

        if matches!(cap.effect.as_str(), "write" | "egress") {
            return Err(OsiError::new(
                ErrorCode::InvalidArgument,
                "Mutating or egress capabilities must be invoked through osi_act",
            ));
        }

        let (design, design_resolved_path) = if let Some(dref) = design_ref {
            let path = self.broker.vault().resolve_existing(dref)?;
            let bytes = fs::read(&path)?;
            (Some(serde_json::from_slice::<Value>(&bytes)?), Some(path))
        } else {
            (None, None)
        };

        let requires_design_for_tool = is_inferential_capability(app, tool, &pack.schemas_doc);
        let inferential = design.is_some() || requires_design_for_tool;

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
        let require_calibration = consumes_requires_cal && schema_has_cal && !dry_run;

        let target_path = extract_target_path_for_privacy(&tool_args);
        let mut clinical_wsi = target_path.as_deref().is_some_and(is_clinical_wsi_extension)
            || args_reference_clinical_vault_target(self.broker.vault(), &tool_args);

        if let Some(ref id) = input_id {
            let handle = self.broker.jobs().resolve_input(id)?;
            if handle.payload.get("privacyFloor").and_then(Value::as_str) == Some("strict_offline") {
                clinical_wsi = true;
            }
            if let Some(files) = handle.payload.get("files").and_then(Value::as_array) {
                for f in files {
                    if f.get("clinicalWsi").and_then(Value::as_bool) == Some(true)
                        || f.get("relPath")
                            .and_then(Value::as_str)
                            .is_some_and(|p| is_clinical_wsi_extension(Path::new(p)))
                    {
                        clinical_wsi = true;
                    }
                }
            }
        }

        let extra_clinical = if clinical_wsi {
            PrivacyTier::StrictOffline
        } else {
            PrivacyTier::OpenLocalDefault
        };
        let shield = osi_core::privacy::PrivacyShield::effective(
            &[self.options.privacy, pack.privacy_floor, extra_clinical],
            target_path.as_deref(),
        );
        shield.check_client(self.options.host_launched, self.options.attested_local_model)?;

        // Check if multi-item batch should be detached into a durable job
        if !dry_run {
            let batch_items = detect_batch_items(&self.broker, &cap.batch_mode, &tool_args, input_id.as_deref())?;
            if batch_items.len() > 1 {
                osi_core::schema_gate::validate_args(&cap.input_schema, &tool_args)?;
                if let Some(ref design_val) = design {
                    osi_core::design::validate_design(design_val, inferential)?;
                } else if inferential {
                    return Err(OsiError::new(
                        ErrorCode::DesignUnconfirmed,
                        "Confirmed design.v1 is required before inferential analysis",
                    ));
                }
                let job = self
                    .broker
                    .enqueue_batch_job(app, tool, &tool_args, &batch_items, 1)?;
                write_job_meta_sidecar(
                    self.broker.vault().root(),
                    &job.job_id,
                    &json!({
                        "design": design,
                        "inputId": input_id,
                        "inferential": inferential,
                        "requireCalibration": require_calibration,
                        "attestedLocalModel": self.options.attested_local_model
                    }),
                )?;
                let _ = spawn_detached_job_worker(
                    &job.job_id,
                    self.broker.vault().root(),
                    &self.options.repo_root,
                    &self.options,
                    design_resolved_path.as_deref(),
                    input_id.as_deref(),
                    &self.broker,
                );
                return Ok(json!({
                    "detached": true,
                    "jobId": job.job_id,
                    "status": job.status,
                    "progressTotal": job.progress_total
                }));
            }
        }

        let env = self.broker.run(RunRequest {
            session_id: self.options.session_id.clone(),
            app: app.to_owned(),
            tool: tool.to_owned(),
            args: tool_args,
            input_id,
            design,
            inferential,
            require_calibration,
            dry_run,
            host_launched: self.options.host_launched,
            attested_local_model: self.options.attested_local_model,
            target_path,
        })?;
        serde_json::to_value(env).map_err(Into::into)
    }

    fn call_act(&mut self, args: &Value) -> Result<Value> {
        let app = args["app"].as_str().unwrap_or("");
        let tool = args["tool"].as_str().unwrap_or("");
        let tool_args = args.get("args").cloned().unwrap_or_else(|| json!({}));
        let plan_id = args.get("planId").and_then(Value::as_str).map(str::to_owned);
        let approval_token = args
            .get("approvalToken")
            .and_then(Value::as_str)
            .map(str::to_owned);
        self.execute_broker_act(app, tool, tool_args, plan_id, approval_token)
    }

    fn execute_broker_act(
        &mut self,
        app: &str,
        tool: &str,
        tool_args: Value,
        plan_id: Option<String>,
        approval_token: Option<String>,
    ) -> Result<Value> {
        let target_path = extract_target_path_for_privacy(&tool_args);
        self.enforce_strict_offline_client(target_path.as_deref())?;
        if args_reference_clinical_vault_target(self.broker.vault(), &tool_args) {
            osi_core::privacy::PrivacyShield::new(PrivacyTier::StrictOffline)
                .check_client(self.options.host_launched, self.options.attested_local_model)?;
        }

        let outcome = self.broker.act(ActRequest {
            session_id: self.options.session_id.clone(),
            app: app.to_owned(),
            tool: tool.to_owned(),
            args: tool_args,
            plan_id,
            approval_token,
            host_launched: self.options.host_launched,
            attested_local_model: self.options.attested_local_model,
            target_path,
        })?;

        match outcome {
            ActOutcome::PlanRequired { plan, args_sha256 } => Ok(json!({
                "status": "approval_required",
                "planId": plan.plan_id,
                "argsSha256": args_sha256,
                "diff": plan.diff,
                "expiresAt": plan.expires_at
            })),
            ActOutcome::Executed { envelope } => serde_json::to_value(envelope).map_err(Into::into),
        }
    }

    fn job_privacy_shield(
        &self,
        job: &osi_supervisor::JobRecord,
        items: &[osi_supervisor::JobItemRecord],
    ) -> osi_core::privacy::PrivacyShield {
        let pack_floor = self
            .broker
            .catalog()
            .get(&job.app)
            .map(|p| p.privacy_floor)
            .unwrap_or(PrivacyTier::OpenLocalDefault);
        let parsed_args = serde_json::from_str::<Value>(&job.args_json).ok();
        let any_clinical = items.iter().any(|it| {
            let p = Path::new(&it.item_key);
            is_clinical_wsi_extension(p)
                || path_str_is_clinical_in_vault(self.broker.vault(), &it.item_key)
        }) || parsed_args.as_ref().is_some_and(|a| {
            extract_target_path_for_privacy(a)
                .as_deref()
                .is_some_and(is_clinical_wsi_extension)
                || args_reference_clinical_vault_target(self.broker.vault(), a)
        });
        let item_floor = if any_clinical {
            PrivacyTier::StrictOffline
        } else {
            PrivacyTier::OpenLocalDefault
        };
        osi_core::privacy::PrivacyShield::effective(
            &[self.options.privacy, pack_floor, item_floor],
            None,
        )
    }

    fn call_job(&self, args: &Value) -> Result<Value> {
        self.enforce_strict_offline_client(None)?;

        let action = args["action"].as_str().unwrap_or("");
        match action {
            "list" => {
                let jobs = self.broker.jobs().list_jobs(25)?;
                let mut visible = Vec::new();
                for job in jobs {
                    let items = self
                        .broker
                        .jobs()
                        .get_job_items(&job.job_id)
                        .unwrap_or_default();
                    let shield = self.job_privacy_shield(&job, &items);
                    if shield
                        .check_client(self.options.host_launched, self.options.attested_local_model)
                        .is_ok()
                    {
                        let job_open_local = shield.tier == PrivacyTier::OpenLocalDefault;
                        visible.push(sanitize_job_record_for_tier(&job, job_open_local));
                    }
                }
                Ok(json!({ "jobs": visible }))
            }
            "status" => {
                let job_id = req_job_id(args)?;
                let job = self.broker.jobs().get_job(job_id)?;
                let items = self.broker.jobs().get_job_items(job_id)?;
                self.job_privacy_shield(&job, &items)
                    .check_client(self.options.host_launched, self.options.attested_local_model)?;
                Ok(json!({
                    "jobId": job.job_id,
                    "status": job.status,
                    "done": job.progress_done,
                    "total": job.progress_total
                }))
            }
            "wait" => {
                let job_id = req_job_id(args)?;
                let pre_job = self.broker.jobs().get_job(job_id)?;
                let pre_items = self.broker.jobs().get_job_items(job_id)?;
                self.job_privacy_shield(&pre_job, &pre_items)
                    .check_client(self.options.host_launched, self.options.attested_local_model)?;
                let wait_secs = args
                    .get("waitSeconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(MAX_WAIT_SECONDS)
                    .min(MAX_WAIT_SECONDS);
                let job = self.broker.jobs().wait_job(job_id, wait_secs)?;
                Ok(json!({
                    "jobId": job.job_id,
                    "status": job.status,
                    "done": job.progress_done,
                    "total": job.progress_total
                }))
            }
            "result" => {
                let job_id = req_job_id(args)?;
                let job = self.broker.jobs().get_job(job_id)?;
                let items = self.broker.jobs().get_job_items(job_id)?;
                let shield = self.job_privacy_shield(&job, &items);
                shield
                    .check_client(self.options.host_launched, self.options.attested_local_model)?;
                let job_open_local = shield.tier == PrivacyTier::OpenLocalDefault;
                Ok(json!({
                    "job": sanitize_job_record_for_tier(&job, job_open_local),
                    "items": sanitize_job_items_for_tier(&items, job_open_local)
                }))
            }
            "cancel" => {
                let job_id = req_job_id(args)?;
                let pre_job = self.broker.jobs().get_job(job_id)?;
                let pre_items = self.broker.jobs().get_job_items(job_id)?;
                self.job_privacy_shield(&pre_job, &pre_items)
                    .check_client(self.options.host_launched, self.options.attested_local_model)?;
                let job = self.broker.jobs().cancel_job(job_id)?;
                Ok(json!({
                    "jobId": job.job_id,
                    "status": job.status
                }))
            }
            "resume" => {
                let job_id = req_job_id(args)?;
                let job = self.broker.jobs().get_job(job_id)?;
                let items = self.broker.jobs().get_job_items(job_id)?;
                self.job_privacy_shield(&job, &items)
                    .check_client(self.options.host_launched, self.options.attested_local_model)?;
                let _ = spawn_detached_job_worker(
                    &job.job_id,
                    self.broker.vault().root(),
                    &self.options.repo_root,
                    &self.options,
                    None,
                    None,
                    &self.broker,
                );
                Ok(json!({
                    "jobId": job.job_id,
                    "status": job.status,
                    "resumed": true
                }))
            }
            _ => Err(OsiError::new(ErrorCode::InvalidArgument, "Unknown job action")),
        }
    }

    fn call_vault(&mut self, args: &Value) -> Result<Value> {
        self.enforce_strict_offline_client(None)?;

        let action = args["action"].as_str().unwrap_or("");
        let target = args["target"].as_str().unwrap_or("");
        let rel = target.strip_prefix("vault://").unwrap_or(target);
        let mut open_local = self.options.privacy == PrivacyTier::OpenLocalDefault;

        if matches!(
            action,
            "list" | "read_summary" | "lineage" | "read_untrusted_text" | "provenance"
        ) {
            let target_floor = mcp_apps::target_privacy_floor(self.broker.vault(), rel)?;
            let magic_clinical = if !rel.is_empty() && rel != "." && rel != "/" {
                path_str_is_clinical_in_vault(self.broker.vault(), rel)
            } else {
                false
            };
            let extra = if magic_clinical {
                PrivacyTier::StrictOffline
            } else {
                PrivacyTier::OpenLocalDefault
            };
            let effective_shield = osi_core::privacy::PrivacyShield::effective(
                &[self.options.privacy, target_floor, extra],
                Some(Path::new(rel)),
            );
            effective_shield
                .check_client(self.options.host_launched, self.options.attested_local_model)?;
            open_local = effective_shield.tier == PrivacyTier::OpenLocalDefault;
        }

        match action {
            "list" => {
                let dir = if rel.is_empty() || rel == "." || rel == "/" {
                    self.broker.vault().root().to_path_buf()
                } else {
                    self.broker.vault().resolve_existing(rel)?
                };
                if !dir.is_dir() {
                    return Err(OsiError::new(ErrorCode::NotFound, "Vault directory not found"));
                }
                let mut entries = Vec::new();
                for entry in fs::read_dir(&dir)? {
                    let entry = entry?;
                    let ft = entry.file_type()?;
                    if ft.is_symlink() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') {
                        continue;
                    }
                    let entry_path = entry.path();
                    if ft.is_file()
                        && (is_clinical_wsi_extension(&entry_path)
                            || osi_supervisor::sniff_path(
                                &entry_path,
                                &[self.broker.vault().root().to_path_buf()],
                                SniffOptions {
                                    max_depth: 0,
                                    max_files: 1,
                                },
                            )
                            .is_ok_and(|r| r.privacy_floor == PrivacyTier::StrictOffline))
                    {
                        osi_core::privacy::PrivacyShield::new(PrivacyTier::StrictOffline)
                            .check_client(
                                self.options.host_launched,
                                self.options.attested_local_model,
                            )?;
                    }
                    let meta = entry.metadata()?;
                    let is_dir = meta.is_dir();
                    let display_name = if open_local || is_structural_vault_entry_name(&name, is_dir)
                    {
                        name
                    } else {
                        redact_vault_entry_name(&name, is_dir)
                    };
                    entries.push(json!({
                        "name": display_name,
                        "kind": if is_dir { "dir" } else { "file" },
                        "sizeBytes": meta.len()
                    }));
                }
                entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                Ok(json!({ "target": target, "entries": entries }))
            }
            "read_summary" => {
                let path = self.broker.vault().resolve_existing(rel)?;
                if path.is_dir() {
                    return Err(OsiError::invalid("Target is a directory; use list"));
                }
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let summary = match ext.as_str() {
                    "json" => {
                        let raw_bytes = fs::read(&path)?;
                        let doc: Value = serde_json::from_slice(&raw_bytes)?;
                        summarize_vault_json_document(&doc, raw_bytes.len(), open_local)
                    }
                    "yaml" | "yml" => {
                        let raw = fs::read_to_string(&path)?;
                        if let Ok(recipe) = osi_core::recipe::parse_recipe(&raw) {
                            json!({
                                "format": "yaml",
                                "osi": recipe.osi,
                                "projectId": recipe.project.id,
                                "stepIds": recipe.steps.iter().map(|s| &s.id).collect::<Vec<_>>(),
                                "outputs": recipe.outputs
                            })
                        } else if open_local {
                            let keys: Vec<String> = raw
                                .lines()
                                .filter(|l| !l.starts_with([' ', '\t', '#']) && l.contains(':'))
                                .filter_map(|l| l.split_once(':').map(|(k, _)| k.trim().to_owned()))
                                .filter(|k| !k.is_empty())
                                .take(32)
                                .collect();
                            json!({
                                "format": "yaml",
                                "lines": raw.lines().count(),
                                "bytes": raw.len(),
                                "topLevelKeys": keys
                            })
                        } else {
                            json!({
                                "format": "yaml",
                                "lines": raw.lines().count(),
                                "bytes": raw.len()
                            })
                        }
                    }
                    "md" => {
                        let raw = fs::read_to_string(&path)?;
                        let heading_count = raw
                            .lines()
                            .filter(|l| l.trim_start().starts_with('#'))
                            .count();
                        json!({
                            "format": "markdown",
                            "lines": raw.lines().count(),
                            "bytes": raw.len(),
                            "headingCount": heading_count
                        })
                    }
                    _ => {
                        return Err(OsiError::new(
                            ErrorCode::PrivacyDenied,
                            "Summary-only blocks raw binary or unapproved data reads",
                        ));
                    }
                };
                Ok(json!({ "target": target, "summary": summary }))
            }
            "provenance" => {
                let root = if rel == "." || rel == "/" || rel.is_empty() {
                    self.broker.vault().root().to_path_buf()
                } else {
                    self.broker.vault().resolve_existing(rel)?
                };
                let summary = generate_methods_summary(&root)?;
                let entries = verify_chain(&root)?;
                Ok(json!({
                    "verified": true,
                    "summary": summary,
                    "entries": entries
                }))
            }
            "lineage" => {
                let path = self.broker.vault().resolve_existing(rel)?;
                let run_file = if path.is_dir() {
                    let trimmed = rel.trim_end_matches('/');
                    let run_rel = if trimmed.is_empty() || trimmed == "." {
                        "osi-run.json".to_owned()
                    } else {
                        format!("{trimmed}/osi-run.json")
                    };
                    self.broker.vault().resolve_existing(&run_rel)?
                } else {
                    path
                };
                let raw_bytes = fs::read(&run_file)?;
                let doc: Value = serde_json::from_slice(&raw_bytes)?;
                if !open_local
                    && (doc.get("schemaVersion").and_then(Value::as_str) != Some("envelope.v1")
                        || osi_core::schema_gate::validate_contract(
                            &osi_core::schema_gate::ENVELOPE,
                            &doc,
                        )
                        .is_err())
                {
                    return Err(OsiError::new(
                        ErrorCode::PrivacyDenied,
                        "Summary-only lineage reads require a valid envelope.v1 osi-run.json record",
                    ));
                }
                let data = summarize_vault_json_document(&doc, raw_bytes.len(), open_local);
                Ok(json!({
                    "target": target,
                    "lineage": data
                }))
            }
            "handoff" => {
                let (handoff_id, consumer) = rel
                    .split_once('@')
                    .ok_or_else(|| OsiError::invalid("Handoff target must be <handoffId>@<consumer>"))?;
                let accepted = accept_handoff(self.broker.vault(), handoff_id, consumer)?;
                let clinical_handoff = accepted
                    .manifest
                    .get("mimeType")
                    .and_then(Value::as_str)
                    .and_then(|m| m.split(';').next())
                    .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/dicom"))
                    || accepted
                        .manifest
                        .get("fileName")
                        .and_then(Value::as_str)
                        .is_some_and(|f| is_clinical_wsi_extension(Path::new(f)))
                    || is_clinical_payload_bytes(&accepted.payload);
                if clinical_handoff {
                    osi_core::privacy::PrivacyShield::new(PrivacyTier::StrictOffline)
                        .check_client(
                            self.options.host_launched,
                            self.options.attested_local_model,
                        )?;
                }
                let manifest = sanitize_handoff_manifest_for_tier(&accepted.manifest, open_local);
                Ok(json!({
                    "legacy": accepted.legacy,
                    "manifest": manifest,
                    "payloadBytes": accepted.payload.len()
                }))
            }
            "read_untrusted_text" => {
                let path = self.broker.vault().resolve_existing(rel)?;
                let raw = fs::read_to_string(&path)?;
                let sanitized = self.broker.read_untrusted_text(
                    &self.options.session_id,
                    &raw,
                    false,
                    Some(&path),
                )?;
                Ok(json!({
                    "target": target,
                    "tainted": true,
                    "text": sanitized
                }))
            }
            _ => Err(OsiError::invalid("Unknown vault action")),
        }
    }

    /// The result reaches the model and the widget, so it names the target only by opaque IDs.
    /// The studio resolves `inputId` in this vault's job store.
    fn call_open_gui(&self, args: &Value) -> Result<Value> {
        let app = args["app"].as_str().unwrap_or("");
        let target = args["target"].as_str().unwrap_or("");
        let target = target.strip_prefix("vault://").unwrap_or(target);
        let step = args.get("step").and_then(Value::as_str);

        self.enforce_strict_offline_client(Some(Path::new(target)))?;
        let pack_floor = self.broker.catalog().get(app)?.privacy_floor;
        if step.is_some_and(|s| !mcp_apps::is_step_id(s)) {
            return Err(OsiError::invalid(
                "step must be a short identifier of letters, digits, '.', '_' or '-'",
            ));
        }

        let vault = self.broker.vault();
        let found = match vault.resolve_existing(target) {
            Ok(_) => None,
            Err(_) => mcp_apps::find_by_id(vault, target)?,
        };
        let target = found.as_deref().unwrap_or(target);
        let resolved = vault.resolve_existing(target)?;
        let (input_id, report) = self.broker.inspect_and_register(
            &resolved,
            &[vault.root().to_path_buf()],
            SniffOptions::default(),
        )?;
        // A folder can hold clinical slides that its own name does not show, and a result can name one.
        let docs = mcp_apps::load_target_docs(vault, target)?;
        let shield = osi_core::privacy::PrivacyShield::effective(
            &[self.options.privacy, pack_floor, report.privacy_floor, docs.privacy_floor()],
            None,
        );
        shield.check_client(self.options.host_launched, self.options.attested_local_model)?;

        let run_id = docs.main.as_ref().and_then(mcp_apps::run_id);
        let folder = STUDIO_FOLDERS
            .iter()
            .find(|(s, _)| *s == app)
            .map(|(_, f)| *f);

        let mut result = json!({
            "app": app,
            "studioFolder": folder,
            "assetId": report.asset_id,
            "inputId": input_id,
            "runId": run_id,
            "step": step,
            "launched": false,
            "uri": mcp_apps::deep_link(app, run_id, &input_id, step),
            "privacy": { "tier": shield.tier, "pixels": "withheld" }
        });
        if let Some(widget) = mcp_apps::widget_payload(app, step, &docs) {
            result["widget"] = widget;
        }
        Ok(result)
    }

    fn call_install(&mut self, args: &Value) -> Result<Value> {
        self.enforce_strict_offline_client(None)?;

        let app = args["app"].as_str().unwrap_or("");
        let requested_version = args.get("version").and_then(Value::as_str);
        let approval_token = args.get("approvalToken").and_then(Value::as_str);

        let osi_home = match &self.options.osi_home {
            Some(p) => p.clone(),
            None => default_osi_home()?,
        };
        let registry_path = self
            .options
            .registry_path
            .clone()
            .unwrap_or_else(|| osi_home.join("registry.v2.json"));
        let keys_path = self
            .options
            .trusted_keys_path
            .clone()
            .unwrap_or_else(|| osi_home.join("trusted_keys.json"));

        if !registry_path.is_file() || !keys_path.is_file() {
            return Err(OsiError::new(
                ErrorCode::NotFound,
                "Signed registry.v2.json or trusted_keys.json not configured",
            ));
        }
        const MAX_META_BYTES: usize = 4 * 1024 * 1024;
        const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
        let registry_bytes =
            crate::connect::read_regular_file_bounded(&registry_path, MAX_META_BYTES)?;
        let keys_bytes = crate::connect::read_regular_file_bounded(&keys_path, MAX_META_BYTES)?;
        let keys: TrustedKeys = serde_json::from_slice(&keys_bytes)?;
        let registry = parse_registry(&registry_bytes)?;

        validate_single_cache_segment(app)?;
        if let Some(req_v) = requested_version {
            validate_single_cache_segment(req_v)?;
        }

        let reg_doc: Value = serde_json::from_slice(&registry_bytes)?;
        let target_entry = reg_doc
            .get("apps")
            .and_then(Value::as_array)
            .and_then(|apps| {
                apps.iter().find(|a| {
                    a["id"] == app
                        && a["revoked"] != true
                        && requested_version.is_none_or(|v| a["version"] == v)
                })
            })
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "App version not found in registry"))?;
        let version = target_entry["version"]
            .as_str()
            .ok_or_else(|| OsiError::invalid("Missing version"))?
            .to_owned();
        validate_single_cache_segment(&version)?;

        let bundle_dir = self
            .options
            .bundle_dir
            .clone()
            .unwrap_or_else(|| osi_home.join("cache").join(app).join(&version));
        let manifest_path = bundle_dir.join("osi-app.json");
        let tools_path = bundle_dir.join("schemas.json");
        let bundle_path = bundle_dir.join("bundle.bin");

        let manifest_bytes =
            crate::connect::read_regular_file_bounded(&manifest_path, MAX_META_BYTES)?;
        let tools_bytes = crate::connect::read_regular_file_bounded(&tools_path, MAX_META_BYTES)?;
        let bundle_bytes =
            crate::connect::read_regular_file_bounded(&bundle_path, MAX_BUNDLE_BYTES)?;

        let platform = current_platform_key();
        let package = StorePackage {
            registry: &registry_bytes,
            trusted_keys: &keys,
            app_id: app,
            version: &version,
            platform,
            bundle: &bundle_bytes,
            manifest: &manifest_bytes,
            tool_manifest: &tools_bytes,
        };

        // Delegate full Ed25519 signature, expiry, anti-rollback, and SHA-256 verification plus
        // permission diffing to `DynamicStore::preview_permission_diff` before mutating disk.
        let store = DynamicStore::new(&osi_home)?;
        let change = store.preview_permission_diff(&package)?;
        let manifest = osi_core::manifest::parse_manifest(&manifest_bytes)?;

        if change.requires_consent {
            if approval_token.is_some() {
                return Err(OsiError::new(
                    ErrorCode::ApprovalRequired,
                    "This upgrade asks for new permissions; a person must accept them in the Hub or with `openscienceinfra store install --consent`",
                ));
            }
            return Ok(json!({
                "status": "consent_required",
                "app": app,
                "version": version,
                "permissionChange": change,
                "next": "Ask the user to review `openscienceinfra store diff-permissions` and to install with `store install --consent <diffSha256>`"
            }));
        }

        // Bind the approval digest to the resolved version, targetsVersion, and exact artifact
        // SHA-256 digests so an unpinned approval for 0.1.0 can never silently install 0.2.0.
        let bundle_sha = osi_core::canonical::sha256_hex(&bundle_bytes);
        let manifest_sha = osi_core::canonical::sha256_hex(&manifest_bytes);
        let tools_sha = osi_core::canonical::sha256_hex(&tools_bytes);
        let approval_descriptor = json!({
            "app": app,
            "version": version,
            "targetsVersion": registry.targets_version(),
            "bundleSha256": bundle_sha,
            "manifestSha256": manifest_sha,
            "toolManifestSha256": tools_sha
        });
        let approval_sha = canonical_sha256(&approval_descriptor)?;

        let Some(token) = approval_token else {
            return Ok(json!({
                "status": "approval_required",
                "app": app,
                "version": version,
                "targetsVersion": registry.targets_version(),
                "argsSha256": approval_sha,
                "bundleSha256": bundle_sha,
                "permissions": manifest.permissions,
                "privacyFloor": manifest.privacy_floor,
                "permissionChange": change
            }));
        };

        self.broker
            .jobs()
            .consume_approval(token, "osi_install", &approval_sha, None)?;

        let receipt = store.install_app(&package, None)?;
        let _ = self.broker.reload_catalog();
        // Sanitize receipt: never leak raw host `installDir` to the AI model.
        Ok(json!({
            "appId": receipt.app_id,
            "version": receipt.version,
            "appUri": format!("osiapp://{}/{}/", receipt.app_id, receipt.version),
            "targetsVersion": receipt.targets_version,
            "bundleSha256": receipt.bundle_sha256,
            "manifestSha256": receipt.manifest_sha256,
            "toolManifestSha256": receipt.tool_manifest_sha256
        }))
    }

    pub fn serve_reader_writer<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> Result<()> {
        const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;
        loop {
            let mut line = String::new();
            let n = io::Read::take(&mut reader, (MAX_MCP_LINE_BYTES + 1) as u64)
                .read_line(&mut line)?;
            if n == 0 {
                break;
            }
            if line.len() > MAX_MCP_LINE_BYTES {
                // Drain remaining bytes of the oversized line up to and including '\n' without
                // allocating unbounded memory or consuming the following line.
                if !line.ends_with('\n') {
                    loop {
                        let avail = reader.fill_buf()?;
                        if avail.is_empty() {
                            break;
                        }
                        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                            reader.consume(pos + 1);
                            break;
                        }
                        let len = avail.len();
                        reader.consume(len);
                    }
                }
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Request line exceeds 4 MiB cap" }
                });
                let encoded = serde_json::to_string(&err_resp)?;
                writer.write_all(encoded.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
                continue;
            }
            if let Some(resp) = self.handle_line(&line) {
                let encoded = serde_json::to_string(&resp)?;
                writer.write_all(encoded.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    pub fn serve_stdio(&mut self) -> Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let reader = BufReader::new(stdin.lock());
        let writer = stdout.lock();
        self.serve_reader_writer(reader, writer)
    }
}

pub fn serve_http(options: McpServerOptions, port: u16, token_file: &Path) -> Result<()> {
    let server_impl = Arc::new(Mutex::new(McpServer::open(options)?));
    let http = HttpMcpServer::start(token_file, port, move |req| {
        let mut guard = match server_impl.lock() {
            Ok(g) => g,
            Err(_) => {
                return json!({
                    "jsonrpc": "2.0",
                    "id": req.get("id").cloned().unwrap_or(Value::Null),
                    "error": { "code": -32603, "message": "Internal server lock error" }
                });
            }
        };
        guard.handle_request(req).unwrap_or_else(|| json!({ "ok": true }))
    })?;
    eprintln!(
        "[osi-mcp] HTTP listening on http://{} (token file: {})",
        http.addr(),
        http.token_file().display()
    );
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

fn req_job_id(args: &Value) -> Result<&str> {
    args.get("jobId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| OsiError::new(ErrorCode::MissingRequiredArgument, "Missing jobId"))
}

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

fn detect_batch_items(
    broker: &Broker<impl ToolExecutor>,
    batch_mode: &str,
    args: &Value,
    input_id: Option<&str>,
) -> Result<Vec<String>> {
    if batch_mode != "per_file" {
        return Ok(Vec::new());
    }
    for key in ["filePaths", "files", "items"] {
        if let Some(arr) = args.get(key).and_then(Value::as_array) {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            if items.len() > 1 {
                return Ok(items);
            }
        }
    }
    if let Some(id) = input_id {
        if let Ok(handle) = broker.jobs().resolve_input(id) {
            let has_single = args.get("filePath").is_some()
                || args.get("sampleId").is_some()
                || args.get("image_path").is_some()
                || args.get("inputPath").is_some();
            if !has_single {
                if let Some(files) = handle.payload.get("files").and_then(Value::as_array) {
                    if files.len() > 1 {
                        return Ok(files
                            .iter()
                            .filter_map(|f| f.get("relPath").and_then(Value::as_str).map(str::to_owned))
                            .collect());
                    }
                }
            }
        }
    }
    Ok(Vec::new())
}

pub fn is_clinical_wsi_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "svs" | "scn" | "ndpi" | "mrxs" | "dcm" | "qptiff" | "bif" | "vms" | "vmu"
            )
        })
}

fn is_path_like_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "path"
            | "filepath"
            | "file_path"
            | "filepaths"
            | "file_paths"
            | "imagepath"
            | "image_path"
            | "inputpath"
            | "input_path"
            | "folderpath"
            | "folder_path"
            | "slidepath"
            | "slide_path"
            | "outpath"
            | "out_path"
            | "workspacepath"
            | "configpath"
            | "recipepath"
            | "target"
            | "files"
            | "items"
    ) || lower.ends_with("path")
        || lower.ends_with("_path")
}

/// Recursively scan tool arguments for path-like keys and clinical WSI extensions.
/// Clinical WSI paths take priority so StrictOffline escalation always triggers.
pub fn extract_target_path_for_privacy(val: &Value) -> Option<PathBuf> {
    fn walk(val: &Value, under_path_key: bool, clinical: &mut Option<PathBuf>, first_path: &mut Option<PathBuf>) {
        match val {
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return;
                }
                let p = Path::new(trimmed);
                if is_clinical_wsi_extension(p) {
                    if clinical.is_none() {
                        *clinical = Some(p.to_path_buf());
                    }
                } else if under_path_key && first_path.is_none() {
                    *first_path = Some(p.to_path_buf());
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    walk(item, under_path_key, clinical, first_path);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let next_path_key = under_path_key || is_path_like_key(k);
                    walk(v, next_path_key, clinical, first_path);
                }
            }
            _ => {}
        }
    }
    let mut clinical = None;
    let mut first_path = None;
    walk(val, false, &mut clinical, &mut first_path);
    clinical.or(first_path)
}

fn is_uuid_like(raw: &str) -> bool {
    if raw.len() == 32 {
        return raw.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if raw.len() != 36 {
        return false;
    }
    for (idx, b) in raw.bytes().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn validate_single_cache_segment(segment: &str) -> Result<()> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains(['/', '\\', '\0'])
        || segment.chars().any(char::is_control)
    {
        return Err(OsiError::new(
            ErrorCode::PathTraversal,
            "Invalid package or version segment",
        ));
    }
    osi_core::vault::validate_relative_name(segment)
}

pub(crate) fn path_str_is_clinical_in_vault(vault: &osi_core::vault::Vault, candidate: &str) -> bool {
    let trimmed = candidate.trim().trim_start_matches("vault://");
    if trimmed.is_empty() {
        return false;
    }
    if is_clinical_wsi_extension(Path::new(trimmed)) {
        return true;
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
    osi_supervisor::sniff_path(
        &resolved,
        &[vault.root().to_path_buf()],
        SniffOptions {
            max_depth: 2,
            max_files: 64,
        },
    )
    .is_ok_and(|rep| rep.privacy_floor == PrivacyTier::StrictOffline)
}

fn args_reference_clinical_vault_target(vault: &osi_core::vault::Vault, val: &Value) -> bool {
    const MAX_SCAN_DEPTH: usize = 32;
    const MAX_SCAN_NODES: usize = 65_536;
    const MAX_UNIQUE_STRINGS: usize = 4_096;

    fn walk(
        vault: &osi_core::vault::Vault,
        val: &Value,
        depth: usize,
        nodes: &mut usize,
        checked: &mut std::collections::HashSet<String>,
    ) -> bool {
        *nodes += 1;
        if depth > MAX_SCAN_DEPTH || *nodes > MAX_SCAN_NODES {
            // Fail closed to StrictOffline when argument nesting/fan-out exceeds budget.
            return true;
        }
        match val {
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() || t.contains('\n') || t.len() > 4096 {
                    return false;
                }
                if checked.len() >= MAX_UNIQUE_STRINGS {
                    return true;
                }
                if !checked.insert(t.to_owned()) {
                    return false;
                }
                path_str_is_clinical_in_vault(vault, t)
            }
            Value::Array(arr) => arr
                .iter()
                .any(|v| walk(vault, v, depth + 1, nodes, checked)),
            Value::Object(map) => map
                .values()
                .any(|v| walk(vault, v, depth + 1, nodes, checked)),
            _ => false,
        }
    }
    let mut nodes = 0usize;
    let mut checked = std::collections::HashSet::new();
    walk(vault, val, 0, &mut nodes, &mut checked)
}

fn validate_closed_params(params: &Value, allowed_keys: &[&str]) -> Result<()> {
    if params.is_null() {
        return Ok(());
    }
    let Some(obj) = params.as_object() else {
        return Err(OsiError::new(
            ErrorCode::InvalidArgument,
            "JSON-RPC params must be an object",
        ));
    };
    for key in obj.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(OsiError::new(
                ErrorCode::UnknownArgument,
                "Unrecognized JSON-RPC param",
            ));
        }
    }
    Ok(())
}

fn parse_json_no_duplicate_keys(raw: &str) -> std::result::Result<Value, String> {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct UniqueJsonValue;

    impl<'de> DeserializeSeed<'de> for UniqueJsonValue {
        type Value = Value;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> std::result::Result<Value, D::Error> {
            deserializer.deserialize_any(UniqueValueVisitor)
        }
    }

    struct UniqueValueVisitor;

    impl<'de> Visitor<'de> for UniqueValueVisitor {
        type Value = Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any valid JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Value, E> {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| E::custom("non-finite JSON number"))
        }
        fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
            Ok(Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
            Ok(Value::String(v))
        }
        fn visit_none<E>(self) -> std::result::Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_unit<E>(self) -> std::result::Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Value, A::Error> {
            let mut out = Vec::new();
            while let Some(elem) = seq.next_element_seed(UniqueJsonValue)? {
                out.push(elem);
            }
            Ok(Value::Array(out))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!("duplicate JSON key: {key}")));
                }
                let val = map.next_value_seed(UniqueJsonValue)?;
                out.insert(key, val);
            }
            Ok(Value::Object(out))
        }
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let value = UniqueJsonValue
        .deserialize(&mut de)
        .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(value)
}

fn is_bidi_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
                | '\u{FEFF}'
        )
}

fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in raw.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if is_bidi_or_control(ch) {
            continue;
        }
        out.push(ch);
        prev_space = ch == ' ';
    }
    out.trim().to_owned()
}

fn sanitize_json_strings(val: &Value, max_chars: usize) -> Value {
    match val {
        Value::String(s) => Value::String(sanitize_untrusted_text(s, max_chars)),
        Value::Array(arr) => {
            Value::Array(arr.iter().map(|v| sanitize_json_strings(v, max_chars)).collect())
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (sanitize_untrusted_text(k, 80), sanitize_json_strings(v, max_chars)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn is_structural_vault_entry_name(name: &str, is_dir: bool) -> bool {
    if is_dir {
        if matches!(
            name,
            "Raw"
                | "Ledger"
                | "Reviews"
                | "Runs"
                | "Plasmids"
                | "Cytometry"
                | "Imaging"
                | "CellCounts"
                | "Chemistry"
                | "Stats"
                | "Figures"
                | "Handoff"
                | "Imports"
        ) {
            return true;
        }
        let uuid_tail = name
            .strip_prefix("run_")
            .or_else(|| name.strip_prefix("job_"))
            .unwrap_or(name);
        return is_uuid_like(uuid_tail);
    }
    matches!(
        name,
        "osi.yaml"
            | "osi-run.json"
            | "osi-run-policy.json"
            | "contact-sheet.json"
            | "osi-refs.json"
            | "attempts.jsonl"
    )
}

fn redact_vault_entry_name(name: &str, is_dir: bool) -> String {
    let prefix = &osi_core::canonical::sha256_hex(name)[..16];
    if is_dir {
        return format!("dir_{prefix}");
    }
    let safe_ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|e| !e.is_empty() && e.len() <= 12 && e.bytes().all(|b| b.is_ascii_alphanumeric()));
    match safe_ext {
        Some(ext) => format!("a_{prefix}.{ext}"),
        None => format!("a_{prefix}"),
    }
}

fn is_clinical_payload_bytes(payload: &[u8]) -> bool {
    if payload.len() >= 132 && &payload[128..132] == b"DICM" {
        return true;
    }
    let is_tiff = payload.starts_with(b"II*\x00")
        || payload.starts_with(b"MM\x00*")
        || payload.starts_with(b"II+\x00")
        || payload.starts_with(b"MM\x00+");
    if is_tiff {
        let head = &payload[..payload.len().min(65_536)];
        let lower = String::from_utf8_lossy(head).to_ascii_lowercase();
        if [
            "aperio",
            "leica",
            "hamamatsu",
            "zeiss",
            "ndpi",
            "ventana",
            "mirax",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
        {
            return true;
        }
    }
    false
}

fn safe_enum_str(v: Option<&Value>, allowed: &[&str]) -> Option<Value> {
    let s = v?.as_str()?;
    allowed.contains(&s).then(|| Value::String(s.to_owned()))
}

fn safe_lowercase_slug(v: Option<&Value>, max_len: usize) -> Value {
    match v.and_then(Value::as_str) {
        Some(s)
            if !s.is_empty()
                && s.len() <= max_len
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            Value::String(s.to_owned())
        }
        _ => Value::Null,
    }
}

fn safe_lowercase_ident(v: Option<&Value>, max_len: usize, allow_hyphen: bool) -> Value {
    match v.and_then(Value::as_str) {
        Some(s)
            if !s.is_empty()
                && s.len() <= max_len
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'_'
                        || (allow_hyphen && b == b'-')
                }) =>
        {
            Value::String(s.to_owned())
        }
        _ => Value::Null,
    }
}

fn safe_contact_sheet_run_id(v: Option<&Value>) -> Value {
    let Some(s) = v.and_then(Value::as_str) else {
        return Value::Null;
    };
    let is_run_slug = s.starts_with("run_")
        && (5..=56).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    let is_uuid = s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        });
    if is_run_slug || is_uuid {
        Value::String(s.to_owned())
    } else {
        Value::Null
    }
}

fn safe_blinded_sample_id(v: Option<&Value>, index: usize) -> Value {
    if let Some(s) = v.and_then(Value::as_str) {
        if (2..=7).contains(&s.len())
            && s.as_bytes()[0] == b'S'
            && s.as_bytes()[1..].iter().all(u8::is_ascii_digit)
        {
            return Value::String(s.to_owned());
        }
    }
    Value::String(format!("S{:02}", index + 1))
}

fn is_valid_contact_sheet_shape(doc: &Value) -> bool {
    const ALLOWED_KEYS: &[&str] = &[
        "schema",
        "schemaVersion",
        "runId",
        "studioSlug",
        "studyState",
        "createdAtIso",
        "updatedAtIso",
        "unblindedAtIso",
        "blinded",
        "qcComplete",
        "items",
    ];
    let Some(obj) = doc.as_object() else {
        return false;
    };
    if !obj.keys().all(|k| ALLOWED_KEYS.contains(&k.as_str())) {
        return false;
    }
    obj.get("items")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().all(Value::is_object))
}

fn summarize_vault_json_document(doc: &Value, byte_len: usize, open_local: bool) -> Value {
    // Blinded contact sheets MUST never expose sample filenames, paths, thumbnails, or conditions to AI models.
    if doc.get("schema").and_then(Value::as_str) == Some("osi.contact-sheet/1") {
        let valid_shape = is_valid_contact_sheet_shape(doc);
        let blinded = doc.get("blinded").and_then(Value::as_bool).unwrap_or(true);
        if (valid_shape && (blinded || !open_local)) || (!valid_shape && open_local && blinded) {
            let items = doc
                .get("items")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .enumerate()
                        .map(|(idx, it)| {
                            let flags: Vec<Value> = it
                                .get("flags")
                                .and_then(Value::as_array)
                                .map(|fs| {
                                    fs.iter()
                                        .filter_map(|f| {
                                            let c = f.get("code").and_then(Value::as_str)?;
                                            let is_lower_flag = !c.is_empty()
                                                && c.len() <= 32
                                                && c.as_bytes()[0].is_ascii_lowercase()
                                                && c.bytes().all(|b| {
                                                    b.is_ascii_lowercase()
                                                        || b.is_ascii_digit()
                                                        || matches!(b, b'_' | b'-')
                                                });
                                            let is_upper_flag = !c.is_empty()
                                                && c.len() <= 24
                                                && c.as_bytes()[0].is_ascii_uppercase()
                                                && c.bytes().all(|b| {
                                                    b.is_ascii_uppercase()
                                                        || b.is_ascii_digit()
                                                        || b == b'_'
                                                });
                                            (is_lower_flag || is_upper_flag)
                                                .then(|| Value::String(c.to_owned()))
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            let metrics: Vec<Value> = it
                                .get("metrics")
                                .and_then(Value::as_array)
                                .map(|ms| {
                                    ms.iter()
                                        .filter_map(|m| {
                                            let val = m.get("value")?;
                                            if !(val.as_f64().is_some_and(f64::is_finite)
                                                || val.is_null())
                                            {
                                                return None;
                                            }
                                            let key = m
                                                .get("key")
                                                .and_then(Value::as_str)
                                                .filter(|k| {
                                                    !k.is_empty()
                                                        && k.len() <= 32
                                                        && k.as_bytes()[0].is_ascii_lowercase()
                                                        && k.bytes().all(|b| {
                                                            b.is_ascii_lowercase()
                                                                || b.is_ascii_digit()
                                                                || matches!(b, b'_' | b'.' | b'-')
                                                        })
                                                })
                                                .unwrap_or("metric");
                                            let unit = m
                                                .get("unit")
                                                .and_then(Value::as_str)
                                                .filter(|u| {
                                                    u.chars().count() <= 12
                                                        && u.chars().all(|c| {
                                                            c.is_ascii_alphanumeric()
                                                                || matches!(
                                                                    c,
                                                                    '/' | '%' | 'µ' | '°' | '²'
                                                                        | '³' | '_'
                                                                )
                                                        })
                                                })
                                                .unwrap_or("");
                                            Some(json!({
                                                "key": key,
                                                "value": val,
                                                "unit": unit,
                                            }))
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            let decision = safe_enum_str(
                                it.get("decision"),
                                &[
                                    "pending",
                                    "approved",
                                    "needs_revision",
                                    "rejected",
                                    "accept",
                                    "reject",
                                    "flag",
                                ],
                            )
                            .unwrap_or_else(|| json!("pending"));
                            json!({
                                "sampleId": safe_blinded_sample_id(it.get("sampleId"), idx),
                                "decision": decision,
                                "manualOverride": it.get("manualOverride").and_then(Value::as_bool).unwrap_or(false),
                                "flagCodes": flags,
                                "metrics": metrics,
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            return json!({
                "schema": "osi.contact-sheet/1",
                "runId": safe_contact_sheet_run_id(doc.get("runId")),
                "studioSlug": safe_lowercase_slug(doc.get("studioSlug"), 32),
                "studyState": safe_enum_str(doc.get("studyState"), &["EXPLORATORY", "LOCKED", "UNBLINDED"]).unwrap_or(Value::Null),
                "blinded": blinded,
                "qcComplete": doc.get("qcComplete").and_then(Value::as_bool).unwrap_or(false),
                "sampleCount": items.len(),
                "items": items,
            });
        }
    }

    if open_local {
        return doc.clone();
    }

    if doc.get("schemaVersion").and_then(Value::as_str) == Some("envelope.v1")
        && osi_core::schema_gate::validate_contract(&osi_core::schema_gate::ENVELOPE, doc).is_ok()
    {
        let mut safe_metrics = serde_json::Map::new();
        if let Some(m_obj) = doc.pointer("/data/metrics").and_then(Value::as_object) {
            let mut idx = 0usize;
            for (_k, v) in m_obj {
                if v.as_f64().is_some_and(f64::is_finite) || v.is_null() {
                    idx += 1;
                    safe_metrics.insert(format!("metric_{idx:02}"), v.clone());
                }
            }
        }
        let safe_artifacts: Vec<Value> = doc
            .get("artifacts")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| {
                        let sha = a.get("sha256").and_then(Value::as_str)?;
                        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return None;
                        }
                        let prefix = &sha[..16];
                        let scope = safe_enum_str(
                            a.get("scope"),
                            &["file-bytes", "tree-manifest", "decoded-content"],
                        )
                        .unwrap_or_else(|| json!("file-bytes"));
                        Some(json!({
                            "artifactId": format!("a_{prefix}"),
                            "vaultUri": format!("vault://artifact/{prefix}.bin"),
                            "mediaType": "application/octet-stream",
                            "sha256": sha,
                            "scope": scope,
                        }))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let safe_calibration = doc
            .get("calibration")
            .and_then(Value::as_object)
            .map(|cal| {
                let mut m = serde_json::Map::new();
                if let Some(st) = safe_enum_str(cal.get("status"), &["measured", "bound", "refused"])
                {
                    m.insert("status".into(), st);
                }
                let um = cal
                    .get("umPerPx")
                    .filter(|v| v.as_f64().is_some_and(f64::is_finite) || v.is_null())
                    .cloned()
                    .unwrap_or(Value::Null);
                m.insert("umPerPx".into(), um);
                if let Some(src) = safe_enum_str(
                    cal.get("source"),
                    &[
                        "ome_metadata",
                        "tiff_tags",
                        "user_confirmed",
                        "adapter_converted",
                        "missing",
                    ],
                ) {
                    m.insert("source".into(), src);
                }
                if let Some(ou) = safe_enum_str(cal.get("originalUnit"), &["um_per_px", "px_per_um"])
                {
                    m.insert("originalUnit".into(), ou);
                }
                Value::Object(m)
            })
            .unwrap_or(Value::Null);
        let safe_style = doc
            .get("styleContract")
            .and_then(Value::as_object)
            .map(|sc| {
                let colors: Vec<Value> = sc
                    .get("paletteColors")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .filter(|c| {
                                (4..=9).contains(&c.len())
                                    && c.starts_with('#')
                                    && c.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
                            })
                            .map(|c| Value::String(c.to_owned()))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut m = serde_json::Map::new();
                m.insert("paletteId".into(), safe_lowercase_slug(sc.get("paletteId"), 32));
                m.insert(
                    "fontFloorPt".into(),
                    sc.get("fontFloorPt")
                        .filter(|v| v.as_f64().is_some_and(f64::is_finite))
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                m.insert("paletteColors".into(), Value::Array(colors));
                if sc.contains_key("journalPreset") {
                    m.insert(
                        "journalPreset".into(),
                        safe_lowercase_slug(sc.get("journalPreset"), 32),
                    );
                }
                Value::Object(m)
            })
            .unwrap_or(Value::Null);
        return json!({
            "schemaVersion": "envelope.v1",
            "runId": doc.get("runId").and_then(Value::as_str).map(|s| Value::String(s.to_owned())).unwrap_or(Value::Null),
            "timestamp": Value::Null,
            "app": safe_lowercase_slug(doc.get("app"), 40),
            "tool": safe_lowercase_ident(doc.get("tool"), 64, true),
            "studyState": safe_enum_str(doc.get("studyState"), &["EXPLORATORY", "LOCKED", "UNBLINDED"]).unwrap_or(Value::Null),
            "attemptIndex": doc.get("attemptIndex").and_then(Value::as_u64),
            "attemptCount": doc.get("attemptCount").and_then(Value::as_u64),
            "calibration": safe_calibration,
            "styleContract": safe_style,
            "data": {
                "assetId": osi_core::privacy::asset_id(),
                "metrics": safe_metrics,
            },
            "artifacts": safe_artifacts,
            "qc": {
                "auto": safe_enum_str(doc.pointer("/qc/auto"), &["pass", "flagged", "failed"]).unwrap_or_else(|| json!("pass")),
            },
        });
    }

    if doc.get("schemaVersion").and_then(Value::as_str) == Some("design.v1")
        && osi_core::schema_gate::validate_contract(&osi_core::schema_gate::DESIGN, doc).is_ok()
    {
        let count = doc
            .get("samples")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        return json!({
            "format": "json",
            "schemaVersion": "design.v1",
            "experimentalUnit": safe_lowercase_ident(doc.get("experimentalUnit"), 24, false),
            "unitVsCondition": safe_enum_str(doc.get("unitVsCondition"), &["nested", "crossed"]).unwrap_or(Value::Null),
            "source": safe_enum_str(doc.get("source"), &["user_confirmed", "inferred_from_filename"]).unwrap_or(Value::Null),
            "sampleCount": count,
        });
    }

    match doc {
        Value::Object(map) => {
            let numeric_values = map
                .values()
                .filter(|v| v.as_f64().is_some_and(f64::is_finite))
                .count();
            json!({
                "format": "json",
                "kind": "object",
                "bytes": byte_len,
                "keyCount": map.len(),
                "numericValueCount": numeric_values,
            })
        }
        Value::Array(arr) => json!({
            "format": "json",
            "kind": "array",
            "bytes": byte_len,
            "elementCount": arr.len(),
        }),
        _ => json!({
            "format": "json",
            "kind": "scalar",
            "bytes": byte_len,
        }),
    }
}

fn sanitize_handoff_manifest_for_tier(manifest: &Value, open_local: bool) -> Value {
    if open_local {
        return manifest.clone();
    }
    let Some(mut obj) = manifest.as_object().cloned() else {
        return json!({});
    };
    if let Some(fname) = obj.get("fileName").and_then(Value::as_str) {
        let ext = Path::new(fname)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .filter(|e| !e.is_empty() && e.len() <= 12 && e.bytes().all(|b| b.is_ascii_alphanumeric()));
        let safe_name = match ext {
            Some(e) => format!("artifact.{e}"),
            None => "artifact".to_owned(),
        };
        obj.insert("fileName".into(), Value::String(safe_name));
    }
    if let Some(label) = obj.get("label").and_then(Value::as_str) {
        obj.insert(
            "label".into(),
            osi_core::privacy::untrusted_text("label", label),
        );
    }
    obj.remove("filePath");
    Value::Object(obj)
}

fn sanitize_job_record_for_tier(job: &osi_supervisor::JobRecord, open_local: bool) -> Value {
    if open_local {
        return serde_json::to_value(job).unwrap_or_else(|_| json!({}));
    }
    let args_sha = osi_core::canonical::sha256_hex(&job.args_json);
    let safe_error = job.error_json.as_deref().map(|raw| {
        if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
            let code = parsed
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("SUBPROCESS_ERROR");
            json!({
                "schemaVersion": "error.v1",
                "code": code,
                "message": "Job failed; inspect local Vault logs"
            })
            .to_string()
        } else {
            "{\"schemaVersion\":\"error.v1\",\"code\":\"SUBPROCESS_ERROR\",\"message\":\"Job failed\"}".to_owned()
        }
    });
    json!({
        "jobId": job.job_id,
        "app": job.app,
        "tool": job.tool,
        "argsSha256": args_sha,
        "status": job.status,
        "progressDone": job.progress_done,
        "progressTotal": job.progress_total,
        "createdAt": job.created_at,
        "updatedAt": job.updated_at,
        "errorJson": safe_error,
    })
}

fn sanitize_job_items_for_tier(
    items: &[osi_supervisor::JobItemRecord],
    open_local: bool,
) -> Vec<Value> {
    if open_local {
        return items
            .iter()
            .filter_map(|i| serde_json::to_value(i).ok())
            .collect();
    }
    items
        .iter()
        .map(|it| {
            let safe_key = if it.item_key == "__single__" {
                "__single__".to_owned()
            } else {
                format!("a_{}", &osi_core::canonical::sha256_hex(&it.item_key)[..16])
            };
            json!({
                "jobId": it.job_id,
                "itemIndex": it.item_index,
                "itemKey": safe_key,
                "shardIndex": it.shard_index,
                "status": it.status,
                "outputSha256": it.output_sha256,
                "error": it.error.as_ref().map(|_| "Item failed"),
            })
        })
        .collect()
}

fn write_job_meta_sidecar(vault_root: &Path, job_id: &str, meta: &Value) -> Result<()> {
    validate_single_cache_segment(job_id)?;
    let dir = vault_root.join(".osi").join("job_meta");
    crate::connect::reject_symlinks_in_path(&dir)?;
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let path = dir.join(format!("{job_id}.json"));
    crate::connect::reject_symlinks_in_path(&path)?;
    let tmp = dir.join(format!(".{job_id}.{}.tmp", uuid_v7()));
    let bytes = serde_json::to_vec_pretty(meta)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, &path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn privacy_tier_str(t: PrivacyTier) -> &'static str {
    match t {
        PrivacyTier::OpenLocalDefault => "open_local_default",
        PrivacyTier::SummaryOnly => "summary_only",
        PrivacyTier::StrictOffline => "strict_offline",
    }
}

fn spawn_detached_job_worker(
    job_id: &str,
    vault_root: &Path,
    repo_root: &Path,
    options: &McpServerOptions,
    design_path: Option<&Path>,
    input_id: Option<&str>,
    broker: &Broker<impl ToolExecutor>,
) -> Result<()> {
    let Ok(exe) = std::env::current_exe() else {
        return Ok(());
    };
    let mut cmd = Command::new(exe);
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "OSI_PROJECTS_ROOT",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd.arg("--vault")
        .arg(vault_root)
        .arg("--repo")
        .arg(repo_root)
        .arg("--privacy")
        .arg(privacy_tier_str(options.privacy));
    if let Some(ref home) = options.osi_home {
        cmd.arg("--osi-home").arg(home);
    }
    cmd.arg("job-run").arg(job_id);
    if options.attested_local_model {
        cmd.arg("--attested-local-model");
    }
    if let Some(dp) = design_path {
        cmd.arg("--design").arg(dp);
    }
    if let Some(iid) = input_id {
        cmd.arg("--input-id").arg(iid);
    }
    let _child = broker.jobs().spawn_detached_job(job_id, cmd)?;
    Ok(())
}

fn tool_ok_result(id: Value, value: Value) -> Value {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".into());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": value,
            "isError": false
        }
    })
}

/// `_meta` names the widget for the host. The text for the model leaves out the widget's rows.
fn open_gui_result(id: Value, value: Value) -> Value {
    let text = serde_json::to_string(&mcp_apps::text_summary(&value)).unwrap_or_else(|_| "{}".into());
    let meta = mcp_apps::result_meta(&value);
    let mut response = tool_ok_result(id, value);
    response["result"]["content"][0]["text"] = Value::String(text);
    if let Some(meta) = meta {
        response["result"]["_meta"] = meta;
    }
    response
}

fn handle_resources_read(id: Value, params: &Value) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        let err = OsiError::new(ErrorCode::MissingRequiredArgument, "Missing resource uri");
        return jsonrpc_error(id, -32602, &err);
    };
    match mcp_apps::read_resource(uri) {
        Some(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        None => {
            // -32002 is MCP's code for an unknown resource.
            let err = OsiError::new(ErrorCode::NotFound, "Unknown resource; see resources/list");
            jsonrpc_error(id, -32002, &err)
        }
    }
}

fn tool_error_result(id: Value, err: &OsiError) -> Value {
    let err_val = serde_json::to_value(err).unwrap_or_else(|_| json!({"message": err.message}));
    let text = serde_json::to_string(&err_val).unwrap_or_else(|_| "{}".into());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": err_val,
            "isError": true
        }
    })
}

fn jsonrpc_error(id: Value, code: i64, err: &OsiError) -> Value {
    let data = serde_json::to_value(err).unwrap_or(Value::Null);
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": err.message,
            "data": data
        }
    })
}
