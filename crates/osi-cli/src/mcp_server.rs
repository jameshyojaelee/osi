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
            description: "Sniff file/dir magic bytes and register an opaque inputId.",
            annotations: json!({ "readOnlyHint": true, "idempotentHint": true }),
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
            description: "Find studio packs and return top schema, example, and SKILL rules.",
            annotations: json!({ "readOnlyHint": true, "idempotentHint": true }),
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
            description: "Run an allowlisted read/compute pack tool through the broker.",
            annotations: json!({ "readOnlyHint": false, "destructiveHint": false }),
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
            description: "Run a mutating/egress tool via two-step planId and approvalToken.",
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
            description: "Manage durable detached jobs (status, <=40s wait, result, cancel, resume, list).",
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
            description: "Inspect vault:// summaries, Attempt Ledger provenance, lineage, or handoffs.",
            annotations: json!({ "readOnlyHint": true, "idempotentHint": true }),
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
            description: "Open or focus an OpenScienceInfra app at a vault run or QC step.",
            annotations: json!({ "readOnlyHint": true }),
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["app", "target"],
                "properties": {
                    "app": { "type": "string", "minLength": 1 },
                    "target": { "type": "string", "minLength": 1, "description": "Vault path or runId" },
                    "step": { "type": "string" }
                }
            }),
        },
        MetaToolDef {
            name: "osi_install",
            description: "Verify Ed25519/SHA-256 registry bundle and install with approvalToken.",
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

/// Deterministic conservative BPE-like token count estimator for `tools/list` budget tests.
pub fn estimate_json_tokens(value: &Value) -> usize {
    let text = serde_json::to_string(value).unwrap_or_default();
    text.len().div_ceil(4)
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
                pinned_tools.insert(
                    exposed,
                    (
                        slug.to_owned(),
                        tool_name.clone(),
                        cap.effect.clone(),
                        cap.input_schema.clone(),
                    ),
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
        let req: Value = match serde_json::from_str(trimmed) {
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
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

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
            "ping" | "shutdown" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "ok": true }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": self.tools_list_payload()
            }),
            "tools/call" => self.handle_tools_call(id, &params),
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": mcp_apps::resources_list()
            }),
            "resources/read" => handle_resources_read(id, &params),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "Method not found" }
            }),
        };
        Some(resp)
    }

    fn handle_tools_call(&mut self, id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            let err = OsiError::new(ErrorCode::MissingRequiredArgument, "Missing tool name");
            return jsonrpc_error(id, -32602, &err);
        };
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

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
                    self.meta_strikes.record_success(&sess, "osi-mcp", name);
                    if name == "osi_open_gui" {
                        return open_gui_result(id, val);
                    }
                    tool_ok_result(id, val)
                }
                Err(err) => {
                    let tracked = if err.strike_count.is_some() {
                        err
                    } else {
                        self.meta_strikes
                            .record_failure(&sess, "osi-mcp", name, err)
                    };
                    tool_error_result(id, &tracked)
                }
            };
        }

        if let Some((slug, tool_name, effect, _)) = self.pinned_tools.get(name).cloned() {
            let res = if matches!(effect.as_str(), "write" | "egress") {
                self.execute_broker_act(&slug, &tool_name, args, None, None)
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
            let example = pack
                .and_then(|p| p.skill_digest.as_ref())
                .and_then(|d| d.get("workflows"))
                .and_then(Value::as_array)
                .and_then(|w| w.first())
                .and_then(|w| w.get("example"))
                .cloned();
            let widgets = mcp_apps::widgets_for_app(&m.app);
            let mut found = json!({
                "app": m.app,
                "name": m.name,
                "version": m.version,
                "tier": m.tier,
                "discipline": m.discipline,
                "score": m.score,
                "capabilities": m.capabilities,
                "topCapabilitySchema": m.top_capability_schema,
                "example": example,
                "topSkillRules": m.top_skill_rules,
                "preflight": preflight
            });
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
        let mut clinical_wsi = target_path.as_deref().is_some_and(is_clinical_wsi_extension);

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

    fn call_job(&self, args: &Value) -> Result<Value> {
        self.enforce_strict_offline_client(None)?;

        let action = args["action"].as_str().unwrap_or("");
        match action {
            "list" => {
                let jobs = self.broker.jobs().list_jobs(25)?;
                Ok(json!({ "jobs": jobs }))
            }
            "status" => {
                let job_id = req_job_id(args)?;
                let job = self.broker.jobs().get_job(job_id)?;
                Ok(json!({
                    "jobId": job.job_id,
                    "status": job.status,
                    "done": job.progress_done,
                    "total": job.progress_total
                }))
            }
            "wait" => {
                let job_id = req_job_id(args)?;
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
                let pack_floor = self
                    .broker
                    .catalog()
                    .get(&job.app)
                    .map(|p| p.privacy_floor)
                    .unwrap_or(PrivacyTier::OpenLocalDefault);
                let items = self.broker.jobs().get_job_items(job_id)?;
                let any_clinical = items
                    .iter()
                    .any(|it| is_clinical_wsi_extension(Path::new(&it.item_key)))
                    || serde_json::from_str::<Value>(&job.args_json)
                        .ok()
                        .as_ref()
                        .and_then(extract_target_path_for_privacy)
                        .as_deref()
                        .is_some_and(is_clinical_wsi_extension);
                let item_floor = if any_clinical {
                    PrivacyTier::StrictOffline
                } else {
                    PrivacyTier::OpenLocalDefault
                };
                osi_core::privacy::PrivacyShield::effective(
                    &[self.options.privacy, pack_floor, item_floor],
                    None,
                )
                .check_client(self.options.host_launched, self.options.attested_local_model)?;
                Ok(json!({
                    "job": job,
                    "items": items
                }))
            }
            "cancel" => {
                let job_id = req_job_id(args)?;
                let job = self.broker.jobs().cancel_job(job_id)?;
                Ok(json!({
                    "jobId": job.job_id,
                    "status": job.status
                }))
            }
            "resume" => {
                let job_id = req_job_id(args)?;
                let job = self.broker.jobs().get_job(job_id)?;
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

        if matches!(action, "read_summary" | "lineage" | "read_untrusted_text") {
            let target_floor = mcp_apps::target_privacy_floor(self.broker.vault(), rel)?;
            osi_core::privacy::PrivacyShield::effective(
                &[self.options.privacy, target_floor],
                Some(Path::new(rel)),
            )
            .check_client(self.options.host_launched, self.options.attested_local_model)?;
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
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') {
                        continue;
                    }
                    let meta = entry.metadata()?;
                    entries.push(json!({
                        "name": name,
                        "kind": if meta.is_dir() { "dir" } else { "file" },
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
                    "json" => serde_json::from_slice::<Value>(&fs::read(&path)?)?,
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
                        } else {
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
                    path.join("osi-run.json")
                } else {
                    path
                };
                let data: Value = serde_json::from_slice(&fs::read(run_file)?)?;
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
                Ok(json!({
                    "legacy": accepted.legacy,
                    "manifest": accepted.manifest,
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
        let registry_bytes = fs::read(&registry_path)?;
        let keys: TrustedKeys = serde_json::from_slice(&fs::read(&keys_path)?)?;
        let registry = parse_registry(&registry_bytes)?;

        // Read-only signature + expiry + anti-rollback check before touching osi_home on disk.
        let targets_bytes = registry.targets_bytes()?;
        let reg_doc: Value = serde_json::from_slice(&registry_bytes)?;
        let sig_ok = reg_doc
            .pointer("/signing/signatures")
            .and_then(Value::as_array)
            .is_some_and(|sigs| {
                sigs.iter().any(|s| {
                    let Some(kid) = s.get("keyId").and_then(Value::as_str) else {
                        return false;
                    };
                    let Some(sig_hex) = s.get("sigHex").and_then(Value::as_str) else {
                        return false;
                    };
                    keys.get(kid).is_some_and(|key| {
                        osi_core::manifest::verify_ed25519(key, &targets_bytes, sig_hex).is_ok()
                    })
                })
            });
        if !sig_ok {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Signature verification failed",
            ));
        }
        let expires_iso = reg_doc
            .pointer("/signing/expiresIso")
            .and_then(Value::as_str)
            .unwrap_or("");
        let expires = time::OffsetDateTime::parse(
            expires_iso,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| {
            OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Untrusted or malformed registry expiry",
            )
        })?;
        if expires <= time::OffsetDateTime::now_utc() {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Registry catalog expired",
            ));
        }

        let state_path = osi_home.join("registry.state.json");
        if state_path.is_file()
            && !fs::symlink_metadata(&state_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
        {
            let prev: Value = serde_json::from_slice(&fs::read(&state_path)?)?;
            let prior = prev
                .get("targetsVersion")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let digest = osi_core::canonical::sha256_hex(&targets_bytes);
            if registry.targets_version() < prior
                || (registry.targets_version() == prior
                    && prev.get("targetsSha256").and_then(Value::as_str) != Some(digest.as_str()))
            {
                return Err(OsiError::new(
                    ErrorCode::SignatureVerificationFailed,
                    "Untrusted, expired or stale registry target",
                ));
            }
        }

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

        let args_sha = canonical_sha256(args)?;
        let bundle_dir = self
            .options
            .bundle_dir
            .clone()
            .unwrap_or_else(|| osi_home.join("cache").join(app).join(&version));
        let manifest_path = bundle_dir.join("osi-app.json");
        let tools_path = bundle_dir.join("schemas.json");
        let bundle_path = bundle_dir.join("bundle.bin");

        let manifest_bytes = fs::read(&manifest_path)?;
        let tools_bytes = fs::read(&tools_path)?;
        let bundle_bytes = fs::read(&bundle_path)?;

        let platform = current_platform_key();
        let plat_obj = target_entry
            .pointer(&format!("/platforms/{platform}"))
            .ok_or_else(|| {
                OsiError::new(
                    ErrorCode::SignatureVerificationFailed,
                    "Target platform missing from registry",
                )
            })?;
        osi_core::manifest::verify_artifact(
            &bundle_bytes,
            plat_obj["sha256"].as_str().unwrap_or(""),
            plat_obj["sizeBytes"].as_u64().unwrap_or(u64::MAX),
        )?;
        if target_entry["manifestSha256"] != osi_core::canonical::sha256_hex(&manifest_bytes)
            || target_entry["toolManifestSha256"] != osi_core::canonical::sha256_hex(&tools_bytes)
        {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Manifest SHA-256 mismatch against signed registry",
            ));
        }
        let manifest = osi_core::manifest::parse_manifest(&manifest_bytes)?;
        if manifest.id != app || manifest.version != version {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "Manifest id/version mismatch",
            ));
        }

        // An assistant may ask for an install, but only a person may accept wider permissions.
        let store = DynamicStore::new(&osi_home)?;
        let change = store.permission_change(&manifest)?;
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

        let Some(token) = approval_token else {
            return Ok(json!({
                "status": "approval_required",
                "app": app,
                "version": version,
                "targetsVersion": registry.targets_version(),
                "argsSha256": args_sha,
                "permissions": manifest.permissions,
                "privacyFloor": manifest.privacy_floor,
                "permissionChange": change
            }));
        };

        // Approval token is bound to (tool="osi_install", argsSha256 without approvalToken)
        let mut plan_args = args.clone();
        if let Some(obj) = plan_args.as_object_mut() {
            obj.remove("approvalToken");
        }
        let plan_args_sha = canonical_sha256(&plan_args)?;
        self.broker
            .jobs()
            .consume_approval(token, "osi_install", &plan_args_sha, None)?;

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
        let receipt = store.install_app(&package, None)?;
        let _ = self.broker.reload_catalog();
        serde_json::to_value(receipt).map_err(Into::into)
    }

    pub fn serve_reader_writer<R: BufRead, W: Write>(&mut self, reader: R, mut writer: W) -> Result<()> {
        for line in reader.lines() {
            let line = line?;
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

fn write_job_meta_sidecar(vault_root: &Path, job_id: &str, meta: &Value) -> Result<()> {
    let dir = vault_root.join(".osi").join("job_meta");
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{job_id}.json"));
    let bytes = serde_json::to_vec_pretty(meta)?;
    fs::write(path, bytes)?;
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
