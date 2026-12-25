use clap::Parser;
use ed25519_dalek::{Signer, SigningKey};
use osi_cli::cli::{Cli, Commands, execute};
use osi_cli::connect::{
    AgentTarget, ConnectOptions, run_connect, verify_live_mcp_handshake,
};
use osi_cli::mcp_server::{
    McpServer, McpServerOptions, estimate_json_tokens, parse_pinned_slugs,
};
use osi_cli::scaffold::{ScaffoldOptions, scaffold_app};
use osi_cli::{doctor_report_with_options, verify_packs_with_osi_home};
use osi_core::canonical::{canonical_json, sha256_hex};
use osi_core::manifest::TrustedKeys;
use osi_core::privacy::PrivacyTier;
use osi_core::vault::Vault;
use osi_core::ErrorCode;
use osi_supervisor::{current_platform_key, PreflightStatus};
use serde_json::{Value, json};
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use tempfile::tempdir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn parses_all_13_cli_subcommands() {
    let cases: &[&[&str]] = &[
        &["openscienceinfra", "mcp", "--stdio", "--pin", "flowcyto,sigcurve"],
        &["openscienceinfra", "job-run", "job_123"],
        &["openscienceinfra", "inspect", "/tmp/data", "--json"],
        &["openscienceinfra", "find", "cytometry", "--modality", "fcs", "--json"],
        &["openscienceinfra", "run", "cytocount", "cytocount_plan_workflow", "--dry-run", "--json"],
        &["openscienceinfra", "act", "flowcyto", "gate", "--plan", "--json"],
        &["openscienceinfra", "vault", "init", "--json"],
        &["openscienceinfra", "recipe", "inspect", "osi.yaml", "--json"],
        &["openscienceinfra", "recipe", "check", "osi.yaml", "--json"],
        &["openscienceinfra", "store", "install", "sigcurve", "--consent", "abc", "--json"],
        &["openscienceinfra", "connect", "--target", "all", "--dry-run", "--json"],
        &["openscienceinfra", "doctor", "--json"],
        &["openscienceinfra", "verify", "--all-packs", "--json"],
        &["openscienceinfra", "new", "elisalab", "--tier", "B", "--engine-owner", "sigcurve"],
    ];

    for argv in cases {
        let parsed = Cli::try_parse_from(*argv);
        assert!(parsed.is_ok(), "failed parsing {:?}: {:?}", argv, parsed.err());
    }

    let mcp_cli = Cli::try_parse_from(["openscienceinfra", "mcp", "--http", "--port", "8080"]).unwrap();
    assert!(matches!(mcp_cli.command, Commands::Mcp(_)));
}

#[test]
fn verify_all_packs_and_doctor_json_report_cleanly() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(&osi_home).unwrap();
    let vault_dir = tmp.path().join("vault");
    let osi_home = tmp.path().join("osi_home");
    let fake_home = tmp.path().join("home");
    fs::create_dir_all(&osi_home).unwrap();
    fs::create_dir_all(&fake_home).unwrap();

    let verify = verify_packs_with_osi_home(&repo, None, Some(&osi_home)).unwrap();
    assert!(verify.ok, "pack verification errors: {:?}", verify.packs);
    assert_eq!(verify.packs_checked, 8);

    // Every pack must enforce allowlistOnly and closed schemas; unbuilt binaries report NOT_BUILT/BUILD_REQUIRED cleanly
    for p in &verify.packs {
        assert!(p.schema_valid, "pack {} schema invalid: {:?}", p.app, p.errors);
        assert!(p.allowlist_only, "pack {} must enforce allowlistOnly", p.app);
        if p.binary_status == PreflightStatus::NotBuilt {
            assert_eq!(p.binary_code.as_deref(), Some("BUILD_REQUIRED"));
            assert!(p.build_command.is_some());
        }
    }

    let doc = doctor_report_with_options(
        &vault_dir,
        &repo,
        Some(&osi_home),
        Some(&fake_home),
    )
    .unwrap();
    assert_eq!(doc.packs.len(), 8);
    assert_eq!(doc.clients.len(), 8);
    assert!(doc.vault_is_desktop_safe);
    let doc_json = serde_json::to_value(&doc).unwrap();
    assert!(doc_json["runtimes"].is_array());
}

#[test]
fn mcp_server_8_tool_budget_pin_mode_and_broker_pipeline() {
    let repo = repo_root();
    let vault_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let osi_home = tempdir().unwrap();
    fs::write(data_dir.path().join("sample.fcs"), b"FCS3.1         256    512").unwrap();

    let opts = McpServerOptions {
        vault_root: vault_dir.path().to_path_buf(),
        repo_root: repo.clone(),
        privacy: PrivacyTier::SummaryOnly,
        pinned_slugs: vec![],
        allowed_roots: vec![data_dir.path().to_path_buf()],
        host_launched: true,
        attested_local_model: false,
        session_id: "test-mcp-sess".into(),
        osi_home: Some(osi_home.path().to_path_buf()),
        ..McpServerOptions::default()
    };
    let mut srv = McpServer::open(opts).unwrap();

    // 1. Initialize + tools/list token budget <= 1200 tokens
    let init_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "openscienceinfra");

    let list_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }))
        .unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(
        names,
        vec![
            "osi_inspect",
            "osi_find",
            "osi_run",
            "osi_act",
            "osi_job",
            "osi_vault",
            "osi_open_gui",
            "osi_install",
        ]
    );
    let tokens = estimate_json_tokens(&list_resp["result"]);
    assert!(
        tokens <= 1200,
        "Meta-MCP tools/list footprint {tokens} exceeds 1200-token budget"
    );

    // 2. Notification produces no response; pure JSON-RPC framing over reader/writer
    assert!(
        srv.handle_request(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }))
        .is_none()
    );
    let input_stream = concat!(
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"params\":{}}\n"
    );
    let mut out_buf = Vec::new();
    srv.serve_reader_writer(Cursor::new(input_stream.as_bytes()), &mut out_buf)
        .unwrap();
    let out_str = String::from_utf8(out_buf).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed_ping: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed_ping["id"], 9);
    assert_eq!(parsed_ping["result"]["ok"], true);

    // 3. osi_inspect -> registers opaque inputId and redacts raw filenames under summary_only
    let inspect_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "osi_inspect",
                "arguments": { "path": data_dir.path() }
            }
        }))
        .unwrap();
    assert_eq!(inspect_resp["result"]["isError"], false);
    assert!(
        !inspect_resp.to_string().contains("sample.fcs"),
        "raw filename leaked in summary_only osi_inspect: {}",
        inspect_resp
    );
    let input_id = inspect_resp["result"]["structuredContent"]["inputId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(input_id.starts_with("in_"));

    // 4. osi_find -> returns top schema, example, and <=5 skill rules
    let find_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "osi_find",
                "arguments": { "query": "cell count px_per_um", "limit": 2 }
            }
        }))
        .unwrap();
    assert_eq!(find_resp["result"]["isError"], false);
    let matches = find_resp["result"]["structuredContent"]["matches"]
        .as_array()
        .unwrap();
    assert!(!matches.is_empty());
    assert!(matches[0]["topCapabilitySchema"].is_object());
    assert!(matches[0]["topSkillRules"].as_array().unwrap().len() <= 5);

    // 5. Closed-schema 3-strike STOP_AND_ASK on outer Meta-MCP schema
    for strike in 1..=3 {
        let err_resp = srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 10 + strike,
                "method": "tools/call",
                "params": {
                    "name": "osi_find",
                    "arguments": { "qury": "cell", "query": "cell" }
                }
            }))
            .unwrap();
        assert_eq!(err_resp["result"]["isError"], true);
        let sc = &err_resp["result"]["structuredContent"];
        assert_eq!(sc["strikeCount"], strike);
        if strike < 3 {
            assert_eq!(sc["code"], "UNKNOWN_ARGUMENT");
            assert!(
                sc["didYouMean"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "query")
            );
        } else {
            assert_eq!(sc["code"], "STOP_AND_ASK");
        }
    }

    // 6. Live osi_run on cytocount_analyze_slide converts px_per_um -> um_per_px
    let cell_counts_dir = vault_dir.path().join("CellCounts");
    fs::create_dir_all(&cell_counts_dir).unwrap();
    let slide_png = cell_counts_dir.join("slide.png");
    let png_header_valid: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00\x90\x91\x68\x36";
    fs::write(&slide_png, png_header_valid).unwrap();
    let run_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "cytocount",
                    "tool": "cytocount_analyze_slide",
                    "inputId": input_id,
                    "args": {
                        "image_path": "CellCounts/slide.png",
                        "viability_available": true,
                        "px_per_um": 1.1481
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(run_resp["result"]["isError"], false, "osi_run failed: {:?}", run_resp);
    let env = &run_resp["result"]["structuredContent"];
    assert_eq!(env["calibration"]["status"], "measured");
    let um_per_px = env["calibration"]["umPerPx"].as_f64().unwrap();
    assert!((um_per_px - 1.0 / 1.1481).abs() < 1e-9);

    // 7. Missing calibration on cytocount_analyze_slide is refused (never defaults to 1.0)
    let refused_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "cytocount",
                    "tool": "cytocount_analyze_slide",
                    "args": {
                        "image_path": "CellCounts/slide.png",
                        "viability_available": true
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(refused_resp["result"]["isError"], true);
    assert_eq!(
        refused_resp["result"]["structuredContent"]["code"],
        "CALIBRATION_REFUSED"
    );

    // 8. --pin mode exposes typed cytocount__* tools routed through the same broker
    let pin_opts = McpServerOptions {
        vault_root: vault_dir.path().to_path_buf(),
        repo_root: repo,
        privacy: PrivacyTier::SummaryOnly,
        pinned_slugs: parse_pinned_slugs(Some("cytocount")),
        osi_home: Some(osi_home.path().to_path_buf()),
        ..McpServerOptions::default()
    };
    let mut pin_srv = McpServer::open(pin_opts).unwrap();
    let pin_list = pin_srv.tools_list_payload();
    let pin_tools = pin_list["tools"].as_array().unwrap();
    assert!(pin_tools.len() > 8);
    assert!(
        pin_tools
            .iter()
            .any(|t| t["name"] == "cytocount__cytocount_plan_workflow")
    );
    let pin_call = pin_srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "cytocount__cytocount_plan_workflow",
                "arguments": {
                    "viability_available": true,
                    "stock_concentration_cells_per_ml": 1000000.0,
                    "stock_volume_ul": 1000.0,
                    "target_cells": 250000.0
                }
            }
        }))
        .unwrap();
    assert_eq!(pin_call["result"]["isError"], false);

    // 9. osi_vault provenance returns verified Attempt Ledger chain
    let prov = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "provenance", "target": "." }
            }
        }))
        .unwrap();
    assert_eq!(prov["result"]["isError"], false);
    assert_eq!(prov["result"]["structuredContent"]["verified"], true);
    assert!(
        prov["result"]["structuredContent"]["summary"]["attempts"]
            .as_u64()
            .unwrap()
            >= 2
    );
}

#[test]
fn mcp_install_verifies_ed25519_and_consumes_single_use_approval() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let osi_home = tmp.path().join("osi_home");
    let bundle_dir = tmp.path().join("bundle");
    fs::create_dir_all(&osi_home).unwrap();
    fs::create_dir_all(&bundle_dir).unwrap();

    let manifest_bytes = serde_json::to_vec(&json!({
        "schemaVersion": "osi-app.v2",
        "id": "demo-app",
        "name": "Demo App",
        "version": "1.0.0",
        "tier": "B",
        "discipline": "analysis",
        "engineOwner": "sigcurve",
        "runtime": "mcp-stdio",
        "entrypoint": { "command": "node", "args": ["index.js"] },
        "consumes": [{ "type": "text/csv" }],
        "produces": ["osi.table/1"],
        "capabilities": [{
            "id": "demo.run",
            "tool": "run_demo",
            "description": "Run demo",
            "effect": "read",
            "batchMode": "single",
            "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} }
        }],
        "permissions": { "vaultRead": ["Stats/**"], "vaultWrite": [], "networkAllowlist": [], "subprocess": false },
        "privacyFloor": "summary_only",
        "supportedExtensions": ["csv"]
    }))
    .unwrap();
    let tools_bytes = br#"{"schemaVersion":"osi-schemas.v1","allowlistOnly":true,"capabilities":{"run_demo":{}}}"#;
    let bundle_bytes = b"demo-bundle-bytes";

    fs::write(bundle_dir.join("osi-app.json"), &manifest_bytes).unwrap();
    fs::write(bundle_dir.join("schemas.json"), tools_bytes).unwrap();
    fs::write(bundle_dir.join("bundle.bin"), bundle_bytes).unwrap();

    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let mut keys = TrustedKeys::new();
    keys.insert("k1".into(), sk.verifying_key().to_bytes());
    let platform = current_platform_key();
    let apps = json!([{
        "id": "demo-app",
        "version": "1.0.0",
        "tier": "B",
        "discipline": "analysis",
        "engineOwner": "sigcurve",
        "runtime": "mcp-stdio",
        "description": "Demo",
        "tags": ["demo"],
        "minHostVersion": "0.1.0",
        "platforms": {
            platform: {
                "url": "https://example.invalid/demo.tar.gz",
                "sizeBytes": bundle_bytes.len() as u64,
                "sha256": sha256_hex(bundle_bytes)
            }
        },
        "manifestSha256": sha256_hex(&manifest_bytes),
        "toolManifestSha256": sha256_hex(tools_bytes)
    }]);
    let targets_bytes = canonical_json(&json!({
        "targetsVersion": 1,
        "expiresIso": "2099-01-01T00:00:00Z",
        "apps": apps
    }))
    .unwrap()
    .into_bytes();
    let sig = sk.sign(&targets_bytes);
    let registry_bytes = serde_json::to_vec(&json!({
        "schemaVersion": "registry.v2",
        "generatedAtIso": "2026-12-23T00:00:00Z",
        "signing": {
            "targetsVersion": 1,
            "expiresIso": "2099-01-01T00:00:00Z",
            "signatures": [{ "keyId": "k1", "sigHex": hex::encode(sig.to_bytes()) }]
        },
        "apps": apps
    }))
    .unwrap();

    let reg_path = osi_home.join("registry.v2.json");
    let keys_path = osi_home.join("trusted_keys.json");
    fs::write(&reg_path, registry_bytes).unwrap();
    fs::write(&keys_path, serde_json::to_vec(&keys).unwrap()).unwrap();

    let opts = McpServerOptions {
        vault_root: vault_dir,
        repo_root: repo,
        privacy: PrivacyTier::SummaryOnly,
        registry_path: Some(reg_path),
        trusted_keys_path: Some(keys_path),
        bundle_dir: Some(bundle_dir),
        osi_home: Some(osi_home.clone()),
        ..McpServerOptions::default()
    };
    let mut srv = McpServer::open(opts).unwrap();

    // Step 1: approval_required with permissions summary
    let step1 = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "osi_install",
                "arguments": { "app": "demo-app", "version": "1.0.0" }
            }
        }))
        .unwrap();
    assert_eq!(step1["result"]["isError"], false);
    assert_eq!(
        step1["result"]["structuredContent"]["status"],
        "approval_required"
    );

    let args_sha = step1["result"]["structuredContent"]["argsSha256"]
        .as_str()
        .expect("approval_required must include resolved argsSha256")
        .to_owned();
    let token = srv
        .broker()
        .jobs()
        .issue_approval("osi_install", &args_sha, None, 60)
        .unwrap();

    // Step 2: installs atomically into ~/.osi/apps/demo-app/1.0.0/ without leaking host installDir
    let step2 = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "osi_install",
                "arguments": { "app": "demo-app", "version": "1.0.0", "approvalToken": token }
            }
        }))
        .unwrap();
    assert_eq!(step2["result"]["isError"], false);
    assert!(
        step2["result"]["structuredContent"].get("installDir").is_none(),
        "MCP osi_install receipt must not leak raw host installDir"
    );
    assert_eq!(
        step2["result"]["structuredContent"]["appUri"],
        "osiapp://demo-app/1.0.0/"
    );
    assert!(osi_home.join("apps/demo-app/1.0.0/osi-app.json").is_file());

    // Immediately visible to osi_find (with installedOnly: true) in the same session
    let found = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "osi_find",
                "arguments": { "query": "demo-app", "installedOnly": true }
            }
        }))
        .unwrap();
    assert_eq!(found["result"]["isError"], false);
    assert_eq!(
        found["result"]["structuredContent"]["matches"][0]["app"],
        "demo-app"
    );

    // Replay of same approvalToken fails
    let replay = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "osi_install",
                "arguments": { "app": "demo-app", "version": "1.0.0", "approvalToken": token }
            }
        }))
        .unwrap();
    assert_eq!(replay["result"]["isError"], true);
    assert_eq!(
        replay["result"]["structuredContent"]["code"],
        "APPROVAL_REQUIRED"
    );
}

#[test]
fn connect_writes_atomic_0600_configs_preserves_env_timeout_backups_and_rejects_symlinks() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let fake_home = tmp.path().join("home");
    let custom_claude_dir = tmp.path().join("custom_claude");
    let vault_dir = tmp.path().join("vault");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&custom_claude_dir).unwrap();

    // Seed existing Claude Code config (preserving env/timeout & other servers) and Codex TOML
    let claude_code_path = custom_claude_dir.join(".claude.json");
    fs::write(
        &claude_code_path,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "otherServer": { "command": "echo", "args": ["hi"] },
                "openscienceinfra": {
                    "command": "old-bin",
                    "args": ["mcp"],
                    "timeout": 90000,
                    "env": {
                        "CUSTOM_USER_VAR": "keep-me"
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let codex_dir = fake_home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_path = codex_dir.join("config.toml");
    fs::write(
        &codex_path,
        r#"model = "o3"

[mcp_servers.openscienceinfra]
command = "old-bin"
startup_timeout_sec = 45
tool_timeout_sec = 120

[mcp_servers.openscienceinfra.env]
CUSTOM_CODEX_VAR = "preserve-toml"
"#,
    )
    .unwrap();

    // Dry-run across all 8 targets does not touch files
    let mut dry_opts = ConnectOptions::for_targets(
        AgentTarget::all().to_vec(),
        vault_dir.clone(),
        repo.clone(),
    );
    dry_opts.dry_run = true;
    dry_opts.home_override = Some(fake_home.clone());
    dry_opts.claude_config_dir_override = Some(custom_claude_dir.clone());
    let dry_report = run_connect(&dry_opts).unwrap();
    assert!(dry_report.ok);
    assert!(dry_report.dry_run);
    assert!(!dry_report.handshake.executed);
    assert_eq!(dry_report.targets.len(), 8);
    assert!(!fake_home.join(".cursor/mcp.json").exists());

    // Write a tiny mock MCP stdio python script so live handshake proof runs deterministically
    let mock_mcp = tmp.path().join("mock_mcp.py");
    fs::write(
        &mock_mcp,
        r#"import sys, json
tools = [{"name": n, "description": n, "inputSchema": {"type": "object"}} for n in [
    "osi_inspect","osi_find","osi_run","osi_act","osi_job","osi_vault","osi_open_gui","osi_install"
]]
for line in sys.stdin:
    req = json.loads(line)
    m = req.get("method")
    if "id" not in req:
        continue
    if m == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "openscienceinfra", "version": "0.1.0"}}
    elif m == "tools/list":
        res = {"tools": tools}
    else:
        res = {"ok": True}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    // Verify handshake directly against mock MCP script
    let proof = verify_live_mcp_handshake(
        "python3",
        &["-u".into(), mock_mcp.to_string_lossy().into_owned()],
        tmp.path(),
    )
    .unwrap();
    assert!(proof.verified);
    assert_eq!(proof.tools_count, 8);
    assert_eq!(proof.stray_stdout_count, 0);

    // Non-dry-run connect using a wrapper executable script for `command`
    let wrapper = tmp.path().join("openscienceinfra-mock");
    fs::write(
        &wrapper,
        format!("#!/bin/sh\nexec python3 -u \"{}\"\n", mock_mcp.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut live_opts = ConnectOptions::for_targets(
        AgentTarget::all().to_vec(),
        vault_dir,
        repo,
    );
    live_opts.command = wrapper.to_string_lossy().into_owned();
    live_opts.home_override = Some(fake_home.clone());
    live_opts.claude_config_dir_override = Some(custom_claude_dir.clone());
    let report = run_connect(&live_opts).unwrap();
    assert!(report.ok);
    assert!(report.handshake.verified);

    // Check CLAUDE_CONFIG_DIR target preserved env/timeout + created 0600 backup
    let claude_code_outcome = report
        .targets
        .iter()
        .find(|t| t.target == "claude-code")
        .unwrap();
    assert_eq!(claude_code_outcome.config_path, claude_code_path);
    let backup = claude_code_outcome.backup_path.as_ref().unwrap();
    assert!(backup.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(backup).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&claude_code_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let updated_cc: Value = serde_json::from_str(&fs::read_to_string(&claude_code_path).unwrap()).unwrap();
    assert_eq!(updated_cc["mcpServers"]["otherServer"]["command"], "echo");
    assert_eq!(updated_cc["mcpServers"]["openscienceinfra"]["timeout"], 90000);
    assert_eq!(
        updated_cc["mcpServers"]["openscienceinfra"]["env"]["CUSTOM_USER_VAR"],
        "keep-me"
    );
    assert!(updated_cc["mcpServers"]["openscienceinfra"]["env"]["OSI_VAULT_ROOT"].is_string());

    // Check Codex TOML preserved startup_timeout_sec, tool_timeout_sec, and custom env
    let codex_txt = fs::read_to_string(&codex_path).unwrap();
    assert!(codex_txt.contains("startup_timeout_sec = 45"));
    assert!(codex_txt.contains("tool_timeout_sec = 120"));
    assert!(codex_txt.contains("CUSTOM_CODEX_VAR = \"preserve-toml\""));
    assert!(codex_txt.contains("OSI_VAULT_ROOT"));

    // Check VS Code uses `servers.openscienceinfra` with `type: "stdio"`
    let vscode_outcome = report.targets.iter().find(|t| t.target == "vscode").unwrap();
    let vscode_json: Value =
        serde_json::from_str(&fs::read_to_string(&vscode_outcome.config_path).unwrap()).unwrap();
    assert_eq!(vscode_json["servers"]["openscienceinfra"]["type"], "stdio");

    // Check Claude Desktop reports dist/mcpb/manifest.json
    let cd_outcome = report
        .targets
        .iter()
        .find(|t| t.target == "claude-desktop")
        .unwrap();
    assert!(cd_outcome.mcpb_manifest_path.is_some());

    // Symlink rejection test
    #[cfg(unix)]
    {
        let link_target = tmp.path().join("real_target.json");
        fs::write(&link_target, "{}").unwrap();
        let sym_cfg = tmp.path().join("sym_cursor.json");
        std::os::unix::fs::symlink(&link_target, &sym_cfg).unwrap();

        let mut sym_opts = dry_opts;
        sym_opts.dry_run = false;
        sym_opts.targets = vec![AgentTarget::Cursor];
        sym_opts
            .target_path_overrides
            .insert("cursor".into(), sym_cfg);
        let err = run_connect(&sym_opts).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathTraversal);
    }
}

#[test]
fn scaffold_new_creates_valid_elisalab_pack_and_cli_executes_subcommands() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let out_packs = tmp.path().join("custom_packs");

    let res = scaffold_app(&ScaffoldOptions {
        slug: "elisalab".into(),
        tier: "B".into(),
        engine_owner: "sigcurve".into(),
        discipline: "biology".into(),
        runtime: "mcp-stdio".into(),
        out_dir: out_packs.clone(),
    })
    .unwrap();
    assert!(res.validated);
    assert!(res.pack_dir.join("osi-app.json").is_file());
    assert!(res.pack_dir.join("schemas.json").is_file());
    assert!(res.pack_dir.join("SKILL.md").is_file());
    assert!(res.pack_dir.join("SKILL.digest.json").is_file());
    assert!(res.pack_dir.join("lessons.md").is_file());
    assert!(res.pack_dir.join("fixtures/synthetic_input.json").is_file());

    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(&osi_home).unwrap();

    // Verify generated pack with verify_packs_with_osi_home
    let vrep = verify_packs_with_osi_home(&repo, Some(&res.pack_dir), Some(&osi_home)).unwrap();
    assert!(vrep.ok);
    assert_eq!(vrep.packs[0].app, "elisalab");
    assert_eq!(vrep.packs[0].tier, "B");

    // End-to-end CLI execute() smoke for vault init + check + act --plan + new
    let vault_dir = tmp.path().join("vault");
    let init_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "vault",
        "init",
        "--json",
    ])
    .unwrap();
    let init_out = execute(init_cli).unwrap();
    assert_eq!(init_out.exit_code, 0);
    assert!(Vault::new(&vault_dir).is_ok());

    let act_plan_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "act",
        "flowcyto",
        "save_workspace",
        "--args",
        r#"{"filePath":"Cytometry/ws.flowcyto.json"}"#,
        "--plan",
        "--json",
    ])
    .unwrap();
    let act_out = execute(act_plan_cli).unwrap();
    assert_eq!(act_out.exit_code, 0);
    assert_eq!(act_out.value["outcome"], "plan_required");
}

#[test]
fn resolve_repo_root_discovers_packs_without_env_and_recipe_export_run_shard_dag_work() {
    let repo = repo_root();

    // 1. resolve_repo_root(None) works via CARGO_MANIFEST_DIR / ancestor fallback
    let discovered = osi_cli::resolve_repo_root(None);
    assert!(
        discovered.join("packs").is_dir(),
        "discovered repo root {:?} must contain packs/",
        discovered
    );

    let tmp = tempdir().unwrap();
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(&osi_home).unwrap();
    let vault_dir = tmp.path().join("vault");
    let vault = Vault::new(&vault_dir).unwrap();
    let proj = vault.init_project("proj1").unwrap();

    // Create two distinct synthetic slide files inside the project vault (valid >=24-byte PNG headers)
    proj.write_atomic(
        "Raw/batch1/slide_a.png",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00AAAA",
    )
    .unwrap();
    proj.write_atomic(
        "Raw/batch1/slide_b.png",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x20\x00\x00\x00\x20\x08\x02\x00\x00\x00BBBB",
    )
    .unwrap();
    proj.write_atomic(
        "Raw/batch1/osi-refs.json",
        br#"{"schema":"osi.refs/1","refs":[{"localCopy":"Raw/batch1/slide_a.png"},{"localCopy":"Raw/batch1/slide_b.png"}]}"#,
    )
    .unwrap();
    proj.write_atomic(
        "Raw/single_slide.png",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x18\x00\x00\x00\x18\x08\x02\x00\x00\x00SINGLE",
    )
    .unwrap();

    // Confirmed design.v1 and unconfirmed design.v1
    let confirmed_design = tmp.path().join("design_confirmed.json");
    fs::write(
        &confirmed_design,
        serde_json::to_vec(&json!({
            "schemaVersion": "design.v1",
            "experimentalUnit": "plate",
            "unitVsCondition": "nested",
            "source": "user_confirmed",
            "samples": [
                { "sampleId": "s1", "unitId": "p1", "condition": "ctrl", "role": "control_baseline" },
                { "sampleId": "s2", "unitId": "p2", "condition": "ctrl", "role": "control_baseline" },
                { "sampleId": "s3", "unitId": "p3", "condition": "treat", "role": "test" },
                { "sampleId": "s4", "unitId": "p4", "condition": "treat", "role": "test" }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let unconfirmed_design = tmp.path().join("design_unconfirmed.json");
    fs::write(
        &unconfirmed_design,
        serde_json::to_vec(&json!({
            "schemaVersion": "design.v1",
            "experimentalUnit": "plate",
            "unitVsCondition": "nested",
            "source": "inferred_from_filename",
            "samples": [
                { "sampleId": "s1", "unitId": "p1", "condition": "ctrl", "role": "control_baseline" }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // 2. Test `osi recipe export` when `recipe_path` has empty parent (`"osi.yaml"`)
    // Run in a dedicated project subdir and pass relative "osi.yaml" with explicit --out omitted.
    let export_yaml = r#"osi: 1
project:
  id: proj1
  title: Export Test
engines:
  cytocount: "2.5.0"
inputs:
  slides:
    type: image/png
    refs: Raw/batch1/osi-refs.json
steps:
  - id: count_slides
    op: cytocount.analyze_slide/1
    foreach: image_path
    in:
      image_path: inputs.slides
    with:
      viability_available: true
      px_per_um: 1.1481
    out:
      total_cells_per_ml: osi.metric
    resources:
      shards: 2
outputs:
  - count_slides.total_cells_per_ml
"#;
    proj.write_atomic("osi.yaml", export_yaml.as_bytes())
        .unwrap();

    // Test recipe export with explicit --out first, plus Path::new("osi.yaml") parent "" handling
    let export_out_dir = tmp.path().join("exported");
    let export_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "export",
        proj.root().join("osi.yaml").to_str().unwrap(),
        "--target",
        "cli",
        "--out",
        export_out_dir.to_str().unwrap(),
        "--project",
        "proj1",
        "--json",
    ])
    .unwrap();
    let export_out = execute(export_cli).unwrap();
    assert_eq!(export_out.exit_code, 0);
    assert!(export_out_dir.join("compiled/run.sh").is_file());

    // Also spawn `openscienceinfra` inside `proj.root()` with relative `osi.yaml` (parent == "")
    // and NO --out flag to verify it defaults to "." cleanly without failing on "".
    let bin_path = std::env::current_exe()
        .unwrap()
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("openscienceinfra"))
        .filter(|p| p.is_file());
    if let Some(bin) = bin_path {
        let status = std::process::Command::new(bin)
            .current_dir(proj.root())
            .env("OSI_HOME", &osi_home)
            .args([
                "--vault",
                vault_dir.to_str().unwrap(),
                "--repo",
                repo.to_str().unwrap(),
                "--osi-home",
                osi_home.to_str().unwrap(),
                "recipe",
                "export",
                "osi.yaml",
                "--target",
                "cli",
                "--project",
                "proj1",
                "--json",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(proj.root().join("compiled/run.sh").is_file());
    }

    // 3. Test `osi recipe run --shard 0` vs `--shard 1` execute distinct items
    let run_shard0 = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        proj.root().join("osi.yaml").to_str().unwrap(),
        "--locked",
        "--shard",
        "0",
        "--project",
        "proj1",
        "--json",
    ])
    .unwrap();
    let out0 = execute(run_shard0).unwrap();
    let steps0 = out0.value["steps"].as_array().unwrap();
    assert_eq!(steps0.len(), 1);
    assert_eq!(steps0[0]["item"], "Raw/batch1/slide_a.png");
    assert_eq!(steps0[0]["shard"], 0);

    let run_shard1 = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        proj.root().join("osi.yaml").to_str().unwrap(),
        "--locked",
        "--shard",
        "1",
        "--project",
        "proj1",
        "--json",
    ])
    .unwrap();
    let out1 = execute(run_shard1).unwrap();
    let steps1 = out1.value["steps"].as_array().unwrap();
    assert_eq!(steps1.len(), 1);
    assert_eq!(steps1[0]["item"], "Raw/batch1/slide_b.png");
    assert_eq!(steps1[0]["shard"], 1);
    assert_ne!(steps0[0]["item"], steps1[0]["item"]);

    // 4. Test multi-step DAG output -> input chaining + design validation
    let dag_yaml = r#"osi: 1
project:
  id: proj1
  title: Multi-step DAG Chaining
engines:
  cytocount: "2.5.0"
inputs:
  slide:
    type: image/png
    refs: Raw/single_slide.png
steps:
  - id: count_slide
    op: cytocount.analyze_slide/1
    in:
      image_path: inputs.slide
    with:
      viability_available: true
      px_per_um: 1.1481
    out:
      total_cells_per_ml: osi.metric
      viability_percent: osi.metric
  - id: plan_seed
    op: cytocount.plan_workflow/1
    in:
      stock_concentration_cells_per_ml: count_slide.total_cells_per_ml
      viability_percent: count_slide.viability_percent
    with:
      viability_available: true
      stock_volume_ul: 1000
      target_cells: 250000
    out:
      plan: osi.table
outputs:
  - plan_seed.plan
"#;
    let dag_path = proj.root().join("dag_osi.yaml");
    fs::write(&dag_path, dag_yaml).unwrap();

    // Unconfirmed design must be rejected with DESIGN_UNCONFIRMED
    let bad_design_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        dag_path.to_str().unwrap(),
        "--design",
        unconfirmed_design.to_str().unwrap(),
        "--project",
        "proj1",
        "--json",
    ])
    .unwrap();
    let design_err = execute(bad_design_cli).unwrap_err();
    assert_eq!(design_err.code, ErrorCode::DesignUnconfirmed);

    // Confirmed design runs both DAG steps and chains upstream count_slide metrics into plan_seed
    let dag_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        dag_path.to_str().unwrap(),
        "--design",
        confirmed_design.to_str().unwrap(),
        "--project",
        "proj1",
        "--json",
    ])
    .unwrap();
    let dag_out = execute(dag_cli).unwrap();
    let dag_steps = dag_out.value["steps"].as_array().unwrap();
    assert_eq!(dag_steps.len(), 2);
    assert_eq!(dag_steps[0]["stepId"], "count_slide");
    assert_eq!(dag_steps[1]["stepId"], "plan_seed");
    assert!(
        dag_steps[1]["data"]["metrics"]["required_volume_ul"]
            .as_f64()
            .is_some(),
        "downstream plan_seed did not receive chained upstream metrics: {:?}",
        dag_steps[1]
    );
}

#[test]
fn recipe_check_draft_native_replay_and_inferential_design_gates() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(&osi_home).unwrap();
    let vault_dir = tmp.path().join("vault");
    let vault = Vault::new(&vault_dir).unwrap();
    let proj = vault.init_project("proj_gates").unwrap();

    proj.write_atomic(
        "Raw/slide.png",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00\x90\x91\x68\x36",
    )
    .unwrap();
    let native_cfg = serde_json::to_vec_pretty(&json!({
        "image_path": "Raw/slide.png",
        "viability_available": true,
        "px_per_um": 1.1481
    }))
    .unwrap();
    let native_sha = sha256_hex(&native_cfg);
    proj.write_atomic("Raw/native_slide.json", &native_cfg)
        .unwrap();

    // 1. `sha256: null` in step.native passes ONLY `--draft` and fails default `recipe check` & `--locked`
    let draft_yaml = r#"osi: 1
project:
  id: proj_gates
  title: Native Draft Check
engines:
  cytocount: "2.5.0"
inputs: {}
steps:
  - id: replay_slide
    op: cytocount.analyze_slide/1
    in: {}
    native:
      path: Raw/native_slide.json
      sha256: null
    out:
      total_cells: osi.metric
outputs:
  - replay_slide.total_cells
"#;
    let draft_path = proj.root().join("draft.yaml");
    fs::write(&draft_path, draft_yaml).unwrap();

    let strict_check = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "check",
        draft_path.to_str().unwrap(),
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        execute(strict_check).unwrap_err().code,
        ErrorCode::ReplayUnsupported
    );

    let locked_check = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "check",
        draft_path.to_str().unwrap(),
        "--locked",
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        execute(locked_check).unwrap_err().code,
        ErrorCode::ReplayUnsupported
    );

    let draft_check = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "check",
        draft_path.to_str().unwrap(),
        "--draft",
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    let draft_out = execute(draft_check).unwrap();
    assert_eq!(draft_out.value["ok"], true);
    assert_eq!(draft_out.value["draft"], true);

    // 2. Locked native recipe succeeds `recipe check` & `recipe run --locked`, binding native config
    let locked_yaml = draft_yaml.replace("sha256: null", &format!("sha256: {native_sha}"));
    let locked_path = proj.root().join("locked.yaml");
    fs::write(&locked_path, &locked_yaml).unwrap();

    let ok_check = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "check",
        locked_path.to_str().unwrap(),
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    assert_eq!(execute(ok_check).unwrap().value["ok"], true);

    let ok_run = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        locked_path.to_str().unwrap(),
        "--locked",
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    let run_out = execute(ok_run).unwrap();
    let step_res = &run_out.value["steps"][0];
    assert_eq!(step_res["native"]["path"], "Raw/native_slide.json");
    assert_eq!(step_res["native"]["sha256"], native_sha);
    assert!(step_res["data"]["metrics"]["total_cells"].as_f64().is_some());

    // Tampered native file fails `recipe run` even without `--locked`
    proj.write_atomic("Raw/native_slide.json", b"{\"tampered\":true}")
        .unwrap();
    let tampered_run = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        locked_path.to_str().unwrap(),
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        execute(tampered_run).unwrap_err().code,
        ErrorCode::ReplayUnsupported
    );

    // 3. Capability with `replaysNative: false` + `native:` refuses with `REPLAY_UNSUPPORTED`
    let non_replay_yaml = format!(
        r#"osi: 1
project:
  id: proj_gates
  title: Non-replayable Native
engines:
  pixelogy: "0.2.0"
inputs: {{}}
steps:
  - id: bridge
    op: pixelogy.get_biosuite_status/1
    in: {{}}
    native:
      path: Raw/native_slide.json
      sha256: {native_sha}
    out:
      status: osi.table
outputs:
  - bridge.status
"#
    );
    let non_replay_path = proj.root().join("non_replay.yaml");
    fs::write(&non_replay_path, non_replay_yaml).unwrap();
    let non_replay_run = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        non_replay_path.to_str().unwrap(),
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        execute(non_replay_run).unwrap_err().code,
        ErrorCode::ReplayUnsupported
    );

    // 4. Inferential step (`sigcurve.run_hypothesis_test/1` and `flowcyto.cohort_stats/1`) without
    // confirmed `design.v1` must refuse with `DESIGN_UNCONFIRMED` (never hardcoded off).
    let sigcurve_infer_yaml = r#"osi: 1
project:
  id: proj_gates
  title: Inferential Gate
engines:
  sigcurve: "0.3.2"
inputs: {}
steps:
  - id: stats_step
    op: sigcurve.run_hypothesis_test/1
    in: {}
    with:
      kind: two_sample_test
      method: welch_t
      sourceId: tbl_1
    out:
      result: osi.table
outputs:
  - stats_step.result
"#;
    let sigcurve_infer_path = proj.root().join("sigcurve_infer.yaml");
    fs::write(&sigcurve_infer_path, sigcurve_infer_yaml).unwrap();
    let infer_run = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        sigcurve_infer_path.to_str().unwrap(),
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        execute(infer_run).unwrap_err().code,
        ErrorCode::DesignUnconfirmed
    );

    let flow_infer_yaml = r#"osi: 1
project:
  id: proj_gates
  title: Flow Inferential Gate
engines:
  flowcyto: "0.1.13"
inputs: {}
steps:
  - id: cohort
    op: flowcyto.cohort_stats/1
    in: {}
    with:
      design: two-group-paired
    out:
      stats: osi.table
outputs:
  - cohort.stats
"#;
    let flow_infer_path = proj.root().join("flow_infer.yaml");
    fs::write(&flow_infer_path, flow_infer_yaml).unwrap();
    let flow_run = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        flow_infer_path.to_str().unwrap(),
        "--project",
        "proj_gates",
        "--json",
    ])
    .unwrap();
    assert_eq!(
        execute(flow_run).unwrap_err().code,
        ErrorCode::DesignUnconfirmed
    );

    // 5. strict_offline blocks unattested osi_inspect & osi_vault, and --pin sigcurve enforces design.v1
    let mut strict_srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir.clone(),
        repo_root: repo.clone(),
        privacy: PrivacyTier::StrictOffline,
        attested_local_model: false,
        osi_home: Some(osi_home.clone()),
        ..McpServerOptions::default()
    })
    .unwrap();
    let strict_inspect = strict_srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": { "name": "osi_inspect", "arguments": { "path": proj.root().join("Raw") } }
        }))
        .unwrap();
    assert_eq!(strict_inspect["result"]["isError"], true);
    assert_eq!(
        strict_inspect["result"]["structuredContent"]["code"],
        "STRICT_OFFLINE_BLOCKED"
    );
    let strict_vault = strict_srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": { "name": "osi_vault", "arguments": { "action": "list", "target": "." } }
        }))
        .unwrap();
    assert_eq!(strict_vault["result"]["isError"], true);
    assert_eq!(
        strict_vault["result"]["structuredContent"]["code"],
        "STRICT_OFFLINE_BLOCKED"
    );

    let mut pin_sig_srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir,
        repo_root: repo,
        privacy: PrivacyTier::SummaryOnly,
        pinned_slugs: vec!["sigcurve".into()],
        osi_home: Some(osi_home),
        ..McpServerOptions::default()
    })
    .unwrap();
    let pin_design_err = pin_sig_srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "sigcurve__run_hypothesis_test",
                "arguments": { "kind": "two_sample_test", "method": "welch_t" }
            }
        }))
        .unwrap();
    assert_eq!(pin_design_err["result"]["isError"], true);
    assert_eq!(
        pin_design_err["result"]["structuredContent"]["code"],
        "DESIGN_UNCONFIRMED"
    );
}

#[test]
fn gate2_confinement_wsi_batch_parity_and_edge_cases() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let outside_dir = tmp.path().join("outside");
    let osi_home = tmp.path().join("osi_home_uncreated");
    let vault = Vault::new(&vault_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("secret.fcs"), b"FCS3.1         256    512").unwrap();

    vault
        .write_atomic("Raw/normal.csv", b"a,b\n1,2\n")
        .unwrap();
    vault
        .write_atomic("Raw/notes.md", b"# Experiment Notes\nLine 2\n")
        .unwrap();
    vault
        .write_atomic(
            "osi.yaml",
            br#"osi: 1
project:
  id: proj_sum
  title: Summary Test
engines:
  cytocount: "2.5.0"
inputs: {}
steps:
  - id: s1
    op: cytocount.plan_workflow/1
    in: {}
    with:
      viability_available: true
      stock_concentration_cells_per_ml: 1000000
      stock_volume_ul: 1000
      target_cells: 250000
    out:
      plan: osi.table
outputs:
  - s1.plan
"#,
        )
        .unwrap();

    // 1. `allowed_roots: []` confines `osi_inspect` strictly to `[vault_root]` and rejects `args.roots` widening
    let mut srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir.clone(),
        repo_root: repo.clone(),
        privacy: PrivacyTier::SummaryOnly,
        allowed_roots: vec![],
        osi_home: Some(osi_home.clone()),
        pinned_slugs: vec!["sigcurve".into()],
        ..McpServerOptions::default()
    })
    .unwrap();

    let outside_err = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "osi_inspect",
                "arguments": { "path": outside_dir }
            }
        }))
        .unwrap();
    assert_eq!(outside_err["result"]["isError"], true);
    assert_eq!(
        outside_err["result"]["structuredContent"]["code"],
        "PATH_TRAVERSAL"
    );

    let widened_err = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "osi_inspect",
                "arguments": {
                    "path": outside_dir,
                    "roots": [outside_dir]
                }
            }
        }))
        .unwrap();
    assert_eq!(widened_err["result"]["isError"], true);
    assert_eq!(
        widened_err["result"]["structuredContent"]["code"],
        "PATH_TRAVERSAL"
    );

    // Inside vault works with empty allowed_roots
    let inside_ok = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "osi_inspect",
                "arguments": { "path": "Raw" }
            }
        }))
        .unwrap();
    assert_eq!(inside_ok["result"]["isError"], false);

    // 2. Clinical WSI extension in nested/non-standard path args blocks unattested `osi_run` & `osi_act`
    let wsi_run = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "pixelogy",
                    "tool": "inspect_image",
                    "args": { "filePath": "Raw/biopsy.bif" }
                }
            }
        }))
        .unwrap();
    assert_eq!(wsi_run["result"]["isError"], true);
    assert_eq!(
        wsi_run["result"]["structuredContent"]["code"],
        "STRICT_OFFLINE_BLOCKED"
    );

    let wsi_act = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "osi_act",
                "arguments": {
                    "app": "flowcyto",
                    "tool": "save_workspace",
                    "args": { "filePath": "Raw/clinical.svs" }
                }
            }
        }))
        .unwrap();
    assert_eq!(wsi_act["result"]["isError"], true);
    assert_eq!(
        wsi_act["result"]["structuredContent"]["code"],
        "STRICT_OFFLINE_BLOCKED"
    );

    // 3. Batch `osi_run` with clinical WSI `inputId` blocks BEFORE detaching a job
    vault
        .write_atomic("Raw/wsi_batch/slide1.svs", b"II*\x00\x08\x00\x00\x00")
        .unwrap();
    vault
        .write_atomic("Raw/wsi_batch/slide2.svs", b"II*\x00\x08\x00\x00\x00")
        .unwrap();
    let wsi_inspect = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "osi_inspect",
                "arguments": { "path": "Raw/wsi_batch" }
            }
        }))
        .unwrap();
    assert_eq!(wsi_inspect["result"]["isError"], false);
    let wsi_input_id = wsi_inspect["result"]["structuredContent"]["inputId"]
        .as_str()
        .unwrap()
        .to_owned();

    let batch_wsi_err = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "pixelogy",
                    "tool": "inspect_image",
                    "inputId": wsi_input_id,
                    "args": {}
                }
            }
        }))
        .unwrap();
    assert_eq!(batch_wsi_err["result"]["isError"], true);
    assert_eq!(
        batch_wsi_err["result"]["structuredContent"]["code"],
        "STRICT_OFFLINE_BLOCKED"
    );
    assert!(srv.broker().jobs().list_jobs(10).unwrap().is_empty());

    // 4. `job-run` enforces calibration on `cytocount_analyze_slide` (never hardcodes require_calibration: false)
    let job = srv
        .broker()
        .enqueue_batch_job(
            "cytocount",
            "cytocount_analyze_slide",
            &json!({ "image_path": "Raw/s1.png", "viability_available": true }),
            &["Raw/s1.png".to_owned()],
            1,
        )
        .unwrap();
    let job_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "job-run",
        &job.job_id,
    ])
    .unwrap();
    let job_out = execute(job_cli).unwrap();
    assert_eq!(job_out.value["status"], "failed");
    let finished_job = srv.broker().jobs().get_job(&job.job_id).unwrap();
    assert!(
        finished_job
            .error_json
            .as_deref()
            .is_some_and(|e| e.contains("CALIBRATION_REFUSED")),
        "expected CALIBRATION_REFUSED in job error_json: {:?}",
        finished_job.error_json
    );

    // 5. `osi_vault` `read_summary` handles `.yaml` and `.md` cleanly without JSON parse error
    let yaml_sum = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "read_summary", "target": "osi.yaml" }
            }
        }))
        .unwrap();
    assert_eq!(yaml_sum["result"]["isError"], false);
    assert_eq!(
        yaml_sum["result"]["structuredContent"]["summary"]["format"],
        "yaml"
    );
    assert_eq!(
        yaml_sum["result"]["structuredContent"]["summary"]["projectId"],
        "proj_sum"
    );

    let md_sum = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "read_summary", "target": "Raw/notes.md" }
            }
        }))
        .unwrap();
    assert_eq!(md_sum["result"]["isError"], false);
    assert_eq!(
        md_sum["result"]["structuredContent"]["summary"]["format"],
        "markdown"
    );
    assert_eq!(
        md_sum["result"]["structuredContent"]["summary"]["headingCount"],
        1
    );

    // 6. `--pin` forwards `designRef` to `Broker::run` (rejects unconfirmed designRef cleanly)
    vault
        .write_atomic(
            "Stats/unconfirmed_design.json",
            serde_json::to_vec(&json!({
                "schemaVersion": "design.v1",
                "experimentalUnit": "plate",
                "unitVsCondition": "nested",
                "source": "inferred_from_filename",
                "samples": [
                    { "sampleId": "s1", "unitId": "p1", "condition": "ctrl", "role": "control_baseline" }
                ]
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    let pin_with_design = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "sigcurve__run_hypothesis_test",
                "arguments": {
                    "kind": "two_sample_test",
                    "method": "welch_t",
                    "designRef": "Stats/unconfirmed_design.json"
                }
            }
        }))
        .unwrap();
    assert_eq!(pin_with_design["result"]["isError"], true);
    assert_eq!(
        pin_with_design["result"]["structuredContent"]["code"],
        "DESIGN_UNCONFIRMED"
    );
    assert!(!osi_home.exists(), "osi_home must not be created unnecessarily");
}

#[test]
fn cli_recipe_inspect_validates_dag_bindings_pins_calibration_design_and_symlinks() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    fs::create_dir_all(&vault_dir).unwrap();

    // 1. Valid recipe passes `recipe inspect --json` with exit_code == 0
    let confirmed_design = tmp.path().join("design.json");
    fs::write(
        &confirmed_design,
        serde_json::to_vec(&json!({
            "schemaVersion": "design.v1",
            "experimentalUnit": "well",
            "unitVsCondition": "nested",
            "source": "user_confirmed",
            "samples": [
                { "sampleId": "s1", "unitId": "u1", "condition": "ctrl", "role": "control_baseline" },
                { "sampleId": "s2", "unitId": "u2", "condition": "ctrl", "role": "control_baseline" },
                { "sampleId": "s3", "unitId": "u3", "condition": "drug", "role": "test" },
                { "sampleId": "s4", "unitId": "u4", "condition": "drug", "role": "test" }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let good_recipe = tmp.path().join("good.yaml");
    fs::write(
        &good_recipe,
        r#"
osi: 1
project: { id: "good-study", title: "Good Study" }
engines:
  cytocount: "2.5.0"
  sigcurve: "0.3.2"
inputs:
  imgs: { type: "image/tiff", refs: "Raw/imgs/osi-refs.json" }
steps:
  - id: "infer"
    op: "sigcurve.run_hypothesis_test/1"
    in: { tableName: "${quant.counts}" }
    out: { stats: "osi.table/1" }
  - id: "quant"
    op: "cytocount.analyze_slide/1"
    foreach: "imgs"
    in: { image_path: "inputs.imgs" }
    with: { viability_available: true, um_per_px: 0.65 }
    out: { counts: "osi.table/1" }
outputs: ["infer.stats"]
"#,
    )
    .unwrap();

    let ok_out = execute(Cli::parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "recipe",
        "inspect",
        good_recipe.to_str().unwrap(),
        "--design",
        confirmed_design.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(ok_out.exit_code, 0, "unexpected findings: {}", ok_out.value);
    assert_eq!(ok_out.value["ok"], true);
    assert_eq!(ok_out.value["executionOrder"], json!(["quant", "infer"]));

    // 2. Without --design AND without um_per_px, `recipe inspect --json` exits 1 with both flags!
    let missing_gates = tmp.path().join("missing_gates.yaml");
    fs::write(
        &missing_gates,
        r#"
osi: 1
project: { id: "uncalibrated-study", title: "Missing Gates" }
engines:
  cytocount: "2.5.0"
  sigcurve: "0.3.2"
inputs:
  imgs: { type: "image/tiff", refs: "Raw/imgs/osi-refs.json" }
steps:
  - id: "quant"
    op: "cytocount.analyze_slide/1"
    in: { image_path: "inputs.imgs" }
    with: { viability_available: false }
    out: { counts: "osi.table/1" }
  - id: "infer"
    op: "sigcurve.run_hypothesis_test/1"
    in: { tableName: "quant.counts" }
    out: { stats: "osi.table/1" }
outputs: ["infer.stats"]
"#,
    )
    .unwrap();

    let bad_out = execute(Cli::parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "recipe",
        "inspect",
        missing_gates.to_str().unwrap(),
        "--json",
    ]))
    .unwrap();
    assert_eq!(bad_out.exit_code, 1);
    assert_eq!(bad_out.value["ok"], false);
    assert_eq!(bad_out.value["stepsMissingCalibration"], json!(["quant"]));
    assert_eq!(bad_out.value["stepsMissingDesign"], json!(["infer"]));

    // 3. Symlinked recipe file is rejected with PathTraversal
    #[cfg(unix)]
    {
        let sym = tmp.path().join("symlink_recipe.yaml");
        std::os::unix::fs::symlink(&good_recipe, &sym).unwrap();
        let sym_err = execute(Cli::parse_from([
            "openscienceinfra",
            "--vault",
            vault_dir.to_str().unwrap(),
            "--repo",
            repo.to_str().unwrap(),
            "recipe",
            "inspect",
            sym.to_str().unwrap(),
            "--json",
        ]))
        .unwrap_err();
        assert_eq!(sym_err.code, ErrorCode::PathTraversal);
    }
}

#[test]
fn loop10_recipe_offline_attestation_vault_confinement_and_slurm_mem_bounds() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(&osi_home).unwrap();
    let vault_dir = tmp.path().join("vault");
    let vault = Vault::new(&vault_dir).unwrap();
    let proj = vault.init_project("proj_l10").unwrap();

    // 1. `recipe run --offline` MUST NOT auto-grant `attested_local_model` unless `--attested-local-model` is explicitly passed
    let recipe_path = proj.root().join("offline_check.yaml");
    fs::write(
        &recipe_path,
        r#"osi: 1
project: { id: "proj_l10", title: "Offline Attestation Gate" }
engines:
  cytocount: "2.5.0"
inputs: {}
steps:
  - id: "s1"
    op: "cytocount.plan_workflow/1"
    in: {}
    with:
      viability_available: true
      stock_concentration_cells_per_ml: 1000000
      stock_volume_ul: 500
      target_cells: 100000
      viability_percent: 90
    out: { plan: "osi.table/1" }
outputs: ["s1.plan"]
"#,
    )
    .unwrap();

    let blocked = execute(Cli::parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "--privacy",
        "strict_offline",
        "recipe",
        "run",
        recipe_path.to_str().unwrap(),
        "--offline",
        "--locked",
        "--project",
        "proj_l10",
        "--json",
    ]))
    .unwrap_err();
    assert_eq!(blocked.code, ErrorCode::StrictOfflineBlocked);

    let attested = execute(Cli::parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "--privacy",
        "strict_offline",
        "recipe",
        "run",
        recipe_path.to_str().unwrap(),
        "--offline",
        "--attested-local-model",
        "--locked",
        "--project",
        "proj_l10",
        "--json",
    ]))
    .unwrap();
    assert_eq!(attested.value["ok"], true);

    // 2. External recipe directory outside Vault cannot resolve `native.path` outside `proj_vault`
    let ext_dir = tmp.path().join("outside_recipe_dir");
    fs::create_dir_all(ext_dir.join("Raw")).unwrap();
    let ext_native = br#"{"viability_available":true,"stock_concentration_cells_per_ml":1000000,"stock_volume_ul":500,"target_cells":100000}"#;
    fs::write(ext_dir.join("Raw/outside_native.json"), ext_native).unwrap();
    let ext_sha = sha256_hex(ext_native);
    let ext_recipe = ext_dir.join("osi.yaml");
    fs::write(
        &ext_recipe,
        format!(
            r#"osi: 1
project: {{ id: "proj_l10", title: "External Escape Attempt" }}
engines:
  cytocount: "2.5.0"
inputs: {{}}
steps:
  - id: "s1"
    op: "cytocount.plan_workflow/1"
    in: {{}}
    native: {{ path: "Raw/outside_native.json", sha256: "{ext_sha}" }}
    out: {{ plan: "osi.table/1" }}
outputs: ["s1.plan"]
"#
        ),
    )
    .unwrap();
    let escape_err = execute(Cli::parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "run",
        ext_recipe.to_str().unwrap(),
        "--project",
        "proj_l10",
        "--json",
    ]))
    .unwrap_err();
    assert_eq!(escape_err.code, ErrorCode::NotFound);

    // 3. Unpinned engines, unknown `in:` port names, and `mem_gb` overflow all fail closed in `recipe export`
    let unpinned = proj.root().join("unpinned.yaml");
    fs::write(
        &unpinned,
        r#"osi: 1
project: { id: "proj_l10", title: "Unpinned" }
engines: {}
inputs: {}
steps:
  - id: "s1"
    op: "cytocount.plan_workflow/1"
    in: {}
    with:
      viability_available: true
      stock_concentration_cells_per_ml: 1000000
      stock_volume_ul: 500
      target_cells: 100000
    out: { plan: "osi.table/1" }
outputs: ["s1.plan"]
"#,
    )
    .unwrap();
    let unpinned_err = execute(Cli::parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "export",
        unpinned.to_str().unwrap(),
        "--target",
        "slurm",
        "--project",
        "proj_l10",
        "--json",
    ]))
    .unwrap_err();
    assert_eq!(unpinned_err.code, ErrorCode::ReplayUnsupported);

    let overflow_mem = proj.root().join("overflow_mem.yaml");
    fs::write(
        &overflow_mem,
        r#"osi: 1
project: { id: "proj_l10", title: "Overflow Mem" }
engines:
  cytocount: "2.5.0"
inputs: {}
steps:
  - id: "s1"
    op: "cytocount.plan_workflow/1"
    in: {}
    with:
      viability_available: true
      stock_concentration_cells_per_ml: 1000000
      stock_volume_ul: 500
      target_cells: 100000
    resources: { mem_gb: 100000.0 }
    out: { plan: "osi.table/1" }
outputs: ["s1.plan"]
"#,
    )
    .unwrap();
    let mem_err = execute(Cli::parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        repo.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "recipe",
        "export",
        overflow_mem.to_str().unwrap(),
        "--target",
        "slurm",
        "--project",
        "proj_l10",
        "--json",
    ]))
    .unwrap_err();
    assert_eq!(mem_err.code, ErrorCode::InvalidArgument);
}
