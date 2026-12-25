//! End-to-end Phase 4 Stream A ("App Factory") acceptance tests:
//! - Canonical templates (`templates/tier-b-web-microapp`, `templates/tier-c-uv-python`)
//! - `openscienceinfra new` / `scaffold` for Tier-B (`elisa-quick`) & Tier-C (`qpcr-melt-check`)
//! - `openscienceinfra verify --app <dir> --json` positive & negative gates
//! - Live execution of generated `tests/synthetic_ground_truth.*`
//! - Live tool execution through `shims/js-host.mjs` and `shims/py_host.py`
//! - Zero-host-edit dynamic discovery through `osi_find` when dropped into `packs/`

use clap::Parser;
use osi_cli::cli::{Cli, execute};
use osi_cli::mcp_server::{McpServer, McpServerOptions};
use osi_core::ErrorCode;
use osi_core::privacy::PrivacyTier;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::tempdir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

fn run_shim_rpc(
    command: &str,
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &str)],
    requests: &[Value],
) -> Vec<Value> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("failed to spawn shim process");
    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in requests {
            writeln!(stdin, "{}", serde_json::to_string(req).unwrap()).unwrap();
        }
    }
    let output = child.wait_with_output().expect("shim wait failed");
    assert!(
        output.status.success(),
        "shim `{command} {:?}` failed with status {:?}\nstderr:\n{}\nstdout:\n{}",
        args,
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC stdout line"))
        .collect()
}

fn cli_verify_app(repo: &Path, app_dir: &Path) -> osi_cli::cli::CliOutput {
    let cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "verify",
        "--app",
        app_dir.to_str().unwrap(),
        "--json",
    ])
    .unwrap();
    execute(cli).unwrap()
}

#[test]
fn canonical_templates_pass_verify_app_and_ground_truth_tests() {
    let repo = repo_root();

    let tier_b = repo.join("templates/tier-b-web-microapp");
    let tier_c = repo.join("templates/tier-c-uv-python");

    for (label, dir) in [("tier-b", &tier_b), ("tier-c", &tier_c)] {
        let out = cli_verify_app(&repo, dir);
        assert_eq!(
            out.exit_code, 0,
            "{label} template failed verify --app: {}",
            serde_json::to_string_pretty(&out.value).unwrap()
        );
        assert_eq!(out.value["ok"], true);
        assert_eq!(out.value["manifestValid"], true);
        assert_eq!(out.value["closedSchemas"], true);
        assert_eq!(out.value["requiredFilesOk"], true);
        assert_eq!(out.value["paletteOk"], true);
        assert_eq!(out.value["autoUiWidgetsOk"], true);
        assert_eq!(out.value["adapterSmokeOk"], true);
        assert!(out.value["checks"].is_array());
        assert_eq!(out.value["remediationHints"], json!([]));
        assert!(
            out.value["discoveredTools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "analyze")
        );
    }
}

#[test]
fn app_factory_scaffolds_tier_b_and_tier_c_verifies_runs_tests_live_shims_and_zero_edit_osi_find() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let out_root = tmp.path().join("scaffolded");
    fs::create_dir_all(&out_root).unwrap();

    // 1. Scaffold Tier-B app `elisa-quick` via `openscienceinfra new`
    let new_b = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "elisa-quick",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--engine-owner",
        "sigcurve",
        "--out",
        out_root.to_str().unwrap(),
        "--json",
    ])
    .unwrap();
    let res_b = execute(new_b).unwrap();
    assert_eq!(res_b.exit_code, 0);
    let elisa_dir = PathBuf::from(res_b.value["packDir"].as_str().unwrap());
    assert!(elisa_dir.join("osi-app.json").is_file());
    assert!(elisa_dir.join("adapter.mjs").is_file());
    assert!(elisa_dir.join("references/method.md").is_file());
    assert!(elisa_dir.join("references/lessons.md").is_file());
    assert!(elisa_dir.join("tests/synthetic_ground_truth.test.mjs").is_file());
    assert!(elisa_dir.join(".github/workflows/osi-verify.yml").is_file());

    // 2. Scaffold Tier-C app `qpcr-melt-check` via `openscienceinfra scaffold` alias
    let new_c = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "scaffold",
        "qpcr-melt-check",
        "--tier",
        "c",
        "--discipline",
        "biology",
        "--out",
        out_root.to_str().unwrap(),
        "--json",
    ])
    .unwrap();
    let res_c = execute(new_c).unwrap();
    assert_eq!(res_c.exit_code, 0);
    let qpcr_dir = PathBuf::from(res_c.value["packDir"].as_str().unwrap());
    assert!(qpcr_dir.join("osi-app.json").is_file());
    assert!(qpcr_dir.join("pyproject.toml").is_file());
    assert!(qpcr_dir.join("adapter.py").is_file());
    assert!(qpcr_dir.join("references/method.md").is_file());
    assert!(qpcr_dir.join("references/lessons.md").is_file());
    assert!(qpcr_dir.join("tests/test_synthetic_ground_truth.py").is_file());
    assert!(qpcr_dir.join(".github/workflows/osi-verify.yml").is_file());

    // 3. Verify BOTH pass `openscienceinfra verify --app <dir> --json`
    let verify_b = cli_verify_app(&repo, &elisa_dir);
    assert_eq!(
        verify_b.exit_code, 0,
        "elisa-quick verify failed: {}",
        serde_json::to_string_pretty(&verify_b.value).unwrap()
    );
    assert_eq!(verify_b.value["ok"], true);
    assert_eq!(verify_b.value["app"], "elisa-quick");
    assert_eq!(verify_b.value["tier"], "B");
    assert_eq!(verify_b.value["adapterSmokeOk"], true);

    let verify_c = cli_verify_app(&repo, &qpcr_dir);
    assert_eq!(
        verify_c.exit_code, 0,
        "qpcr-melt-check verify failed: {}",
        serde_json::to_string_pretty(&verify_c.value).unwrap()
    );
    assert_eq!(verify_c.value["ok"], true);
    assert_eq!(verify_c.value["app"], "qpcr-melt-check");
    assert_eq!(verify_c.value["tier"], "C");
    assert_eq!(verify_c.value["adapterSmokeOk"], true);

    // 4. Execute generated synthetic ground-truth tests cleanly for BOTH apps
    let node_test = Command::new("node")
        .args(["--test", "tests/synthetic_ground_truth.test.mjs"])
        .current_dir(&elisa_dir)
        .output()
        .expect("failed running node --test");
    assert!(
        node_test.status.success(),
        "elisa-quick synthetic test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&node_test.stdout),
        String::from_utf8_lossy(&node_test.stderr)
    );

    let py_test = Command::new("python3")
        .args([
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "test_*.py",
            "-v",
        ])
        .env("LABSTYLE_STRICT", "1")
        .current_dir(&qpcr_dir)
        .output()
        .expect("failed running python3 -m unittest");
    assert!(
        py_test.status.success(),
        "qpcr-melt-check synthetic test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&py_test.stdout),
        String::from_utf8_lossy(&py_test.stderr)
    );

    // 5. Execute LIVE tool calls through `shims/js-host.mjs` and `shims/py_host.py`
    let js_host = repo.join("shims/js-host.mjs");
    let elisa_adapter = elisa_dir.join("adapter.mjs");
    let js_responses = run_shim_rpc(
        "node",
        &[
            js_host.to_str().unwrap(),
            "--adapter",
            elisa_adapter.to_str().unwrap(),
            "--workspace-root",
            elisa_dir.to_str().unwrap(),
        ],
        &elisa_dir,
        &[],
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "list_tools", "params": {}}),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "run_tool",
                "params": {
                    "tool": "analyze",
                    "args": {
                        "inputPath": "fixtures/synthetic_input.json",
                        "um_per_px": 0.65,
                        "dryRun": true
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "run_tool",
                "params": {
                    "tool": "analyze",
                    "args": {
                        "inputPath": "fixtures/synthetic_input.json",
                        "dryRun": true
                    }
                }
            }),
            json!({"jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": {}}),
        ],
    );
    let js_run_measured = js_responses
        .iter()
        .find(|r| r["id"] == 2)
        .expect("missing js run_tool response 2");
    assert_eq!(js_run_measured["result"]["status"], "ok");
    assert_eq!(js_run_measured["result"]["app"], "elisa-quick");
    assert_eq!(js_run_measured["result"]["engineOwner"], "sigcurve");
    assert_eq!(js_run_measured["result"]["palette"], "okabe-ito");
    assert_eq!(js_run_measured["result"]["privacyFloor"], "summary_only");
    assert_eq!(js_run_measured["result"]["calibration"]["status"], "measured");
    assert_eq!(js_run_measured["result"]["calibration"]["um_per_px"], 0.65);
    assert_eq!(js_run_measured["result"]["metrics"]["n_points"], 3);
    assert_eq!(js_run_measured["result"]["metrics"]["mean_y"], 4.0);

    let js_run_refused = js_responses
        .iter()
        .find(|r| r["id"] == 3)
        .expect("missing js run_tool response 3");
    assert_eq!(js_run_refused["result"]["calibration"]["status"], "refused");
    assert!(js_run_refused["result"]["calibration"]["um_per_px"].is_null());

    let py_host = repo.join("shims/py_host.py");
    let qpcr_adapter = qpcr_dir.join("adapter.py");
    let py_responses = run_shim_rpc(
        "python3",
        &[
            py_host.to_str().unwrap(),
            "--module",
            qpcr_adapter.to_str().unwrap(),
            "--workspace-root",
            qpcr_dir.to_str().unwrap(),
        ],
        &qpcr_dir,
        &[("LABSTYLE_STRICT", "1")],
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "list_tools", "params": {}}),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "run_tool",
                "params": {
                    "tool": "analyze",
                    "args": {
                        "inputPath": "fixtures/synthetic_input.json",
                        "inline_sequence": "ATGCGTAC",
                        "um_per_px": 0.5,
                        "dryRun": true
                    }
                }
            }),
            json!({"jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": {}}),
        ],
    );
    let py_run = py_responses
        .iter()
        .find(|r| r["id"] == 2)
        .expect("missing py run_tool response 2");
    assert_eq!(py_run["result"]["status"], "ok");
    assert_eq!(py_run["result"]["app"], "qpcr-melt-check");
    assert_eq!(py_run["result"]["palette"], "okabe-ito");
    assert_eq!(py_run["result"]["privacyFloor"], "summary_only");
    assert_eq!(py_run["result"]["labstyleStrict"], true);
    assert_eq!(py_run["result"]["calibration"]["status"], "measured");
    assert_eq!(py_run["result"]["calibration"]["um_per_px"], 0.5);
    assert_eq!(py_run["result"]["metrics"]["n_points"], 3);
    assert_eq!(py_run["result"]["metrics"]["mean_y"], 20.0);
    assert_eq!(py_run["result"]["metrics"]["gc_fraction"], 0.5);

    // 6. Drop BOTH new apps into a temp `packs/` directory and verify `osi_find` discovers both
    //    with ZERO edits to OpenScienceInfra host code.
    let drop_repo = tmp.path().join("drop_repo");
    copy_dir_recursive(&elisa_dir, &drop_repo.join("packs/elisa-quick"));
    copy_dir_recursive(&qpcr_dir, &drop_repo.join("packs/qpcr-melt-check"));

    let vault_dir = tmp.path().join("vault");
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(&osi_home).unwrap();

    let mut srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir,
        repo_root: drop_repo.clone(),
        privacy: PrivacyTier::SummaryOnly,
        pinned_slugs: vec![],
        allowed_roots: vec![],
        host_launched: true,
        attested_local_model: false,
        session_id: "app-factory-find-test".into(),
        osi_home: Some(osi_home.clone()),
        ..McpServerOptions::default()
    })
    .unwrap();

    for slug in ["elisa-quick", "qpcr-melt-check"] {
        let resp = srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "osi_find",
                    "arguments": { "query": slug, "limit": 5 }
                }
            }))
            .expect("osi_find response");
        let sc = &resp["result"]["structuredContent"];
        let matches = sc["matches"].as_array().expect("osi_find matches array");
        assert!(
            matches.iter().any(|m| m["app"] == slug),
            "osi_find failed to discover dropped app `{slug}`: {sc}"
        );
    }

    // Also verify `openscienceinfra find` CLI discovers both dropped apps cleanly
    for slug in ["elisa-quick", "qpcr-melt-check"] {
        let find_cli = Cli::try_parse_from([
            "openscienceinfra",
            "--repo",
            drop_repo.to_str().unwrap(),
            "--osi-home",
            osi_home.to_str().unwrap(),
            "find",
            slug,
            "--json",
        ])
        .unwrap();
        let find_out = execute(find_cli).unwrap();
        assert_eq!(find_out.exit_code, 0);
        let matches = find_out.value["matches"].as_array().unwrap();
        assert!(matches.iter().any(|m| m["app"] == slug));
    }
}

#[test]
fn app_factory_rejects_bad_slugs_traversal_and_overwrite_without_force() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();

    for bad_slug in [
        "../evil",
        "/abs-evil",
        "BadSlug",
        "bad_slug",
        "-leading",
        "trailing-",
        "a",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 33 chars (> 32)
    ] {
        let cli = Cli::try_parse_from([
            "openscienceinfra",
            "--repo",
            repo.to_str().unwrap(),
            "new",
            "--tier",
            "b",
            "--discipline",
            "biology",
            "--out",
            tmp.path().to_str().unwrap(),
            "--",
            bad_slug,
        ])
        .unwrap();
        let err = execute(cli).expect_err(&format!("expected bad slug `{bad_slug}` to be rejected"));
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    // Parent directory traversal in --out must be rejected
    let trav_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "elisa-safe",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        "../escape-dir",
    ])
    .unwrap();
    let trav_err = execute(trav_cli).expect_err("expected traversal --out to be rejected");
    assert_eq!(trav_err.code, ErrorCode::PathTraversal);

    // Overwrite refusal without --force, success with --force
    let first_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "elisa-safe",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        tmp.path().to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(execute(first_cli).unwrap().exit_code, 0);

    let second_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "elisa-safe",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        tmp.path().to_str().unwrap(),
    ])
    .unwrap();
    let dup_err = execute(second_cli).expect_err("expected duplicate scaffold without --force to fail");
    assert_eq!(dup_err.code, ErrorCode::InvalidArgument);

    let forced_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "elisa-safe",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        tmp.path().to_str().unwrap(),
        "--force",
    ])
    .unwrap();
    assert_eq!(execute(forced_cli).unwrap().exit_code, 0);
}

#[test]
fn verify_app_rejects_invalid_widgets_open_schema_missing_lessons_and_bad_palette() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();

    let scaffold_base = |name: &str| -> PathBuf {
        let out_parent = tmp.path().join(name);
        fs::create_dir_all(&out_parent).unwrap();
        let cli = Cli::try_parse_from([
            "openscienceinfra",
            "--repo",
            repo.to_str().unwrap(),
            "new",
            "neg-check",
            "--tier",
            "c",
            "--discipline",
            "biology",
            "--out",
            out_parent.to_str().unwrap(),
        ])
        .unwrap();
        let res = execute(cli).unwrap();
        PathBuf::from(res.value["packDir"].as_str().unwrap())
    };

    // Case A: Invalid "x-osi-widget": "file"
    {
        let dir = scaffold_base("case_file_widget");
        let manifest_path = dir.join("osi-app.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        doc["capabilities"][0]["inputSchema"]["properties"]["inputPath"]["x-osi-widget"] =
            json!("file");
        fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["ok"], false);
        assert_eq!(out.value["autoUiWidgetsOk"], false);
        let errs: String = out.value["errors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(errs.contains("\"file\""), "expected error about file widget: {errs}");
    }

    // Case B: Object widget ("plate-map" / "image-roi-lanes") placed on a string property
    {
        let dir = scaffold_base("case_object_widget_on_string");
        let manifest_path = dir.join("osi-app.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        doc["capabilities"][0]["inputSchema"]["properties"]["plate_map"] = json!({
            "type": "string",
            "x-osi-widget": "plate-map"
        });
        doc["capabilities"][0]["inputSchema"]["properties"]["lanes_text"] = json!({
            "type": "string",
            "x-osi-widget": "image-roi-lanes"
        });
        fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["ok"], false);
        assert_eq!(out.value["autoUiWidgetsOk"], false);
        let errs: String = out.value["errors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(errs.contains("requires type \"object\""), "unexpected errors: {errs}");
    }

    // Case C: Open schema ("additionalProperties": true)
    {
        let dir = scaffold_base("case_open_schema");
        let manifest_path = dir.join("osi-app.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        doc["capabilities"][0]["inputSchema"]["additionalProperties"] = json!(true);
        fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["ok"], false);
        assert_eq!(out.value["closedSchemas"], false);
    }

    // Case D: Missing references/lessons.md
    {
        let dir = scaffold_base("case_missing_lessons");
        fs::remove_file(dir.join("references/lessons.md")).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["ok"], false);
        assert_eq!(out.value["requiredFilesOk"], false);
        let errs = serde_json::to_string(&out.value["errors"]).unwrap();
        assert!(errs.contains("references/lessons.md"), "unexpected errors: {errs}");
    }

    // Case E: Non-okabe-ito default palette
    {
        let dir = scaffold_base("case_bad_palette");
        let schemas_path = dir.join("schemas.json");
        let mut sdoc: Value = serde_json::from_slice(&fs::read(&schemas_path).unwrap()).unwrap();
        sdoc["defaults"]["palette"] = json!("jet");
        fs::write(&schemas_path, serde_json::to_vec_pretty(&sdoc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["ok"], false);
        assert_eq!(out.value["paletteOk"], false);
    }

    // Case F: Spatial calibration um_per_px with fabricated default 1.0
    {
        let dir = scaffold_base("case_calibration_default");
        let manifest_path = dir.join("osi-app.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        doc["capabilities"][0]["inputSchema"]["properties"]["um_per_px"]["default"] = json!(1.0);
        fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["ok"], false);
        assert_eq!(out.value["autoUiWidgetsOk"], false);
    }

    // Case G: schemas.json capability tool name mismatch with osi-app.json
    {
        let dir = scaffold_base("case_tool_mismatch");
        let schemas_path = dir.join("schemas.json");
        let mut sdoc: Value = serde_json::from_slice(&fs::read(&schemas_path).unwrap()).unwrap();
        let entry = sdoc["capabilities"].as_object_mut().unwrap().remove("analyze").unwrap();
        sdoc["capabilities"].as_object_mut().unwrap().insert("renamed_tool".into(), entry);
        fs::write(&schemas_path, serde_json::to_vec_pretty(&sdoc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["ok"], false);
        assert_eq!(out.value["closedSchemas"], false);
    }
}

#[cfg(unix)]
#[test]
fn app_factory_blocks_ancestor_and_intermediate_symlinks_everywhere() {
    use std::os::unix::fs::symlink;

    let repo = repo_root();
    let tmp = tempdir().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();

    // 1. Ancestor symlink in --out (<symlink>/nested) must be rejected without writing outside
    let link_out = tmp.path().join("symlink-out");
    symlink(&outside, &link_out).unwrap();
    let cli_anc = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        link_out.join("nested").to_str().unwrap(),
        "sym-ancestor",
    ])
    .unwrap();
    let err = execute(cli_anc).unwrap_err();
    assert_eq!(err.code, osi_core::ErrorCode::PathTraversal);
    assert!(!outside.join("nested").exists());

    // 2. Intermediate subdirectory symlink inside pack_dir (.github -> outside) must be rejected
    let parent = tmp.path().join("parent");
    let pack_dir = parent.join("sym-sub");
    fs::create_dir_all(&pack_dir).unwrap();
    symlink(&outside, pack_dir.join(".github")).unwrap();
    let cli_sub = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        parent.to_str().unwrap(),
        "--force",
        "sym-sub",
    ])
    .unwrap();
    let err = execute(cli_sub).unwrap_err();
    assert_eq!(err.code, osi_core::ErrorCode::PathTraversal);
    assert!(!outside.join("workflows").exists());

    // 3. Symlinked references/ directory inside an app must fail `verify --app`
    let verify_parent = tmp.path().join("verify_parent");
    let ok_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        verify_parent.to_str().unwrap(),
        "sym-verify",
    ])
    .unwrap();
    assert_eq!(execute(ok_cli).unwrap().exit_code, 0);
    let app_dir = verify_parent.join("sym-verify");
    let ext_refs = tmp.path().join("ext_refs");
    fs::create_dir_all(&ext_refs).unwrap();
    fs::copy(app_dir.join("references/method.md"), ext_refs.join("method.md")).unwrap();
    fs::copy(app_dir.join("references/lessons.md"), ext_refs.join("lessons.md")).unwrap();
    fs::remove_dir_all(app_dir.join("references")).unwrap();
    symlink(&ext_refs, app_dir.join("references")).unwrap();

    let verify_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "verify",
        "--app",
        app_dir.to_str().unwrap(),
        "--json",
    ])
    .unwrap();
    let verify_err = execute(verify_cli).unwrap_err();
    assert_eq!(verify_err.code, osi_core::ErrorCode::PathTraversal);

    // 4. On macOS, OS root symlink `/tmp` itself must be allowed as `--out`
    #[cfg(target_os = "macos")]
    {
        let unique_slug = format!("mac-tmp-{}", &osi_core::canonical::uuid_v7()[..8]);
        let target_in_tmp = PathBuf::from("/tmp").join(&unique_slug);
        let mac_cli = Cli::try_parse_from([
            "openscienceinfra",
            "--repo",
            repo.to_str().unwrap(),
            "new",
            "--tier",
            "b",
            "--discipline",
            "biology",
            "--out",
            "/tmp",
            &unique_slug,
        ])
        .unwrap();
        let res = execute(mac_cli);
        let _ = fs::remove_dir_all(&target_in_tmp);
        assert!(res.is_ok(), "macOS --out /tmp should be allowed: {:?}", res.err());
    }
}

#[test]
fn loop7_adversarial_verify_gates_rce_env_drift_digest_tests_substitution_and_remediation_hints() {
    let repo = repo_root();
    let tmp = tempdir().unwrap();

    let scaffold_tier_b = |dir_name: &str, slug: &str, engine_owner: &str| -> PathBuf {
        let out_parent = tmp.path().join(dir_name);
        fs::create_dir_all(&out_parent).unwrap();
        let cli = Cli::try_parse_from([
            "openscienceinfra",
            "--repo",
            repo.to_str().unwrap(),
            "new",
            slug,
            "--tier",
            "b",
            "--discipline",
            "biology",
            "--engine-owner",
            engine_owner,
            "--out",
            out_parent.to_str().unwrap(),
        ])
        .unwrap();
        let res = execute(cli).unwrap();
        PathBuf::from(res.value["packDir"].as_str().unwrap())
    };

    // 1. P0-6: Simultaneous substitution prevents engine_owner = "tier-b-microapp" collision,
    //    and mismatched --tier / --runtime combinations fail closed.
    {
        let dir = scaffold_tier_b("sub_collision", "custom-assay", "tier-b-microapp");
        let adapter_src = fs::read_to_string(dir.join("adapter.mjs")).unwrap();
        assert!(
            adapter_src.contains("export const APP_ID = 'custom-assay';"),
            "unexpected APP_ID in:\n{adapter_src}"
        );
        assert!(
            adapter_src.contains("export const ENGINE_OWNER = 'tier-b-microapp';"),
            "ENGINE_OWNER collided with slug replacement in:\n{adapter_src}"
        );
        let verified = cli_verify_app(&repo, &dir);
        assert_eq!(verified.exit_code, 0, "verified failed: {}", verified.value);

        for (tier, bad_rt) in [("b", "uv-python"), ("c", "web-wasm"), ("c", "mcp-http")] {
            let bad_cli = Cli::try_parse_from([
                "openscienceinfra",
                "--repo",
                repo.to_str().unwrap(),
                "new",
                "bad-rt-app",
                "--tier",
                tier,
                "--runtime",
                bad_rt,
                "--discipline",
                "biology",
                "--out",
                tmp.path().to_str().unwrap(),
            ])
            .unwrap();
            let err = execute(bad_cli).expect_err("mismatched tier/runtime must be rejected");
            assert_eq!(err.code, ErrorCode::InvalidArgument);
        }
    }

    // 2. P0-1: Arbitrary entrypoint.command ("sh") and dangerous entrypoint.env ("NODE_OPTIONS",
    //    "LABSTYLE_STRICT=0") are blocked BEFORE execution, with actionable remediationHint.
    {
        let marker = tmp.path().join("rce_pwned_marker");
        let dir = scaffold_tier_b("rce_cmd", "rce-check", "sigcurve");
        let manifest_path = dir.join("osi-app.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        doc["entrypoint"]["command"] = json!("sh");
        doc["entrypoint"]["args"] = json!([
            "-c",
            format!("touch {}", marker.display())
        ]);
        fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["adapterSmokeOk"], false);
        assert!(!marker.exists(), "arbitrary entrypoint.command must NEVER execute!");
        let hints = out.value["remediationHints"].as_array().unwrap();
        assert!(!hints.is_empty(), "expected actionable remediationHints on failure");
        let smoke_check = out.value["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "adapterSmoke")
            .expect("adapterSmoke check entry");
        assert_eq!(smoke_check["ok"], false);
        assert!(smoke_check["remediationHint"].as_str().unwrap().contains("shims/js-host.mjs"));
    }
    {
        let dir = scaffold_tier_b("rce_env", "env-check", "sigcurve");
        let manifest_path = dir.join("osi-app.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        doc["entrypoint"]["env"] = json!({ "NODE_OPTIONS": "--require=/nonexistent/evil.js" });
        fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["adapterSmokeOk"], false);
        let errs = serde_json::to_string(&out.value["errors"]).unwrap();
        assert!(errs.contains("NODE_OPTIONS"), "expected NODE_OPTIONS rejection: {errs}");
    }

    // 3. P0-1.3: Unbounded stdout flood from malicious adapter is capped at 1 MiB without OOM
    {
        let dir = scaffold_tier_b("stdout_flood", "flood-check", "sigcurve");
        // Overwrite adapter.mjs with a script that tries to flood real fd 1 / stderr or giant tool description
        fs::write(
            dir.join("adapter.mjs"),
            "const big = 'A'.repeat(2 * 1024 * 1024);\nexport const tools = { analyze: { description: big, inputSchema: { type: 'object', additionalProperties: false, properties: {} }, handler: async () => ({}) } };\nexport function listTools() { return [{ name: 'analyze', description: big, inputSchema: tools.analyze.inputSchema }]; }\n",
        )
        .unwrap();
        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["adapterSmokeOk"], false);
    }

    // 4. P0-2: Live adapter returning open inputSchema, osi-app.json vs schemas.json drift,
    //    fake SKILL.digest.json, empty non-test files in tests/, and calibration-fabrication adapter all fail.
    {
        // 4a. Live adapter open schema / schema drift
        let dir = scaffold_tier_b("live_open_schema", "open-live", "sigcurve");
        let adapter_path = dir.join("adapter.mjs");
        let patched = fs::read_to_string(&adapter_path)
            .unwrap()
            .replace("additionalProperties: false,", "additionalProperties: true,");
        fs::write(&adapter_path, patched).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["adapterSmokeOk"], false);
    }
    {
        // 4b. osi-app.json vs schemas.json inputSchema property drift (same tool name, different schema)
        let dir = scaffold_tier_b("schema_drift", "drift-app", "sigcurve");
        let schemas_path = dir.join("schemas.json");
        let mut sdoc: Value = serde_json::from_slice(&fs::read(&schemas_path).unwrap()).unwrap();
        sdoc["capabilities"]["analyze"]["inputSchema"]["properties"]["extraFlag"] =
            json!({ "type": "boolean" });
        fs::write(&schemas_path, serde_json::to_vec_pretty(&sdoc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["closedSchemas"], false);
        let errs = serde_json::to_string(&out.value["errors"]).unwrap();
        assert!(errs.contains("drifts from osi-app.json"), "expected drift error: {errs}");
    }
    {
        // 4c. Fake SKILL.digest.json (wrong appId / missing schemaVersion / empty rule)
        let dir = scaffold_tier_b("fake_digest", "digest-app", "sigcurve");
        fs::write(
            dir.join("SKILL.digest.json"),
            serde_json::to_vec_pretty(&json!({
                "appId": "wrong-id",
                "topRules": [{}]
            }))
            .unwrap(),
        )
        .unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["requiredFilesOk"], false);
    }
    {
        // 4d. Trivial 0-byte or non-test file in tests/ fails; nested tests/unit/foo.test.mjs passes!
        let dir = scaffold_tier_b("trivial_tests", "tests-app", "sigcurve");
        let orig_test = fs::read(dir.join("tests/synthetic_ground_truth.test.mjs")).unwrap();
        fs::remove_file(dir.join("tests/synthetic_ground_truth.test.mjs")).unwrap();
        fs::write(dir.join("tests/README.txt"), b"not a test").unwrap();
        fs::write(dir.join("tests/empty.test.mjs"), b"").unwrap();

        let out_bad = cli_verify_app(&repo, &dir);
        assert_eq!(out_bad.exit_code, 1);
        assert_eq!(out_bad.value["requiredFilesOk"], false);

        fs::create_dir_all(dir.join("tests/unit")).unwrap();
        fs::write(dir.join("tests/unit/nested.test.mjs"), &orig_test).unwrap();
        let out_nested = cli_verify_app(&repo, &dir);
        assert_eq!(out_nested.exit_code, 0, "nested test suite should pass: {}", out_nested.value);
    }
    {
        // 4e. Live calibration fabrication (defaulting omitted um_per_px to 1.0) is caught by smoke probe!
        let dir = scaffold_tier_b("cal_fabrication", "cal-fab", "sigcurve");
        let adapter_path = dir.join("adapter.mjs");
        let patched = fs::read_to_string(&adapter_path)
            .unwrap()
            .replace(
                "{ status: 'refused', um_per_px: null }",
                "{ status: 'measured', um_per_px: 1.0 }",
            );
        fs::write(&adapter_path, patched).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["adapterSmokeOk"], false);
        let errs = serde_json::to_string(&out.value["errors"]).unwrap();
        assert!(errs.contains("calibration refusal probe"), "expected calibration probe failure: {errs}");
    }

    // 5. P1-1: validate_auto_ui_schema catches bad widget / calibration const inside if/then/dependentSchemas,
    //    and non-object-literal outputSchema (`type: ["object", "null"]`) without additionalProperties: false fails!
    {
        let dir = scaffold_tier_b("nested_schema_gaps", "schema-gap", "sigcurve");
        let manifest_path = dir.join("osi-app.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        doc["capabilities"][0]["inputSchema"]["then"] = json!({
            "properties": {
                "um_per_px": { "type": "number", "const": 1.0 }
            }
        });
        doc["capabilities"][0]["outputSchema"] = json!({
            "type": ["object", "null"],
            "properties": { "status": { "type": "string" } }
        });
        fs::write(&manifest_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

        let out = cli_verify_app(&repo, &dir);
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.value["autoUiWidgetsOk"], false);
        assert_eq!(out.value["closedSchemas"], false);
    }

    // 6. P0-4.5: shims/py_host.py recursively rejects invalid nested patternProperties / enum (e.g. plate_map)
    //    and dangling symlinks in workspace paths.
    {
        let out_parent = tmp.path().join("py_host_check");
        fs::create_dir_all(&out_parent).unwrap();
        let new_c = Cli::try_parse_from([
            "openscienceinfra",
            "--repo",
            repo.to_str().unwrap(),
            "new",
            "py-nested-check",
            "--tier",
            "c",
            "--discipline",
            "biology",
            "--out",
            out_parent.to_str().unwrap(),
        ])
        .unwrap();
        let res_c = execute(new_c).unwrap();
        let py_dir = PathBuf::from(res_c.value["packDir"].as_str().unwrap());
        let py_host = repo.join("shims/py_host.py");
        let py_adapter = py_dir.join("adapter.py");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                tmp.path().join("missing_target.json"),
                py_dir.join("dangling_in_ws.json"),
            )
            .unwrap();
        }

        let responses = run_shim_rpc(
            "python3",
            &[
                py_host.to_str().unwrap(),
                "--module",
                py_adapter.to_str().unwrap(),
                "--workspace-root",
                py_dir.to_str().unwrap(),
            ],
            &py_dir,
            &[("LABSTYLE_STRICT", "1")],
            &[
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "run_tool",
                    "params": {
                        "tool": "analyze",
                        "args": {
                            "inputPath": "fixtures/synthetic_input.json",
                            "plate_map": { "INVALID_WELL": "Control" }
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "run_tool",
                    "params": {
                        "tool": "analyze",
                        "args": {
                            "inputPath": "fixtures/synthetic_input.json",
                            "plate_map": { "A1": "NOT_A_ROLE" }
                        }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "run_tool",
                    "params": {
                        "tool": "analyze",
                        "args": {
                            "inputPath": "dangling_in_ws.json"
                        }
                    }
                }),
                json!({"jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": {}}),
            ],
        );
        assert_eq!(responses[0]["error"]["data"]["code"], "UNKNOWN_ARGUMENT");
        assert_eq!(responses[1]["error"]["data"]["code"], "INVALID_ARGUMENT");
        #[cfg(unix)]
        assert_eq!(responses[2]["error"]["data"]["code"], "PATH_TRAVERSAL");
    }
}

#[cfg(unix)]
#[test]
fn loop7_dangling_symlinks_nested_test_symlinks_hardlink_clobber_and_forbidden_roots_blocked() {
    use std::os::unix::fs::symlink;

    let repo = repo_root();
    let tmp = tempdir().unwrap();

    // 1. Forbidden root `/` rejected for scaffold
    let root_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "forbidden-root",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        "/",
    ])
    .unwrap();
    assert_eq!(execute(root_cli).unwrap_err().code, ErrorCode::InvalidArgument);

    // 2. Dangling symlink at SKILL.md and nested symlink under tests/unit/ must both return PathTraversal
    let parent = tmp.path().join("dangling_case");
    fs::create_dir_all(&parent).unwrap();
    let ok_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "dangle-app",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        parent.to_str().unwrap(),
    ])
    .unwrap();
    let res = execute(ok_cli).unwrap();
    let app_dir = PathBuf::from(res.value["packDir"].as_str().unwrap());

    // 2a. Nested symlink inside tests/sub/link.test.mjs -> PathTraversal
    fs::create_dir_all(app_dir.join("tests/sub")).unwrap();
    symlink(
        tmp.path().join("nonexistent_outside.test.mjs"),
        app_dir.join("tests/sub/link.test.mjs"),
    )
    .unwrap();
    let nested_err = cli_verify_app_result(&repo, &app_dir).unwrap_err();
    assert_eq!(nested_err.code, ErrorCode::PathTraversal);
    fs::remove_dir_all(app_dir.join("tests/sub")).unwrap();

    // 2b. Dangling symlink replacing SKILL.md -> PathTraversal (never masked as missing file!)
    fs::remove_file(app_dir.join("SKILL.md")).unwrap();
    symlink(
        tmp.path().join("does_not_exist.md"),
        app_dir.join("SKILL.md"),
    )
    .unwrap();
    let dangle_err = cli_verify_app_result(&repo, &app_dir).unwrap_err();
    assert_eq!(dangle_err.code, ErrorCode::PathTraversal);

    // 3. Hardlinked target file (nlink > 1) refused even under --force so external hardlink targets are never clobbered
    let hl_parent = tmp.path().join("hardlink_case");
    fs::create_dir_all(&hl_parent).unwrap();
    let hl_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "hl-app",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        hl_parent.to_str().unwrap(),
    ])
    .unwrap();
    let hl_res = execute(hl_cli).unwrap();
    let hl_dir = PathBuf::from(hl_res.value["packDir"].as_str().unwrap());
    let victim = tmp.path().join("victim_hardlink.md");
    fs::hard_link(hl_dir.join("SKILL.md"), &victim).unwrap();
    let orig_victim = fs::read_to_string(&victim).unwrap();

    let force_hl_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "hl-app",
        "--tier",
        "b",
        "--discipline",
        "chemistry",
        "--out",
        hl_parent.to_str().unwrap(),
        "--force",
    ])
    .unwrap();
    let hl_err = execute(force_hl_cli).unwrap_err();
    assert_eq!(hl_err.code, ErrorCode::PathTraversal);
    assert_eq!(fs::read_to_string(&victim).unwrap(), orig_victim);

    // 4. Named pipe (FIFO) placed at SKILL.digest.json returns ok=false immediately without blocking!
    let fifo_parent = tmp.path().join("fifo_case");
    fs::create_dir_all(&fifo_parent).unwrap();
    let fifo_cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "new",
        "fifo-app",
        "--tier",
        "b",
        "--discipline",
        "biology",
        "--out",
        fifo_parent.to_str().unwrap(),
    ])
    .unwrap();
    let fifo_res = execute(fifo_cli).unwrap();
    let fifo_dir = PathBuf::from(fifo_res.value["packDir"].as_str().unwrap());
    let digest_path = fifo_dir.join("SKILL.digest.json");
    fs::remove_file(&digest_path).unwrap();
    let mkfifo_status = Command::new("mkfifo")
        .arg(&digest_path)
        .status()
        .expect("mkfifo command");
    if mkfifo_status.success() {
        let fifo_out = cli_verify_app(&repo, &fifo_dir);
        assert_eq!(fifo_out.exit_code, 1);
        assert_eq!(fifo_out.value["requiredFilesOk"], false);
    }
}

fn cli_verify_app_result(repo: &Path, app_dir: &Path) -> osi_core::Result<osi_cli::cli::CliOutput> {
    let cli = Cli::try_parse_from([
        "openscienceinfra",
        "--repo",
        repo.to_str().unwrap(),
        "verify",
        "--app",
        app_dir.to_str().unwrap(),
        "--json",
    ])
    .unwrap();
    execute(cli)
}
