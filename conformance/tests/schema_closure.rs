//! Nothing outside a declared schema or allowlist runs, and a refusal is never papered over with
//! demo data.
use osi_conformance::{
    Host, Mcp, Sandbox, capability, fixture, load_catalog, manifest, read_json, repo_root,
    write_json,
};
use osi_core::ErrorCode;
use osi_core::schema_gate::validate_args;
use serde_json::{Value, json};
use std::fs;

const BIN: &str = env!("CARGO_BIN_EXE_osi-conformance-cli");

fn plan_args() -> Value {
    json!({
        "viability_available": true,
        "stock_concentration_cells_per_ml": 1.0e6,
        "stock_volume_ul": 1000.0,
        "target_cells": 250_000.0
    })
}

fn attempts(mcp: &mut Mcp) -> u64 {
    let report = mcp
        .call("osi_vault", json!({"action": "provenance", "target": "."}))
        .unwrap();
    report["summary"]["attempts"].as_u64().unwrap()
}

#[test]
fn typo_is_refused_before_execution_with_a_working_correction() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);

    let mut args = plan_args();
    let volume = args.as_object_mut().unwrap().remove("stock_volume_ul");
    args["stock_volme_ul"] = volume.unwrap();
    let error = mcp
        .run("cytocount", "cytocount_plan_workflow", args)
        .unwrap_err();

    assert_eq!(error["schemaVersion"], "error.v1");
    assert_eq!(error["code"], "UNKNOWN_ARGUMENT");
    assert_eq!(error["executed"], false);
    assert_eq!(error["didYouMean"], json!(["stock_volume_ul"]));
    assert_eq!(error["correctedArgs"], plan_args());
    assert_eq!(attempts(&mut mcp), 0, "a refused call must not run");

    // The suggested arguments are usable as they are.
    let result = mcp
        .run(
            "cytocount",
            "cytocount_plan_workflow",
            error["correctedArgs"].clone(),
        )
        .unwrap();
    assert_eq!(result["data"]["metrics"]["required_volume_ul"], 250.0);
    assert_eq!(attempts(&mut mcp), 1);
}

#[test]
fn every_argument_of_every_shipped_tool_catches_a_transposed_name() {
    let catalog = load_catalog(repo_root());
    let (mut tools, mut names) = (0, 0);
    for (app, pack) in catalog.iter() {
        assert_eq!(
            pack.capabilities_by_tool.len(),
            pack.manifest.capabilities.len(),
            "{app}: schemas.json and osi-app.json list different tools"
        );
        for cap in pack.manifest.capabilities.iter() {
            tools += 1;
            let label = format!("{app}.{}", cap.tool);
            let error = validate_args(&cap.input_schema, &json!({"zzzz_not_an_argument": 1}))
                .expect_err(&label);
            assert_eq!(error.code, ErrorCode::UnknownArgument, "{label}");
            assert!(error.did_you_mean.is_empty(), "{label}: wild guess offered");

            let Some(properties) = cap.input_schema["properties"].as_object() else {
                continue;
            };
            for name in properties.keys() {
                // Swap the first pair of letters that differ, as a typist would.
                let mut letters: Vec<char> = name.chars().collect();
                let Some(i) = (1..letters.len()).find(|&i| letters[i] != letters[i - 1]) else {
                    continue;
                };
                letters.swap(i, i - 1);
                let typo: String = letters.into_iter().collect();
                if properties.contains_key(&typo) {
                    continue;
                }
                names += 1;
                let error =
                    validate_args(&cap.input_schema, &json!({typo.as_str(): 1})).expect_err(&label);
                assert_eq!(error.code, ErrorCode::UnknownArgument, "{label}: {typo}");
                assert!(!error.executed);
                assert!(
                    error.did_you_mean.contains(name),
                    "{label}: {typo} did not suggest {name}"
                );
            }
        }
    }
    // Guards against an empty loop. The shipped packs have far more than this.
    assert!(tools > 100 && names > 300, "{tools} tools, {names} names");
}

#[test]
fn third_identical_failure_stops_and_asks() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let tool = "cytocount_plan_workflow";
    let mut fail = |key: &str, value: f64| {
        let mut args = plan_args();
        args[key] = json!(value);
        let error = mcp.run("cytocount", tool, args).unwrap_err();
        assert_eq!(error["executed"], false);
        (
            error["code"].as_str().unwrap().to_owned(),
            error["strikeCount"].as_u64().unwrap(),
        )
    };
    // A different mistake starts a new count. A different value for the same mistake does not.
    assert_eq!(fail("targt_cells", 1.0), ("UNKNOWN_ARGUMENT".into(), 1));
    assert_eq!(fail("targt_cells", 2.0), ("UNKNOWN_ARGUMENT".into(), 2));
    assert_eq!(fail("stock_vol", 1.0), ("UNKNOWN_ARGUMENT".into(), 1));
    assert_eq!(fail("stock_vol", 2.0), ("UNKNOWN_ARGUMENT".into(), 2));
    assert_eq!(fail("stock_vol", 3.0), ("STOP_AND_ASK".into(), 3));
    assert_eq!(fail("stock_vol", 4.0), ("STOP_AND_ASK".into(), 3));

    mcp.run("cytocount", tool, plan_args()).unwrap();
    let mut args = plan_args();
    args["stock_vol"] = json!(1.0);
    let error = mcp.run("cytocount", tool, args).unwrap_err();
    assert_eq!(error["strikeCount"], 1, "a success clears the count");
}

#[test]
fn unlisted_tools_missing_inputs_and_missing_engines_never_fall_back() {
    let sandbox = Sandbox::new();
    let missing = sandbox.work().join("target/release/studio");
    let tool = capability("absent", "go", "compute", "single", json!({}));
    let host = Host::new()
        .real("cytocount")
        .real("flowcyto")
        .pack(&manifest(
            "absent",
            "cli",
            &[missing.to_str().unwrap()],
            &[tool],
        ));
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut code = |call: Value| {
        let error = mcp.call("osi_run", call).unwrap_err();
        assert_eq!(error["executed"], false, "{error}");
        error["code"].as_str().unwrap().to_owned()
    };

    // `cytocount_debug_dump` stands for any upstream tool that the pack does not list.
    let unlisted = json!({"app": "cytocount", "tool": "cytocount_debug_dump", "args": {}});
    assert_eq!(code(unlisted), "UNKNOWN_ARGUMENT");
    let unknown_app = json!({"app": "nope", "tool": "go", "args": {}});
    assert_eq!(code(unknown_app), "NOT_FOUND");
    // Writes and egress cannot slip through the read path.
    let write =
        json!({"app": "flowcyto", "tool": "save_workspace", "args": {"filePath": "a.flowcyto"}});
    assert_eq!(code(write), "INVALID_ARGUMENT");
    // An unknown handle is not replaced by whatever was opened last.
    let handle = json!({
        "app": "cytocount", "tool": "cytocount_plan_workflow", "args": plan_args(),
        "inputId": "in_00000000-0000-7000-8000-000000000000"
    });
    assert_eq!(code(handle), "NO_ACTIVE_FALLBACK");
    let image = json!({
        "app": "cytocount", "tool": "cytocount_analyze_slide",
        "args": {"image_path": "CellCounts/none.png", "viability_available": true, "um_per_px": 0.5}
    });
    let error = mcp.call("osi_run", image).unwrap_err();
    assert!(error.get("data").is_none(), "no result for a missing image");
    let error = mcp.run("absent", "go", json!({})).unwrap_err();
    assert_eq!(error["code"], "NOT_BUILT");

    let report = mcp
        .call("osi_vault", json!({"action": "provenance", "target": "."}))
        .unwrap();
    assert_eq!(report["summary"]["executedAnalyses"], 0);
}

#[test]
fn shipped_launch_commands_disable_demo_data_and_package_runners() {
    let catalog = load_catalog(repo_root());
    for (app, pack) in catalog.iter() {
        let launch = format!(
            "{} {}",
            pack.manifest.entrypoint, pack.schemas_doc["adapterTemplates"]
        );
        assert!(!launch.contains("npx"), "{app} may download its engine");
        if ["flowcyto", "sigcurve"].contains(&app.as_str()) {
            let args = pack.manifest.entrypoint["args"].as_array().unwrap();
            for flag in ["--no-ws", "--no-fixtures"] {
                assert!(args.contains(&json!(flag)), "{app} lacks {flag}");
            }
        }
    }
}

#[test]
fn package_binary_and_server_names_are_canonical() {
    let root = repo_root();
    for (file, name) in [
        ("package.json", "@openscienceinfra/osi"),
        ("shims/package.json", "@openscienceinfra/shims"),
        ("dist/mcpb/package.json", "@openscienceinfra/mcpb"),
        ("dist/mcpb/manifest.json", "openscienceinfra"),
    ] {
        assert_eq!(read_json(root.join(file))["name"], name, "{file}");
    }
    let workspaces = read_json(root.join("package.json"))["workspaces"].clone();
    assert_eq!(workspaces, json!(["shims", "dist/mcpb"]));
    let bundle = read_json(root.join("dist/mcpb/manifest.json"));
    assert_eq!(
        bundle["server"]["mcp_config"]["command"],
        "openscienceinfra"
    );
    let cargo = fs::read_to_string(root.join("crates/osi-cli/Cargo.toml")).unwrap();
    assert!(cargo.contains("[[bin]]\nname = \"openscienceinfra\""));

    let sandbox = Sandbox::new();
    let host = Host::new();
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let hello = mcp.rpc("initialize", json!({"protocolVersion": "2024-11-05"}));
    assert_eq!(hello["result"]["serverInfo"]["name"], "openscienceinfra");
}

#[test]
fn shipped_packs_do_not_embed_local_home_paths() {
    let root = repo_root();
    let mut files = vec![root.join("dist/mcpb/manifest.json")];
    for pack in fs::read_dir(root.join("packs")).unwrap() {
        for name in ["osi-app.json", "schemas.json", "SKILL.digest.json"] {
            files.push(pack.as_ref().unwrap().path().join(name));
        }
    }
    assert!(files.len() > 20);
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        for forbidden in ["/Users/", "/home/", "C:\\Users\\"] {
            assert!(
                !text.contains(forbidden),
                "{} contains machine-specific path {forbidden}",
                file.display()
            );
        }
    }
}

/// A pack with one tool. The manifest and the allowlist may give it different input schemas.
fn one_tool_pack(manifest_schema: &Value, allowlist_schema: &Value) -> Host {
    let mut tool = capability("odd", "go", "compute", "single", json!({}));
    tool["inputSchema"] = manifest_schema.clone();
    let app = manifest("odd", "web-wasm", &["node"], &[tool]);
    let host = Host::new().js_pack(&app, "export const tools = { go: () => ({ n: 1 }) };");
    let schemas = host.pack_dir("odd").join("schemas.json");
    let mut allowlist = read_json(&schemas);
    allowlist["capabilities"]["go"]["inputSchema"] = allowlist_schema.clone();
    write_json(&schemas, &allowlist);
    host
}

/// Each fixture is one way to leave a schema open. None may pass the pack gate.
#[test]
fn malformed_tool_schemas_do_not_pass_verification() {
    let sandbox = Sandbox::new();
    let verify = |schema: &Value| {
        let host = one_tool_pack(schema, schema);
        let mut command = sandbox.command(BIN, host.root());
        command
            .args(["verify", "--json", "--pack"])
            .arg(host.pack_dir("odd"));
        command.output().unwrap().status.success()
    };
    let closed = json!({
        "type": "object", "additionalProperties": false, "properties": {"path": {"type": "string"}}
    });
    assert!(
        verify(&closed),
        "the same pack with a closed schema is fine"
    );
    let files: Vec<_> = fs::read_dir(fixture("schemas")).unwrap().collect();
    assert_eq!(files.len(), 4);
    for file in files {
        let case = read_json(file.unwrap().path());
        assert!(
            !verify(&case["inputSchema"]),
            "accepted although {}",
            case["why"]
        );
    }
}

/// An allowlist that offers more than the signed manifest does not add an argument.
#[test]
fn the_manifest_decides_which_arguments_exist() {
    let sandbox = Sandbox::new();
    let case = read_json(fixture("allowlist_differs_from_manifest.json"));
    let host = one_tool_pack(&case["manifest"], &case["allowlist"]);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    mcp.run("odd", "go", json!({"path": "a"})).unwrap();
    let error = mcp.run("odd", "go", json!({"shell": "id"})).unwrap_err();
    assert_eq!(error["code"], "UNKNOWN_ARGUMENT");
}
