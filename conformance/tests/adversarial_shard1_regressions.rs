//! Gate 2 adversarial regression tests (Shard 1: Privacy, Security, Bundle Integrity & Isolation).
use osi_conformance::{Host, Mcp, Sandbox, capability, fixture, manifest};
use serde_json::json;
use std::fs;

const BIN: &str = env!("CARGO_BIN_EXE_osi-conformance-cli");
const CANARY: &str = "OSI-CANARY-JANE-DOE-MRN-0042";

#[test]
fn nested_metric_key_collision_does_not_leak_parent_phi() {
    let sandbox = Sandbox::new();
    let tools = [capability("nested", "go", "compute", "single", json!({}))];
    let source = format!(
        r#"export const tools = {{
  go: () => ({{
    metrics: {{
      count: 10,
      "z_{CANARY}": {{ count: 20 }},
      nested_obj: {{ "SECRET_PATIENT_JOHN_SMITH": {{ mean: 3.14 }} }}
    }}
  }})
}};"#
    );
    let host = Host::new().js_pack(&manifest("nested", "web-wasm", &["node"], &tools), &source);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let reply = mcp.run("nested", "go", json!({})).unwrap();
    let text = reply.to_string();
    assert!(
        !text.contains(CANARY) && !text.contains("SECRET_PATIENT_JOHN_SMITH"),
        "nested metric collision leaked PHI: {text}"
    );
}

#[test]
fn measurements_unit_and_artifacts_do_not_leak_phi() {
    let sandbox = Sandbox::new();
    let tools = [capability("leak", "go", "compute", "single", json!({}))];
    let source = format!(
        r#"export const tools = {{
  go: () => ({{
    measurements: [
      {{ metric: "cell_count", value: 42, unit: "{CANARY}", status: "measured" }}
    ],
    artifacts: [
      {{
        artifactId: "{CANARY}",
        vaultUri: "vault://Raw/{CANARY}.png",
        mediaType: "image/png",
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
        scope: "file-bytes"
      }}
    ]
  }})
}};"#
    );
    let host = Host::new().js_pack(&manifest("leak", "web-wasm", &["node"], &tools), &source);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let reply = mcp.run("leak", "go", json!({})).unwrap();
    let text = reply.to_string();
    assert!(
        !text.contains(CANARY),
        "measurements[].unit or artifacts[] leaked PHI: {text}"
    );
}

#[test]
fn osi_inspect_without_root_flag_is_confined_to_vault() {
    let sandbox = Sandbox::new();
    let outside_secret = sandbox.work().join(format!("{CANARY}_outside.csv"));
    fs::write(&outside_secret, "patient,val\nJane Doe,1\n").unwrap();

    let host = Host::new();
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);

    let err_no_roots = mcp
        .call("osi_inspect", json!({ "path": sandbox.work() }))
        .unwrap_err();
    assert_eq!(err_no_roots["code"], "PATH_TRAVERSAL");

    let err_caller_roots = mcp
        .call(
            "osi_inspect",
            json!({ "path": sandbox.work(), "roots": [sandbox.work()] }),
        )
        .unwrap_err();
    assert_eq!(err_caller_roots["code"], "PATH_TRAVERSAL");
}

#[test]
fn strict_offline_blocks_batch_osi_run_via_input_id() {
    let sandbox = Sandbox::new();
    let bytes = fs::read(fixture("canary/preview.png")).unwrap();
    sandbox.put("Raw/batch/a.png", &bytes);
    sandbox.put("Raw/batch/b.png", &bytes);

    let host = Host::new().real("pixelogy");
    let mut mcp_so = Mcp::start(
        &sandbox,
        BIN,
        host.root(),
        &[],
        &["--root", sandbox.vault().to_str().unwrap()],
    );
    let inspected = mcp_so
        .call("osi_inspect", json!({ "path": sandbox.vault().join("Raw/batch") }))
        .unwrap();
    let input_id = inspected["inputId"].as_str().unwrap().to_owned();
    drop(mcp_so);

    let mut mcp = Mcp::start(
        &sandbox,
        BIN,
        host.root(),
        &["--privacy", "strict_offline"],
        &["--root", sandbox.vault().to_str().unwrap()],
    );
    let err = mcp
        .call(
            "osi_run",
            json!({
                "app": "pixelogy",
                "tool": "inspect_image",
                "inputId": input_id,
                "args": {}
            }),
        )
        .unwrap_err();
    assert_eq!(err["code"], "STRICT_OFFLINE_BLOCKED");
}

#[test]
fn clinical_wsi_in_path_arg_escalates_to_strict_offline() {
    let sandbox = Sandbox::new();
    let bytes = fs::read(fixture("canary/scan.svs")).unwrap();
    sandbox.put("Raw/slides/patient.svs", &bytes);

    let tools = [capability(
        "slideapp",
        "scan",
        "compute",
        "single",
        json!({ "path": { "type": "string" } }),
    )];
    let source = r#"export const tools = { scan: () => ({ metrics: { count: 1 } }) };"#;
    let host = Host::new().js_pack(&manifest("slideapp", "web-wasm", &["node"], &tools), source);

    let mut mcp = Mcp::start(
        &sandbox,
        BIN,
        host.root(),
        &[],
        &["--root", sandbox.vault().to_str().unwrap()],
    );
    let err = mcp
        .run("slideapp", "scan", json!({ "path": "Raw/slides/patient.svs" }))
        .unwrap_err();
    assert_eq!(err["code"], "STRICT_OFFLINE_BLOCKED");
}
