use osi_core::envelope::Status;
use osi_core::ledger::verify_chain;
use osi_core::privacy::PrivacyTier;
use osi_core::ErrorCode;
use osi_supervisor::{
    pixelogy_privacy_arg, spawn_js_worker, spawn_uv_python_worker, ActRequest, Broker,
    LiveExecutor, PackCatalog, PreflightStatus, RunRequest, SniffOptions,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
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
fn loads_all_packs_and_reports_preflight_and_find() {
    let repo = repo_root();
    let catalog = PackCatalog::load(&repo).unwrap();

    for expected in [
        "flowcyto",
        "pixelogy",
        "cytocount",
        "pstash",
        "bondsmith",
        "sigcurve",
        "figsmith",
        "lab-skills",
    ] {
        assert!(catalog.get(expected).is_ok(), "missing pack {expected}");
    }

    let cytocount_pre = catalog.preflight("cytocount").unwrap();
    assert_eq!(cytocount_pre.status, PreflightStatus::Ready);

    let lab_pre = catalog.preflight("lab-skills").unwrap();
    assert_eq!(lab_pre.status, PreflightStatus::Ready);

    // Binary preflight cleanly reports Ready or NotBuilt (never falls back to npx)
    for bin_app in ["bondsmith", "figsmith"] {
        let rep = catalog.preflight(bin_app).unwrap();
        assert!(matches!(
            rep.status,
            PreflightStatus::Ready | PreflightStatus::NotBuilt
        ));
        if rep.status == PreflightStatus::NotBuilt {
            assert_eq!(rep.code, Some(ErrorCode::NotBuilt));
        }
    }

    let matches = catalog.find("cytometry fcs", Some("fcs"), 3);
    assert!(!matches.is_empty());
    assert_eq!(matches[0].app, "flowcyto");
    assert!(matches[0].top_capability_schema.is_some());
}

#[test]
fn live_js_worker_and_broker_cytocount_execution() {
    let repo = repo_root();
    let vault_dir = tempdir().unwrap();

    // Direct js-worker smoke test against shims/js-host.mjs + packs/cytocount/adapter.mjs
    let mut js_client = spawn_js_worker(
        &repo.join("shims/js-host.mjs"),
        Some(&repo.join("packs/cytocount/adapter.mjs")),
        vault_dir.path(),
        BTreeMap::new(),
        osi_core::privacy::PrivacyShield::default(),
    )
    .unwrap();
    let ping = js_client
        .request("ping", json!({}), Duration::from_secs(5))
        .unwrap();
    assert_eq!(ping["ok"], true);

    let direct_res = js_client
        .run_shim_tool(
            "cytocount_growth_analytics",
            json!({
                "timepoints_hr": [0, 24, 48],
                "counts": [100000, 200000, 400000],
                "viability_available": true
            }),
            Some(vault_dir.path()),
            Duration::from_secs(5),
        )
        .unwrap();
    assert!(!direct_res.is_null());
    js_client.shutdown_gracefully();

    // Full Broker execution through LiveExecutor -> js-worker -> OsiRunEnvelope + Ledger
    let mut broker = Broker::open(vault_dir.path(), &repo, PrivacyTier::SummaryOnly).unwrap();
    fs::write(vault_dir.path().join("sample.fcs"), b"FCS3.1         256    512").unwrap();
    let (input_id, report) = broker
        .inspect_and_register(
            vault_dir.path(),
            &[vault_dir.path().to_path_buf()],
            SniffOptions::default(),
        )
        .unwrap();
    assert_eq!(report.total_files, 1);

    let env = broker
        .run(RunRequest {
            session_id: "sess-int".into(),
            app: "cytocount".into(),
            tool: "cytocount_plan_workflow".into(),
            args: json!({
                "viability_available": true,
                "stock_concentration_cells_per_ml": 1000000.0,
                "stock_volume_ul": 1000.0,
                "target_cells": 250000.0,
                "viability_percent": 95.0
            }),
            input_id: Some(input_id),
            design: None,
            inferential: false,
            require_calibration: false,
            dry_run: false,
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap();
    assert_eq!(env.app, "cytocount");
    assert_eq!(env.tool, "cytocount_plan_workflow");
    assert_eq!(env.calibration.status, Status::Refused); // no spatial calibration requested/needed
    assert!(env.data["metrics"]["required_volume_ul"].as_f64().is_some());

    // Missing inputId fails with NoActiveFallback
    let err = broker
        .run(RunRequest {
            session_id: "sess-int".into(),
            app: "cytocount".into(),
            tool: "cytocount_plan_workflow".into(),
            args: json!({
                "viability_available": true,
                "stock_concentration_cells_per_ml": 1000000.0,
                "stock_volume_ul": 1000.0,
                "target_cells": 250000.0
            }),
            input_id: Some("in_nonexistent".into()),
            design: None,
            inferential: false,
            require_calibration: false,
            dry_run: false,
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NoActiveFallback);

    let entries = verify_chain(vault_dir.path()).unwrap();
    assert_eq!(entries.len(), 1);
}

#[test]
fn live_uv_python_worker_isolates_stdout() {
    let repo = repo_root();
    let dir = tempdir().unwrap();
    let mod_path = dir.path().join("demo_mod.py");
    fs::write(
        &mod_path,
        r#"
def echo_calc(args, ctx):
    print("NOISY PRINT THAT MUST GO TO STDERR")
    return {"sum": args["a"] + args["b"], "strict": ctx["labstyleStrict"]}

TOOLS = {
    "echo_calc": {
        "handler": echo_calc,
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["a", "b"],
            "properties": {
                "a": {"type": "number"},
                "b": {"type": "number"}
            }
        }
    }
}
"#,
    )
    .unwrap();

    let mut py_client = spawn_uv_python_worker(
        &repo.join("shims/py_host.py"),
        &[mod_path.to_string_lossy().into_owned()],
        dir.path(),
        BTreeMap::new(),
        osi_core::privacy::PrivacyShield::default(),
    )
    .unwrap();

    let ping = py_client
        .request("ping", json!({}), Duration::from_secs(5))
        .unwrap();
    assert_eq!(ping["ok"], true);
    assert_eq!(ping["labstyleStrict"], true);

    let out = py_client
        .run_shim_tool(
            "echo_calc",
            json!({"a": 2, "b": 3}),
            Some(dir.path()),
            Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(out["sum"], 5);
    assert_eq!(out["strict"], true);
    py_client.shutdown_gracefully();
}

#[test]
fn strict_offline_and_untrusted_taint_and_pixelogy_privacy_mapping() {
    assert_eq!(pixelogy_privacy_arg(PrivacyTier::SummaryOnly), "metrics_only");
    assert_eq!(pixelogy_privacy_arg(PrivacyTier::StrictOffline), "airgapped");
    assert_eq!(pixelogy_privacy_arg(PrivacyTier::OpenLocalDefault), "open");

    let repo = repo_root();
    let vault_dir = tempdir().unwrap();

    // Strict offline rejects unattested client
    let mut strict_broker =
        Broker::open(vault_dir.path(), &repo, PrivacyTier::StrictOffline).unwrap();
    let err = strict_broker
        .run(RunRequest {
            session_id: "s-strict".into(),
            app: "cytocount".into(),
            tool: "cytocount_plan_workflow".into(),
            args: json!({
                "viability_available": true,
                "stock_concentration_cells_per_ml": 1000000.0,
                "stock_volume_ul": 1000.0,
                "target_cells": 250000.0
            }),
            input_id: None,
            design: None,
            inferential: false,
            require_calibration: false,
            dry_run: true,
            host_launched: false,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::StrictOfflineBlocked);

    // Egress blocked in strict_offline
    let err = strict_broker
        .act(ActRequest {
            session_id: "s-strict".into(),
            app: "flowcyto".into(),
            tool: "notion_publish".into(),
            args: json!({"title": "test"}),
            plan_id: None,
            approval_token: None,
            host_launched: true,
            attested_local_model: true,
            target_path: None,
        })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::StrictOfflineBlocked);

    // SummaryOnly broker: read_untrusted_text taints session
    let mut summary_broker =
        Broker::open(vault_dir.path(), &repo, PrivacyTier::SummaryOnly).unwrap();
    let sanitized = summary_broker
        .read_untrusted_text("s-taint", "Hello\x00World", true, None)
        .unwrap();
    assert_eq!(sanitized, "HelloWorld");
    assert!(summary_broker.is_session_tainted("s-taint"));

    // Untainted LiveExecutor check
    let _ = LiveExecutor::new(summary_broker.catalog().clone(), Duration::from_secs(5));
}
