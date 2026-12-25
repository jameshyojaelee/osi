//! MCP Apps layer: `ui://` resources, widget metadata, and the privacy of `osi_open_gui` payloads.

use osi_cli::contact_sheet::{self, Artifact};
use osi_cli::mcp_server::{McpServer, McpServerOptions, estimate_json_tokens};
use osi_core::privacy::PrivacyTier;
use osi_core::vault::Vault;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use tempfile::{TempDir, tempdir};

const CSP_PREFIX: &str = "default-src 'none'; script-src 'sha256-";
const MIME: &str = "text/html;profile=mcp-app";
const WIDGETS: [&str; 6] = [
    "ui://pixelogy/histology-inspector",
    "ui://pixelogy/batch-contact-sheet",
    "ui://cytocount/slide-reviewer",
    "ui://cytocount/fl-gating-studio",
    "ui://sigcurve/curve-inspector",
    "ui://osi/studio-viewer",
];
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../mcp-apps/tests/fixtures");
const RUN_ID: &str = "0199f0a0-1111-7222-8333-444455556666";

struct Fixture {
    tmp: TempDir,
    vault: Vault,
    srv: McpServer,
}

fn fixture_with(privacy: PrivacyTier, attested: bool) -> Fixture {
    let tmp = tempdir().unwrap();
    let vault = Vault::new(tmp.path().join("SmithLab_vault")).unwrap();
    let srv = McpServer::open(McpServerOptions {
        vault_root: vault.root().to_path_buf(),
        repo_root: Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
        privacy,
        attested_local_model: attested,
        osi_home: Some(tmp.path().join("osi_home")),
        ..McpServerOptions::default()
    })
    .unwrap();
    Fixture { tmp, vault, srv }
}

fn fixture() -> Fixture {
    fixture_with(PrivacyTier::SummaryOnly, false)
}

impl Fixture {
    fn write(&self, path: &str, doc: &Value) {
        self.vault
            .write_atomic(path, &serde_json::to_vec(doc).unwrap())
            .unwrap();
    }
    fn request(&mut self, method: &str, params: Value) -> Value {
        self.srv
            .handle_request(json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}))
            .unwrap()
    }
    fn open(&mut self, args: Value) -> Value {
        self.request("tools/call", json!({"name": "osi_open_gui", "arguments": args}))["result"].take()
    }
    /// Open `target` and return the widget part of a successful result.
    fn widget(&mut self, app: &str, target: &str) -> Value {
        let result = self.open(json!({"app": app, "target": target}));
        assert_eq!(result["isError"], false, "{result}");
        result["structuredContent"]["widget"].clone()
    }
    /// Neither the vault's location, in either spelling, nor any of `secrets` is in the response.
    fn assert_private(&self, response: &Value, secrets: &[&str]) {
        let text = response.to_string();
        let raw = self.tmp.path().to_string_lossy().into_owned();
        let canonical = self.tmp.path().canonicalize().unwrap();
        let canonical = canonical.to_string_lossy();
        for secret in [raw.as_str(), canonical.as_ref(), "SmithLab"].iter().chain(secrets) {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert!(!text.contains("data:image") && !text.contains("base64"), "{text}");
    }
}

fn run_doc(widget: Value) -> Value {
    json!({
        "schemaVersion": "envelope.v1",
        "runId": RUN_ID,
        "calibration": {"status": "measured", "umPerPx": 0.5},
        "data": {"widget": widget}
    })
}

#[test]
fn initialize_advertises_resources_and_the_ui_extension() {
    let resp = fixture().request("initialize", json!({"protocolVersion": "2024-11-05"}));
    let caps = &resp["result"]["capabilities"];
    assert!(caps["resources"].is_object());
    assert_eq!(caps["tools"]["listChanged"], false);
    for place in ["extensions", "experimental"] {
        assert_eq!(caps[place]["io.modelcontextprotocol/ui"]["mimeTypes"], json!([MIME]));
    }
}

#[test]
fn resources_list_returns_all_six_widgets_with_closed_csp_metadata() {
    let resp = fixture().request("resources/list", json!({}));
    let list = resp["result"]["resources"].as_array().unwrap();
    let uris: Vec<_> = list.iter().map(|r| r["uri"].as_str().unwrap()).collect();
    assert_eq!(uris, WIDGETS);
    for r in list {
        assert_eq!(r["mimeType"], MIME);
        assert!(!r["name"].as_str().unwrap().is_empty());
        let csp = r["_meta"]["ui"]["csp"].as_object().unwrap();
        for key in ["connectDomains", "resourceDomains", "frameDomains", "baseUriDomains"] {
            assert_eq!(csp[key], json!([]), "{key}");
        }
    }
}

#[test]
fn resources_read_serves_self_contained_html_under_a_strict_csp() {
    let mut f = fixture();
    for uri in WIDGETS {
        let resp = f.request("resources/read", json!({"uri": uri}));
        let content = &resp["result"]["contents"][0];
        assert_eq!(content["uri"], uri);
        assert_eq!(content["mimeType"], MIME);
        assert_eq!(content["_meta"]["ui"]["csp"]["connectDomains"], json!([]));
        let html = content["text"].as_str().unwrap();
        assert!(html.starts_with("<!DOCTYPE html>"));
        let policy = format!("<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP_PREFIX}");
        assert_eq!(html.matches(&policy).count(), 1, "{uri}");
        assert!(!html.contains("script-src 'unsafe-inline'"), "{uri} still uses script-src unsafe-inline");
        for required_directive in [
            "connect-src 'none'",
            "object-src 'none'",
            "frame-src 'none'",
            "media-src 'none'",
            "worker-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
        ] {
            assert!(html.contains(required_directive), "{uri} missing {required_directive}");
        }
        assert!(html.find(&policy) < html.find("<script>"), "the policy must precede scripts");
        assert!(html.contains(uri), "{uri} serves another widget's page");
        for banned in ["http://", "https://", "innerHTML", "src=", "@import"] {
            assert!(!html.contains(banned), "{uri} contains {banned}");
        }
    }
}

#[test]
fn resources_read_refuses_unknown_and_traversal_uris_without_echoing_them() {
    let mut f = fixture();
    for uri in [
        "ui://pixelogy/unknown",
        "ui://pixelogy/../cytocount/slide-reviewer",
        "ui://pixelogy/histology-inspector/../../../../etc/passwd",
        "ui://pixelogy/%2e%2e/cytocount/slide-reviewer",
        "ui://pixelogy/histology-inspector.html",
        "ui://pixelogy/histology-inspector?x=1",
        "ui://PIXELOGY/histology-inspector",
        " ui://pixelogy/histology-inspector",
        "ui://pixelogy/histology-inspector\0",
        "file:///etc/passwd",
        "vault://osi.yaml",
        "/etc/passwd",
        "",
    ] {
        let resp = f.request("resources/read", json!({"uri": uri}));
        assert_eq!(resp["error"]["code"], -32002, "{uri}");
        assert!(resp.get("result").is_none());
        assert!(uri.is_empty() || !resp.to_string().contains(uri));
    }
    for params in [json!({}), json!({"uri": 5}), json!({"uri": ["ui://pixelogy/histology-inspector"]})] {
        assert_eq!(f.request("resources/read", params)["error"]["code"], -32602);
    }
}

#[test]
fn tools_list_opens_the_studio_viewer_and_stays_under_budget() {
    let resp = fixture().request("tools/list", json!({}));
    let tools = resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);
    let with_meta: Vec<_> = tools.iter().filter(|t| t.get("_meta").is_some()).collect();
    assert_eq!(with_meta.len(), 1);
    assert_eq!(with_meta[0]["name"], "osi_open_gui");
    assert_eq!(with_meta[0]["_meta"], json!({"ui": {"resourceUri": "ui://osi/studio-viewer"}}));

    let tokens = estimate_json_tokens(&resp["result"]);
    assert!(tokens < 1200, "{tokens}");
    // The routing benchmark counts the whole response, at three bytes for a token.
    let strict = resp.to_string().len().div_ceil(3);
    println!("tools/list: {tokens} tokens at 4 bytes, {strict} at 3 bytes");
    assert!(strict < 1200, "{strict}");
}

#[test]
fn open_gui_names_the_widget_and_leaks_no_path_name_or_pixel() {
    let mut f = fixture();
    let mut doc = run_doc(json!({
        "width": 100, "height": 80, "compartment": "nuclear",
        "cells": [[10, 10, 0.05], [20, 20, 0.7]],
        "thresholds": [0.1, 0.3, 0.6],
        "sampleName": "JaneDoe_MRN123",
        "thumbnail": "data:image/png;base64,iVBORw0KGgo="
    }));
    doc["data"]["metrics"] = json!({"cell_count": 2, "JaneDoe_score": 5, "operator": "JaneDoe_MRN123"});
    doc["artifacts"] = json!([{"path": "/Users/smith/slides/JaneDoe_MRN123.png"}]);
    doc["exif"] = json!({"Artist": "JaneDoe_MRN123"});
    f.write("Imaging/JaneDoe_MRN123/osi-run.json", &doc);
    f.vault.write_atomic("Imaging/JaneDoe_MRN123/JaneDoe.png", b"\x89PNG\r\n\x1a\nRAWPIXELS").unwrap();

    let args = json!({"app": "pixelogy", "target": "vault://Imaging/JaneDoe_MRN123", "step": "qc-2"});
    let result = f.open(args);
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["_meta"]["ui"]["resourceUri"], WIDGETS[0]);
    f.assert_private(&result, &["JaneDoe", "MRN123", "/Users/", "RAWPIXELS", "Artist"]);

    let body = &result["structuredContent"];
    assert_eq!(body["privacy"], json!({"tier": "summary_only", "pixels": "withheld"}));
    assert_eq!(body["runId"], RUN_ID);
    assert!(body["assetId"].as_str().unwrap().starts_with("a_"));
    let widget = &body["widget"];
    assert_eq!(widget["status"], "ready");
    assert_eq!(widget["calibration"], json!({"status": "measured", "umPerPx": 0.5}));
    assert_eq!(widget["data"]["cells"], json!([[10, 10, 0.05], [20, 20, 0.7]]));
    assert_eq!(widget["metrics"], json!({"metric_01": 5, "cell_count": 2}));

    // The text for the model has the outcome but not the rows.
    let text: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text["widget"]["status"], "ready");
    assert!(text["widget"].get("data").is_none());

    // The link is opaque, and this vault's job store resolves it.
    let input_id = body["inputId"].as_str().unwrap();
    assert_eq!(
        body["uri"],
        format!("openscienceinfra://open/pixelogy?studio=pixelogy&runId={RUN_ID}&inputId={input_id}&step=qc-2")
    );
    let handle = f.srv.broker().jobs().resolve_input(input_id).unwrap();
    assert_eq!(PathBuf::from(handle.root_path), f.vault.root().join("Imaging/JaneDoe_MRN123"));
}

#[test]
fn open_gui_withholds_the_name_of_a_plain_file_and_of_a_named_run() {
    let mut f = fixture();
    f.vault.write_atomic("Raw/JaneDoe_MRN123.png", b"\x89PNG\r\n\x1a\nRAWPIXELS").unwrap();
    f.write("CellCounts/r.json", &json!({"runId": "JaneDoe_MRN123"}));
    for target in ["Raw/JaneDoe_MRN123.png", "CellCounts/r.json"] {
        let result = f.open(json!({"app": "cytocount", "target": target}));
        assert_eq!(result["isError"], false);
        assert_eq!(result["structuredContent"]["runId"], Value::Null);
        assert_eq!(result["structuredContent"]["widget"]["status"], "empty");
        assert_eq!(result["structuredContent"]["widget"]["calibration"]["umPerPx"], Value::Null);
        f.assert_private(&result, &["JaneDoe", "MRN123", "RAWPIXELS"]);
    }
}

#[test]
fn clinical_slides_and_strict_offline_need_an_attested_local_model() {
    let mut f = fixture();
    f.vault.write_atomic("Raw/JaneDoe.svs", b"II*\x00\x08\x00\x00\x00").unwrap();
    f.vault.write_atomic("Imaging/run/nested/JaneDoe.svs", b"II*\x00\x08\x00\x00\x00").unwrap();
    // By its own name, and hidden in a folder.
    for target in ["Raw/JaneDoe.svs", "Imaging/run"] {
        let result = f.open(json!({"app": "pixelogy", "target": target}));
        assert_eq!(result["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED", "{target}");
        assert!(result.get("_meta").is_none());
        f.assert_private(&result, &["JaneDoe"]);
    }

    let mut blocked = fixture_with(PrivacyTier::StrictOffline, false);
    blocked.write("Stats/run/osi-run.json", &run_doc(json!({})));
    let result = blocked.open(json!({"app": "sigcurve", "target": "Stats/run"}));
    assert_eq!(result["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED");
    // The pages hold no study data, so they stay readable.
    let page = blocked.request("resources/read", json!({"uri": WIDGETS[0]}));
    assert!(page.get("error").is_none());

    let mut attested = fixture_with(PrivacyTier::StrictOffline, true);
    attested.vault.write_atomic("Raw/JaneDoe.svs", b"II*\x00\x08\x00\x00\x00").unwrap();
    let result = attested.open(json!({"app": "pixelogy", "target": "Raw/JaneDoe.svs"}));
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["privacy"]["tier"], "strict_offline");
    attested.assert_private(&result, &["JaneDoe"]);
}

#[test]
fn open_gui_rejects_unsafe_targets_and_steps() {
    let mut f = fixture();
    f.write("Stats/run/osi-run.json", &run_doc(json!({})));
    for target in ["../outside", "/etc/passwd", "vault://../x", "Stats/missing"] {
        let result = f.open(json!({"app": "sigcurve", "target": target}));
        assert_eq!(result["isError"], true, "{target}");
        f.assert_private(&result, &[]);
    }
    let result = f.open(json!({"app": "sigcurve", "target": "Stats/run", "step": "x&studio=evil#/Users/a"}));
    assert_eq!(result["structuredContent"]["code"], "INVALID_ARGUMENT");
}

#[test]
fn each_widget_is_chosen_for_its_data_and_other_apps_get_none() {
    let mut f = fixture();
    f.write("Stats/c.json", &run_doc(json!({
        "model": "4pl", "xScale": "log10",
        "params": {"bottom": 0, "top": 100, "logEC50": -7, "hillSlope": 1, "note": "JaneDoe"},
        "points": [[-8, 9.1, false], [-7, 50, true]]
    })));
    f.write("CellCounts/fl.json", &run_doc(json!({
        "events": [[1, 2], [3, 4]], "channels": ["GFP", "JaneDoe"], "thresholds": [2, 3], "spillover": [[1, 0.1], [0, 1]]
    })));
    f.write("CellCounts/s.json", &run_doc(json!({
        "width": 10, "height": 10, "viabilityAvailable": true, "chamberDepthMm": 0.1, "markers": [[1, 2, true], [3, 4, false]]
    })));

    let curve = f.widget("sigcurve", "Stats/c.json");
    assert_eq!((&curve["uri"], &curve["status"]), (&json!(WIDGETS[4]), &json!("ready")));
    assert_eq!(curve["data"]["points"], json!([[-8, 9.1, 0], [-7, 50, 1]]));
    assert!(!curve.to_string().contains("JaneDoe"));

    let gating = f.widget("cytocount", "CellCounts/fl.json");
    assert_eq!((&gating["uri"], &gating["status"]), (&json!(WIDGETS[3]), &json!("ready")));
    assert_eq!(gating["data"]["channels"], json!(["GFP", "Ch 2"]));

    let slide = f.widget("cytocount", "CellCounts/s.json");
    assert_eq!((&slide["uri"], &slide["status"]), (&json!(WIDGETS[2]), &json!("ready")));
    assert_eq!(slide["data"]["markers"], json!([[1, 2, 1], [3, 4, 0]]));

    let step = f.open(json!({"app": "pixelogy", "target": "Stats/c.json", "step": "triage"}));
    assert_eq!(step["_meta"]["ui"]["resourceUri"], WIDGETS[1]);

    let none = f.open(json!({"app": "flowcyto", "target": "Stats/c.json"}));
    assert_eq!(none["isError"], false);
    assert!(none.get("_meta").is_none() && none["structuredContent"].get("widget").is_none());
}

#[test]
fn malformed_or_oversized_rows_are_refused_whole() {
    let mut f = fixture();
    let slide = |markers: Value| run_doc(json!({"width": 9, "height": 9, "viabilityAvailable": true, "markers": markers}));
    f.write("CellCounts/bad.json", &slide(json!([[1, 2, 1], [3, "JaneDoe", 0]])));
    f.write("CellCounts/big.json", &slide(json!(vec![[1, 2, 1]; 2001])));
    f.write("CellCounts/max.json", &slide(json!(vec![[1, 2, 1]; 2000])));
    for (target, status) in [("bad", "invalid"), ("big", "too_large"), ("max", "ready")] {
        let widget = f.widget("cytocount", &format!("CellCounts/{target}.json"));
        assert_eq!(widget["status"], status);
        assert_eq!(widget["data"].is_null(), status != "ready");
        assert!(!widget.to_string().contains("JaneDoe"));
    }
}

#[test]
fn an_unmeasured_scale_is_refused_and_never_becomes_one() {
    let mut f = fixture();
    for calibration in [
        json!(null),
        json!({"status": "refused", "umPerPx": null}),
        json!({"status": "bound", "umPerPx": 0.5}),
        json!({"status": "measured", "umPerPx": 1.0, "source": "missing"}),
        json!({"status": "measured", "umPerPx": -2}),
    ] {
        let mut doc = run_doc(json!({}));
        doc["calibration"] = calibration.clone();
        f.write("CellCounts/c.json", &doc);
        let widget = f.widget("cytocount", "CellCounts/c.json");
        assert_eq!(widget["calibration"], json!({"status": "refused", "umPerPx": null}), "{calibration}");
    }
}

#[test]
fn contact_sheets_stay_blinded() {
    let mut f = fixture();
    let item = |name: &str, condition: &str, value: f64| json!({
        "artifactId": name, "label": condition, "fileName": format!("{name}.tif"), "path": format!("Imaging/{name}.tif"),
        "condition": condition, "calibration": {"status": "refused", "umPerPx": null},
        "qc": ["saturated", format!("looks like {condition}")],
        "metrics": [{"key": "mean_intensity", "value": value}, {"key": format!("{condition}_index"), "value": 1}]
    });
    let sheet = |items: Vec<Value>| json!({"schema": "osi.contact-sheet/1", "runId": "run_pull_0199f0a01111722283334444555566ff", "items": items});
    let named = ["vehicle_1", "vehicle_2", "drugX_1", "drugX_2"];
    let items = named.iter().map(|n| item(n, n.split('_').next().unwrap(), 5.0)).collect();
    f.write("Imaging/pull/contact-sheet.json", &sheet(items));

    let result = f.open(json!({"app": "pixelogy", "target": "Imaging/pull"}));
    assert_eq!(result["_meta"]["ui"]["resourceUri"], WIDGETS[1]);
    f.assert_private(&result, &["vehicle", "drugX", ".tif"]);
    let body = &result["structuredContent"];
    assert_eq!(body["runId"], "run_pull_0199f0a01111722283334444555566ff");
    let shown = body["widget"]["data"]["items"].as_array().unwrap();
    assert_eq!(shown.len(), 4);
    for it in shown {
        assert_eq!(it["qc"], json!(["saturated", "other_qc"]));
        assert_eq!(it["calibration"], "refused");
        assert_eq!(it["metrics"]["mean_intensity"], 5.0);
        assert_eq!((it.get("condition"), &it["sampleId"]), (Some(&Value::Null), &Value::Null));
    }

    // Items of a pulled sheet keep the IDs and the order that the Hub shows.
    let ids = ["pull_ffffffffffff_0123456789ab_001", "pull_000000000000_0123456789ab_002"];
    f.write("Imaging/hub/contact-sheet.json", &sheet(ids.iter().map(|id| json!({"artifactId": id, "metrics": []})).collect()));
    let widget = f.widget("pixelogy", "Imaging/hub");
    let shown: Vec<_> = widget["data"]["items"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap()).collect();
    assert_eq!(shown, ids);
}

#[test]
fn a_sheet_written_by_a_cluster_pull_opens_blinded() {
    let mut f = fixture();
    let artifacts = ["drugX_1.tif", "vehicle_1.tif", "vehicle_1.osi.json"]
        .iter()
        .map(|n| Artifact::new(format!("Imaging/pull/{n}"), br#"{"metrics": {"mean_intensity": 7, "drugX_ratio": 2}}"#))
        .collect();
    contact_sheet::write(&f.vault, "Imaging/pull", artifacts).unwrap();
    let sheet = std::fs::read(f.vault.root().join("Imaging/pull/contact-sheet.json")).unwrap();
    let sheet: Value = serde_json::from_slice(&sheet).unwrap();

    let result = f.open(json!({"app": "pixelogy", "target": "Imaging/pull"}));
    f.assert_private(&result, &["drugX", "vehicle", ".tif"]);
    let body = &result["structuredContent"];
    assert_eq!(body["runId"], sheet["runId"]);
    assert_eq!(body["widget"]["status"], "ready");
    let shown = body["widget"]["data"]["items"].as_array().unwrap();
    let ids = |items: &[Value], key: &str| items.iter().map(|i| i[key].clone()).collect::<Vec<_>>();
    assert_eq!(ids(shown, "id"), ids(sheet["items"].as_array().unwrap(), "artifactId"));
    assert_eq!(shown.iter().filter(|i| i["calibration"] == "refused").count(), 2);
    assert!(shown.iter().any(|i| i["metrics"]["mean_intensity"] == 7));
}

#[test]
fn membrane_stains_are_not_tiered_from_optical_density_alone() {
    let mut f = fixture();
    for compartment in [json!("membrane"), json!(null)] {
        f.write("Imaging/her2.json", &run_doc(json!({
            "width": 9, "height": 9, "cells": [[1, 2, 0.7]], "compartment": compartment
        })));
        let widget = f.widget("pixelogy", "Imaging/her2.json");
        assert_eq!((&widget["status"], &widget["data"]), (&json!("unsupported"), &Value::Null));
    }
}

#[test]
fn find_hints_at_widgets_only_for_studios_that_have_them() {
    let mut f = fixture();
    let resp = f.request("tools/call", json!({"name": "osi_find", "arguments": {"query": "", "limit": 20}}));
    let matches = resp["result"]["structuredContent"]["matches"].as_array().unwrap();
    assert!(resp["result"].get("_meta").is_none());
    let hint = |app: &str| matches.iter().find(|m| m["app"] == app).map(|m| m["widgets"].clone());
    assert_eq!(hint("pixelogy"), Some(json!(WIDGETS[..2])));
    assert_eq!(hint("cytocount"), Some(json!(WIDGETS[2..4])));
    assert_eq!(hint("sigcurve"), Some(json!(WIDGETS[4..5])));
    assert_eq!(hint("flowcyto"), Some(Value::Null));
}

#[test]
fn find_redacts_resolved_binary_and_host_paths_under_summary_and_strict_offline() {
    for tier in [PrivacyTier::SummaryOnly, PrivacyTier::StrictOffline] {
        let mut f = fixture_with(tier, false);
        let resp = f.request(
            "tools/call",
            json!({"name": "osi_find", "arguments": {"query": "cell count", "limit": 20}}),
        );
        assert_eq!(resp["result"]["isError"], false, "{resp}");
        let matches = resp["result"]["structuredContent"]["matches"]
            .as_array()
            .unwrap();
        assert!(!matches.is_empty(), "expected matches for 'cell count'");
        for m in matches {
            if let Some(preflight) = m.get("preflight").and_then(Value::as_object) {
                assert!(
                    preflight.get("resolvedBinary").is_none()
                        || preflight["resolvedBinary"].is_null(),
                    "resolvedBinary leaked in osi_find: {preflight:?}"
                );
                assert_eq!(
                    preflight.get("checkedPaths"),
                    Some(&json!([])),
                    "checkedPaths leaked in osi_find: {preflight:?}"
                );
            }
        }
        let serialized = resp.to_string();
        assert!(
            !serialized.contains("/Users/"),
            "host path leaked in osi_find ({tier:?}): {serialized}"
        );
    }
}

// ---- Files that studios write ----

fn saved(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(format!("{FIXTURES}/{name}")).unwrap()).unwrap()
}

/// The files are real output of SigCurve, `pixelogy-hpc`, the CytoCount adapter and `recipe pull`, with
/// planted names. `gating.json` is written by hand. The widget tests render the same payloads.
/// After an intended change, run with `OSI_UPDATE_FIXTURES=1` and read the diff.
#[test]
fn files_written_by_studios_fill_the_widgets_and_leak_nothing() {
    let cases = [
        ("curve-log-agonist", "sigcurve", "fits.sigcurve.json", Some("a1")),
        ("curve-log-inhibitor", "sigcurve", "fits.sigcurve.json", Some("a2")),
        ("curve-linear-inhibitor", "sigcurve", "fits.sigcurve.json", Some("a3")),
        ("curve-5pl", "sigcurve", "fits.sigcurve.json", Some("a4")),
        ("slide-totals", "cytocount", "slide-count.json", None),
        ("slide-totals-uncalibrated", "cytocount", "slide-count-uncalibrated.json", None),
        ("gating-events", "cytocount", "gating.json", None),
        ("histology-cells", "pixelogy", "ihc-ki67.json", None),
        ("histology-totals", "pixelogy", "quantify-histology.json", None),
        ("contact-sheet", "pixelogy", "contact-sheet.json", None),
    ];
    let mut f = fixture();
    let mut payloads = serde_json::Map::new();
    for (name, app, file, step) in cases {
        let target = format!("vault://Raw/JaneDoe_MRN123/{file}");
        f.write(target.strip_prefix("vault://").unwrap(), &saved(file));
        let mut args = json!({"app": app, "target": target});
        if let Some(step) = step {
            args["step"] = json!(step);
        }
        let result = f.open(args);
        assert_eq!(result["isError"], false, "{name}: {result}");
        f.assert_private(&result, &["JaneDoe", "MRN123", "drugX", "vehicle", "/Users/", ".tif", ".png", "sha256", "pipetting"]);
        let widget = &result["structuredContent"]["widget"];
        assert_eq!(widget["status"], "ready", "{name}");
        assert_eq!(result["_meta"]["ui"]["resourceUri"], widget["uri"]);
        assert_eq!(result["_meta"]["ui"]["widgetKind"], widget["kind"]);
        assert!(widget["uri"].as_str().unwrap().ends_with(widget["kind"].as_str().unwrap()));
        payloads.insert(name.into(), json!({"app": app, "widget": widget}));
    }
    let path = format!("{FIXTURES}/payloads.json");
    let payloads = Value::Object(payloads);
    if std::env::var_os("OSI_UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&payloads).unwrap() + "\n").unwrap();
    }
    let expected = saved("payloads.json");
    for (name, payload) in payloads.as_object().unwrap() {
        assert_eq!(*payload, expected[name], "{name}");
    }
}

#[test]
fn a_fit_keeps_its_excluded_points_units_and_place_in_the_file() {
    let mut f = fixture();
    let mut doc = saved("fits.sigcurve.json");
    f.write("Stats/w.sigcurve.json", &doc);
    let widget = f.widget("sigcurve", "Stats/w.sigcurve.json");
    let data = &widget["data"];
    assert_eq!((&data["fitIndex"], &data["fitCount"]), (&json!(1), &json!(4)));
    assert_eq!((&data["xUnit"], &data["yUnit"]), (&json!("M"), &json!("%")));
    let excluded: Vec<_> = data["points"].as_array().unwrap().iter().filter(|p| p[2] == 1).collect();
    assert_eq!(excluded, [&json!([-5.5, 60, 1])]);
    assert_eq!(data["residuals"].as_array().unwrap().last(), Some(&Value::Null));
    assert_eq!(data["excludedNotListed"], 0);

    // The point that was left out cannot be found, so only its number is sent. Free text is not a unit.
    doc["tables"][0]["exclusions"] = json!([]);
    doc["tables"][0]["xUnits"] = json!("M (JaneDoe)");
    f.write("Stats/w.sigcurve.json", &doc);
    let data = f.widget("sigcurve", "Stats/w.sigcurve.json")["data"].take();
    assert_eq!((&data["excludedNotListed"], &data["xUnit"]), (&json!(1), &Value::Null));
    assert!(data["points"].as_array().unwrap().iter().all(|p| p[2] == 0));

    // A single `fit_curve` result has no table.
    let bare = json!({"analysisId": "a1", "sourceId": "t1", "result": doc["computedSnapshot"]["results"]["a1"]});
    f.write("Stats/fit.json", &bare);
    let widget = f.widget("sigcurve", "Stats/fit.json");
    assert_eq!((&widget["status"], &widget["data"]["excludedNotListed"]), (&json!("ready"), &json!(1)));

    // Other models are refused, not drawn as a 4PL.
    for result in doc["computedSnapshot"]["results"].as_object_mut().unwrap().values_mut() {
        result["equationId"] = json!("michaelis_menten");
    }
    f.write("Stats/mm.sigcurve.json", &doc);
    assert_eq!(f.widget("sigcurve", "Stats/mm.sigcurve.json")["status"], "unsupported");
}

#[test]
fn her2_and_pdl1_results_get_no_tiers_or_scores() {
    let mut f = fixture();
    let mut cases = vec![("ihc-her2", saved("ihc-her2.json")), ("ihc-pdl1", saved("ihc-pdl1.json"))];
    let histology = saved("quantify-histology.json");
    // Only the name of the image or of the file shows that these are membrane stains.
    let mut input = histology.clone();
    input["input"] = json!("/data/slide_HER-2.tif");
    cases.push(("by-input", input));
    cases.push(("PD-L1_scan", histology.clone()));
    let mut he = histology.clone();
    he["metrics"]["preset"]["preset"] = json!("he");
    cases.push(("eosin", he));
    let mut metrics = run_doc(json!({"compartment": "nuclear", "width": 9, "height": 9, "cells": [[1, 2, 0.7]]}));
    metrics["data"]["marker"] = json!("HER2");
    metrics["data"]["metrics"] = json!({"h_score": 290});
    cases.push(("claims-nuclear", metrics));
    for (name, doc) in cases {
        let path = format!("Imaging/{name}.json");
        f.write(&path, &doc);
        let widget = f.widget("pixelogy", &path);
        assert_eq!(widget["status"], "unsupported", "{name}");
        assert_eq!((&widget["data"], &widget["metrics"]), (&Value::Null, &Value::Null), "{name}");
    }
    // Only a folder name, or only the name of a file inside the opened folder, shows the stain.
    f.write("Imaging/HER2_cohort/quantify.json", &histology);
    f.write("Imaging/scans/PD-L1_scan.json", &histology);
    for target in ["Imaging/HER2_cohort/quantify.json", "Imaging/HER2_cohort", "Imaging/scans"] {
        let widget = f.widget("pixelogy", target);
        assert_eq!(widget["status"], "unsupported", "{target}");
        assert_eq!((&widget["data"], &widget["metrics"]), (&Value::Null, &Value::Null), "{target}");
    }
    // A stated nuclear stain wins over a word in the file name.
    f.write("Imaging/HER2_cohort_ki67.json", &saved("ihc-ki67.json"));
    assert_eq!(f.widget("pixelogy", "Imaging/HER2_cohort_ki67.json")["status"], "ready");
}

#[test]
fn a_scale_needs_a_known_source_and_its_units_must_agree() {
    let mut f = fixture();
    for (source, scale, measured) in [
        (json!("calibrated"), json!(0.5), true),
        (json!("ome_zarr_v0.4"), json!(0.5), true),
        (json!("uncalibrated"), json!(1.0), false),
        (json!("default"), json!(1.0), false),
        (json!(null), json!(1.0), false),
        (json!("calibrated"), json!(null), false),
    ] {
        let mut doc = saved("ihc-ki67.json");
        doc["result"]["um_per_px"] = scale.clone();
        doc["result"]["calibration_source"] = source.clone();
        f.write("Imaging/k.json", &doc);
        let widget = f.widget("pixelogy", "Imaging/k.json");
        assert_eq!(widget["calibration"]["status"] == "measured", measured, "{source} {scale}");
        assert_eq!(widget["calibration"]["umPerPx"].is_null(), !measured);
        // A density without a scale would come from an assumed one.
        assert_eq!(widget["metrics"].get("cells_per_mm2").is_some(), measured, "{widget}");
    }
    let mut slide = saved("slide-count.json");
    slide["calibration"]["px_per_um"] = json!(1.0);
    f.write("CellCounts/s.json", &slide);
    let widget = f.widget("cytocount", "CellCounts/s.json");
    assert_eq!(widget["calibration"], json!({"status": "refused", "umPerPx": null}));
    assert!(widget["metrics"].get("total_cells_per_ml").is_none() && widget["metrics"].get("mean_diameter_um").is_none());
}

#[test]
fn totals_stand_in_for_rows_only_if_they_add_up() {
    let mut f = fixture();
    let step = json!({
        "runId": RUN_ID, "stepId": "count", "port": "out", "calibration": {"status": "refused", "umPerPx": null},
        "measurements": [], "data": {"assetId": "a_1", "metrics": {"total_cells": 420.0, "viable_cells": 400, "dead_cells": 20}}
    });
    let cell = json!({"x": 1, "y": 2, "viable": true, "note": "JaneDoe"});
    let slide = |cells: usize, total: u64| json!({"viability_available": true, "width": 9, "height": 9, "total_cells": total, "viable_cells": total, "cells": vec![cell.clone(); cells]});
    let many = saved("ihc-ki67.json");
    let mut many = many;
    many["result"]["cells"] = json!(vec![many["result"]["cells"][0].clone(); 2001]);
    many["result"]["tier_counts"] = json!([2001, 0, 0, 0]);
    for (name, app, doc, status, omitted) in [
        ("recipe_step", "cytocount", step, "ready", json!("not_saved")),
        ("positions", "cytocount", slide(3, 3), "ready", Value::Null),
        ("partial", "cytocount", slide(3, 4), "invalid", Value::Null),
        ("many", "cytocount", slide(2001, 2001), "ready", json!("too_many")),
        ("many_nuclei", "pixelogy", many, "ready", json!("too_many")),
        ("bad_sum", "cytocount", json!({"viability_available": true, "total_cells": 9, "viable_cells": 5, "dead_cells": 5}), "invalid", Value::Null),
    ] {
        f.write(&format!("Raw/{name}.json"), &doc);
        let widget = f.widget(app, &format!("Raw/{name}.json"));
        assert_eq!(widget["status"], status, "{name}");
        assert_eq!(widget["data"]["rowsOmitted"], omitted, "{name}");
        assert!(!widget.to_string().contains("JaneDoe"), "{name}");
    }
    let step = f.widget("cytocount", "Raw/recipe_step.json");
    assert_eq!(step["data"]["counts"], json!({"total": 420, "live": 400, "dead": 20}));
    assert_eq!(step["data"]["markers"], Value::Null);
    assert_eq!(f.widget("cytocount", "Raw/positions.json")["data"]["markers"], json!([[1, 2, 1], [1, 2, 1], [1, 2, 1]]));
}

#[test]
fn a_run_id_opens_its_run() {
    let mut f = fixture();
    f.write("study/Stats/JaneDoe_run/osi-run.json", &json!({"schema": "osi.run/1", "runId": RUN_ID}));
    f.write("study/Stats/JaneDoe_run/JaneDoe.sigcurve.json", &saved("fits.sigcurve.json"));
    // The server keeps its own copies here. They are not part of the study.
    let state = f.vault.root().join(".osi/recipe_state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("x.json"), json!({"runId": RUN_ID}).to_string()).unwrap();
    let result = f.open(json!({"app": "sigcurve", "target": RUN_ID}));
    assert_eq!(result["isError"], false, "{result}");
    f.assert_private(&result, &["JaneDoe"]);
    let body = &result["structuredContent"];
    // The run file has no rows, so they come from the one other file that does.
    assert_eq!((&body["runId"], &body["widget"]["status"]), (&json!(RUN_ID), &json!("ready")));
    let handle = f.srv.broker().jobs().resolve_input(body["inputId"].as_str().unwrap()).unwrap();
    assert_eq!(PathBuf::from(handle.root_path), f.vault.root().join("study/Stats/JaneDoe_run"));

    // With two candidates there is no telling which one belongs to the run.
    f.write("study/Stats/JaneDoe_run/other.sigcurve.json", &saved("fits.sigcurve.json"));
    let result = f.open(json!({"app": "sigcurve", "target": RUN_ID}));
    assert_eq!(result["structuredContent"]["widget"]["status"], "empty");

    // Reviews, notes and outputs can repeat the ID. The folder with the run file is still the run.
    f.write("study/Reviews/pull_1/review.json", &json!({"schema": "osi.review-actions/1", "runId": RUN_ID}));
    f.write("Raw/output.json", &json!({"runId": RUN_ID}));
    let result = f.open(json!({"app": "sigcurve", "target": RUN_ID}));
    assert_eq!(result["isError"], false, "{result}");
    f.write("Raw/copy/osi-run.json", &json!({"runId": RUN_ID}));
    let result = f.open(json!({"app": "sigcurve", "target": RUN_ID}));
    assert_eq!(result["structuredContent"]["code"], "INVALID_ARGUMENT");
    f.assert_private(&result, &["JaneDoe"]);
    let result = f.open(json!({"app": "sigcurve", "target": "0199f0a0-1111-7222-8333-000000000000"}));
    assert_eq!(result["structuredContent"]["code"], "NOT_FOUND");
}

#[test]
fn an_artifact_reference_opens_the_file_with_that_hash() {
    let mut f = fixture();
    let doc = saved("fits.sigcurve.json");
    f.write("Stats/JaneDoe.sigcurve.json", &doc);
    let hash = osi_core::canonical::sha256_hex(serde_json::to_vec(&doc).unwrap());
    // The broker sends references of this form in place of file names.
    let target = format!("vault://artifact/{}.json", &hash[..16]);
    let result = f.open(json!({"app": "sigcurve", "target": target}));
    assert_eq!(result["structuredContent"]["widget"]["status"], "ready", "{result}");
    f.assert_private(&result, &["JaneDoe"]);

    f.write("Raw/copy.json", &doc);
    let result = f.open(json!({"app": "sigcurve", "target": target}));
    assert_eq!(result["structuredContent"]["code"], "INVALID_ARGUMENT");
    for unknown in ["vault://artifact/0000000000000000.json", "vault://artifact/0.json", "vault://artifact/0000000000000000.png"] {
        let result = f.open(json!({"app": "sigcurve", "target": unknown}));
        assert_eq!(result["structuredContent"]["code"], "NOT_FOUND", "{unknown}");
    }
}

#[cfg(unix)]
#[test]
fn a_run_id_search_does_not_follow_links_out_of_the_vault() {
    let mut f = fixture();
    let outside = f.tmp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("osi-run.json"), json!({"runId": RUN_ID}).to_string()).unwrap();
    std::os::unix::fs::symlink(&outside, f.vault.root().join("linked")).unwrap();
    std::os::unix::fs::symlink(outside.join("osi-run.json"), f.vault.root().join("linked.json")).unwrap();
    let result = f.open(json!({"app": "sigcurve", "target": RUN_ID}));
    assert_eq!(result["structuredContent"]["code"], "NOT_FOUND");
}

#[test]
fn a_result_that_names_a_clinical_slide_needs_an_attested_local_model() {
    let mut named = saved("ihc-ki67.json");
    named["inputs"] = json!(["/Users/smith/JaneDoe.SVS"]);
    let mut keyed = saved("ihc-ki67.json");
    keyed["assetHashes"] = json!({"JaneDoe.ndpi": "00"});
    let mut tier = saved("ihc-ki67.json");
    tier["privacyTier"] = json!("strict_offline");
    let mut sheet = saved("contact-sheet.json");
    sheet["items"][0]["path"] = json!("Imaging/JaneDoe.svs");
    for doc in [named, keyed, tier, sheet] {
        for attested in [false, true] {
            let mut f = fixture_with(PrivacyTier::SummaryOnly, attested);
            f.write("Imaging/r.json", &doc);
            let result = f.open(json!({"app": "pixelogy", "target": "Imaging/r.json"}));
            f.assert_private(&result, &["JaneDoe", "/Users/"]);
            let body = &result["structuredContent"];
            if attested {
                assert_eq!((&body["privacy"]["tier"], &body["widget"]["status"]), (&json!("strict_offline"), &json!("ready")));
            } else {
                assert_eq!(body["code"], "STRICT_OFFLINE_BLOCKED");
                assert!(result.get("_meta").is_none() && body.get("widget").is_none());
            }
        }
    }
}

#[test]
fn live_osi_run_persists_to_vault_and_opens_widget_with_stub_flag() {
    let mut f = fixture();
    // Write a minimal valid PNG header inside the vault so cytocount_analyze_slide runs live.
    let png_header_valid: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00\x90\x91\x68\x36";
    f.vault
        .write_atomic("CellCounts/slide_01.png", png_header_valid)
        .unwrap();
    let run_res = f
        .srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "cytocount",
                    "tool": "cytocount_analyze_slide",
                    "args": {
                        "image_path": "CellCounts/slide_01.png",
                        "viability_available": true,
                        "um_per_px": 0.871
                    }
                }
            }
        }))
        .unwrap()["result"]
        .clone();
    assert_eq!(run_res["isError"], false, "{run_res}");
    let run_body = &run_res["structuredContent"];
    let run_id = run_body["runId"].as_str().expect("runId");
    // Stub adapter output must never be stamped "pass" and must carry SIMULATED_STUB_OUTPUT.
    assert_eq!(run_body["qc"]["auto"], "flagged", "{run_body}");
    assert!(
        run_body["qc"]["findings"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|x| x == "SIMULATED_STUB_OUTPUT")),
        "{run_body}"
    );
    // Persisted in Runs/<runId>/osi-run.json and immediately openable by runId.
    let saved_path = f.vault.resolve_existing(&format!("Runs/{run_id}/osi-run.json")).unwrap();
    assert!(saved_path.is_file());

    let gui_res = f.open(json!({ "app": "cytocount", "target": run_id }));
    assert_eq!(gui_res["isError"], false, "{gui_res}");
    f.assert_private(&gui_res, &["slide_01"]);
    let widget = &gui_res["structuredContent"]["widget"];
    assert_eq!(widget["uri"], "ui://cytocount/slide-reviewer");
    assert_eq!(widget["status"], "ready");
    assert_eq!(widget["simulated"], true, "{widget}");
    assert_eq!(widget["calibration"]["status"], "measured");
    assert!(widget["data"]["counts"]["total"].as_f64().is_some_and(|n| n > 0.0));
}

#[test]
fn saved_clinical_slide_run_stays_strict_offline_for_unattested_clients() {
    let tmp = tempdir().unwrap();
    let vault = Vault::new(tmp.path().join("Clinical_vault")).unwrap();
    let osi_home = tmp.path().join("osi_home");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    let png_header_valid: &[u8] =
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00\x90\x91\x68\x36";
    vault
        .write_atomic("CellCounts/JaneDoe_MRN99.svs", png_header_valid)
        .unwrap();

    // 1. An attested local model is allowed to run on the clinical .svs slide.
    let mut attested_srv = McpServer::open(McpServerOptions {
        vault_root: vault.root().to_path_buf(),
        repo_root: repo_root.clone(),
        privacy: PrivacyTier::SummaryOnly,
        attested_local_model: true,
        osi_home: Some(osi_home.clone()),
        ..McpServerOptions::default()
    })
    .unwrap();
    let run_res = attested_srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "cytocount",
                    "tool": "cytocount_analyze_slide",
                    "args": {
                        "image_path": "CellCounts/JaneDoe_MRN99.svs",
                        "viability_available": true,
                        "um_per_px": 0.5
                    }
                }
            }
        }))
        .unwrap()["result"]
        .clone();
    assert_eq!(run_res["isError"], false, "{run_res}");
    let run_id = run_res["structuredContent"]["runId"].as_str().unwrap().to_owned();

    // Policy sidecar must record strict_offline alongside osi-run.json.
    let policy_path = vault
        .resolve_existing(&format!("Runs/{run_id}/osi-run-policy.json"))
        .unwrap();
    let policy_doc: Value = serde_json::from_slice(&std::fs::read(policy_path).unwrap()).unwrap();
    assert_eq!(policy_doc["privacyTier"], "strict_offline");

    // 2. A non-attested client must be blocked whether opening by runId, folder, or osi-run.json.
    for target in [
        run_id.clone(),
        format!("Runs/{run_id}"),
        format!("Runs/{run_id}/osi-run.json"),
    ] {
        let mut unattested_srv = McpServer::open(McpServerOptions {
            vault_root: vault.root().to_path_buf(),
            repo_root: repo_root.clone(),
            privacy: PrivacyTier::SummaryOnly,
            attested_local_model: false,
            osi_home: Some(osi_home.clone()),
            ..McpServerOptions::default()
        })
        .unwrap();
        let open_res = unattested_srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "osi_open_gui",
                    "arguments": { "app": "cytocount", "target": target }
                }
            }))
            .unwrap()["result"]
            .clone();
        assert_eq!(open_res["isError"], true, "{target}: {open_res}");
        assert_eq!(
            open_res["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED",
            "{target}: {open_res}"
        );
        assert!(open_res["structuredContent"].get("widget").is_none());
        assert!(!open_res.to_string().contains("JaneDoe"));
    }

    // 2b. Non-attested client must ALSO be blocked through osi_vault (read_summary and lineage).
    for (action, target) in [
        ("read_summary", format!("Runs/{run_id}/osi-run.json")),
        ("lineage", format!("Runs/{run_id}/osi-run.json")),
        ("lineage", format!("Runs/{run_id}")),
    ] {
        let mut unattested_srv = McpServer::open(McpServerOptions {
            vault_root: vault.root().to_path_buf(),
            repo_root: repo_root.clone(),
            privacy: PrivacyTier::SummaryOnly,
            attested_local_model: false,
            osi_home: Some(osi_home.clone()),
            ..McpServerOptions::default()
        })
        .unwrap();
        let vault_res = unattested_srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 1020,
                "method": "tools/call",
                "params": {
                    "name": "osi_vault",
                    "arguments": { "action": action, "target": target }
                }
            }))
            .unwrap()["result"]
            .clone();
        assert_eq!(vault_res["isError"], true, "{action} {target}: {vault_res}");
        assert_eq!(
            vault_res["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED",
            "{action} {target}: {vault_res}"
        );
        assert!(!vault_res.to_string().contains("total_cells"));
        assert!(!vault_res.to_string().contains("JaneDoe"));
    }

    // 3. The attested client CAN still open its own saved run at strict_offline tier.
    let attested_open = attested_srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "osi_open_gui",
                "arguments": { "app": "cytocount", "target": run_id }
            }
        }))
        .unwrap()["result"]
        .clone();
    assert_eq!(attested_open["isError"], false, "{attested_open}");
    assert_eq!(attested_open["structuredContent"]["privacy"]["tier"], "strict_offline");
    assert_eq!(attested_open["structuredContent"]["widget"]["status"], "ready");
    assert_eq!(attested_open["structuredContent"]["widget"]["simulated"], true);

    // 4. A corrupt osi-run-policy.json fails closed to strict_offline for unattested clients.
    vault
        .write_atomic(&format!("Runs/{run_id}/osi-run-policy.json"), b"{corrupt json")
        .unwrap();
    let mut unattested_corrupt = McpServer::open(McpServerOptions {
        vault_root: vault.root().to_path_buf(),
        repo_root,
        privacy: PrivacyTier::SummaryOnly,
        attested_local_model: false,
        osi_home: Some(osi_home),
        ..McpServerOptions::default()
    })
    .unwrap();
    let corrupt_open = unattested_corrupt
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "osi_open_gui",
                "arguments": { "app": "cytocount", "target": run_id }
            }
        }))
        .unwrap()["result"]
        .clone();
    assert_eq!(corrupt_open["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED");
}

#[test]
fn loop6_strict_offline_fails_closed_on_many_siblings_corrupt_json_multi_ext_and_collision_oracle() {
    // 1. Folder with >32 JSON siblings where sibling #34 references a clinical .svs slide
    let mut f = fixture_with(PrivacyTier::SummaryOnly, false);
    f.write("Runs/big_folder/osi-run.json", &json!({"runId": RUN_ID}));
    for idx in 0..33 {
        f.write(&format!("Runs/big_folder/sib_{idx:02}.json"), &json!({"idx": idx}));
    }
    f.write("Runs/big_folder/sib_34.json", &json!({"input": "Patient_99.svs"}));
    let res = f.open(json!({"app": "pixelogy", "target": "Runs/big_folder"}));
    assert_eq!(res["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED", "{res}");

    // 2. Contact-sheet folder with a sibling referencing .svs
    let sheet = json!({"schema": "osi.contact-sheet/1", "items": [{"artifactId": "pull_111111111111_222222222222_001", "metrics": []}]});
    f.write("Imaging/cs_folder/contact-sheet.json", &sheet);
    f.write("Imaging/cs_folder/provenance.json", &json!({"source": "Case_01.svs"}));
    let cs_res = f.open(json!({"app": "pixelogy", "target": "Imaging/cs_folder"}));
    assert_eq!(cs_res["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED", "{cs_res}");

    // 3. Corrupt JSON file and folder with corrupt sibling fail closed to strict_offline
    let mut f_corrupt = fixture_with(PrivacyTier::SummaryOnly, false);
    f_corrupt.vault.write_atomic("Imaging/corrupt.json", b"{not valid json").unwrap();
    let corrupt_file = f_corrupt.open(json!({"app": "pixelogy", "target": "Imaging/corrupt.json"}));
    assert_eq!(corrupt_file["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED");

    // 4. Multi-extension clinical slide names (.svs.png, .svs.osi.json, folder.svs/report.json) and uppercase STRICT_OFFLINE
    for (rel, doc) in [
        ("Imaging/multi1.json", json!({"preview": "Patient_01.svs.png"})),
        ("Imaging/multi2.json", json!({"sidecar": "Patient_01.svs.osi.json"})),
        ("Imaging/multi3.json", json!({"report": "Runs/Patient_01.svs/report.json"})),
        ("Imaging/upper.json", json!({"privacyTier": "STRICT_OFFLINE"})),
    ] {
        let mut f_case = fixture_with(PrivacyTier::SummaryOnly, false);
        f_case.write(rel, &doc);
        let r = f_case.open(json!({"app": "pixelogy", "target": rel}));
        assert_eq!(r["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED", "{rel}: {r}");
        assert!(!r.to_string().contains("Patient_01"));
    }

    // 5. Planted open_local_default duplicate cannot trigger an INVALID_ARGUMENT collision oracle against a strict_offline runId
    let mut f_oracle = fixture_with(PrivacyTier::SummaryOnly, false);
    let clinical_id = "0199f0a0-9999-7222-8333-444455557777";
    f_oracle.write("Imaging/clinical_case/osi-run.json", &json!({"runId": clinical_id, "privacyTier": "strict_offline"}));
    f_oracle.write("Stats/planted_probe/osi-run.json", &json!({"runId": clinical_id}));
    let probe = f_oracle.open(json!({"app": "pixelogy", "target": clinical_id}));
    assert_eq!(probe["structuredContent"]["code"], "STRICT_OFFLINE_BLOCKED", "{probe}");
}

#[test]
fn loop6_sibling_fallback_preserves_simulated_calibration_and_membrane_refusal_and_filters_camelcase_spatial_metrics() {
    let mut f = fixture();

    // 1. Sibling fallback keeps main's SIMULATED_STUB_OUTPUT and explicit calibration refusal
    f.write(
        "Runs/sim_fallback/osi-run.json",
        &json!({
            "runId": RUN_ID,
            "calibration": {"status": "refused", "umPerPx": null},
            "data": {"qc": {"findings": ["SIMULATED_STUB_OUTPUT"]}}
        }),
    );
    f.write("Runs/sim_fallback/ki67.json", &saved("ihc-ki67.json"));
    let sim_widget = f.widget("pixelogy", "Runs/sim_fallback");
    assert_eq!(sim_widget["status"], "ready");
    assert_eq!(sim_widget["simulated"], true, "{sim_widget}");
    assert_eq!(sim_widget["calibration"]["status"], "refused", "{sim_widget}");
    assert!(sim_widget["metrics"].get("cells_per_mm2").is_none(), "{sim_widget}");

    // 2. Sibling fallback never erases main's membrane-stain refusal
    f.write(
        "Runs/her2_fallback/osi-run.json",
        &json!({"runId": RUN_ID, "marker": "HER2"}),
    );
    f.write("Runs/her2_fallback/ki67.json", &saved("ihc-ki67.json"));
    let her2_fb = f.widget("pixelogy", "Runs/her2_fallback");
    assert_eq!(her2_fb["status"], "unsupported", "{her2_fb}");
    assert_eq!(her2_fb["data"], Value::Null);
    assert_eq!(her2_fb["metrics"], Value::Null);

    // 3. All P0-5 membrane-stain bypasses fail closed to unsupported
    for (rel, doc) in [
        (
            "Imaging/HER2_slide.json",
            json!({
                "marker": "ki67",
                "data": {"widget": {"compartment": "nuclear", "width": 10, "height": 10, "cells": [[1, 1, 0.5]]}}
            }),
        ),
        (
            "Imaging/mixed_desc.json",
            json!({
                "description": "HER2 3+ control",
                "mode": "ki67",
                "tier_counts": [1, 1, 0, 0],
                "width": 10,
                "height": 10
            }),
        ),
        (
            "Imaging/key_her2.json",
            json!({
                "her2_tps": 80,
                "data": {"widget": {"compartment": "nuclear", "width": 10, "height": 10, "cells": [[1, 1, 0.5]]}}
            }),
        ),
        (
            "Imaging/key_pdl1.json",
            json!({
                "pdl1_cps": 50,
                "data": {"widget": {"compartment": "nuclear", "width": 10, "height": 10, "cells": [[1, 1, 0.5]]}}
            }),
        ),
        (
            "Imaging/membrane_stain_01.json",
            saved("quantify-histology.json"),
        ),
        (
            "Imaging/egfr_case.json",
            saved("quantify-histology.json"),
        ),
        (
            "Imaging/he_widget_bypass.json",
            json!({
                "preset": {"preset": "he"},
                "data": {"widget": {"compartment": "nuclear", "width": 10, "height": 10, "cells": [[1, 1, 0.5]]}}
            }),
        ),
    ] {
        f.write(rel, &doc);
        let w = f.widget("pixelogy", rel);
        assert_eq!(w["status"], "unsupported", "{rel}: {w}");
        assert_eq!((&w["data"], &w["metrics"]), (&Value::Null, &Value::Null), "{rel}");
    }

    // 4. Uncalibrated camelCase spatial metrics are filtered BEFORE metric_NN aliasing
    let mut uncal = run_doc(json!({
        "width": 50, "height": 50, "viabilityAvailable": false, "markers": [[10, 10, 99]]
    }));
    uncal["calibration"] = json!({"status": "refused", "umPerPx": null});
    uncal["data"]["metrics"] = json!({
        "total_cells": 1,
        "cellsPerMl": 500000,
        "areaUm2": 2500.0,
        "meanDiameterUm": 12.4,
        "area_mm2": 0.0025,
        "quality_index": 0.98
    });
    f.write("CellCounts/uncal_leak.json", &uncal);
    let uncal_w = f.widget("cytocount", "CellCounts/uncal_leak.json");
    assert_eq!(uncal_w["status"], "ready");
    // Unstained 3rd column (99) is stripped to [x, y]
    assert_eq!(uncal_w["data"]["markers"], json!([[10, 10]]));
    // Only total_cells and dimensionless quality_index -> metric_01 survive; spatial camelCase metrics are dropped!
    assert_eq!(uncal_w["metrics"], json!({"total_cells": 1, "metric_01": 0.98}));

    // 5. P1-2..5 & P2-3: non-binary viability, bad 5PL s<=0 / zero hillSlope, negative OD, and bad contact sheet items rejected
    f.write(
        "CellCounts/non_binary.json",
        &run_doc(json!({"width": 10, "height": 10, "viabilityAvailable": true, "markers": [[1, 2, 99]]})),
    );
    assert_eq!(f.widget("cytocount", "CellCounts/non_binary.json")["status"], "invalid");

    f.write(
        "Stats/bad_5pl.json",
        &run_doc(json!({
            "model": "5pl",
            "params": {"bottom": 0, "top": 100, "logEC50": -7, "hillSlope": 1, "s": 0},
            "points": [[-8, 10], [-7, 50]]
        })),
    );
    assert_eq!(f.widget("sigcurve", "Stats/bad_5pl.json")["status"], "invalid");

    f.write(
        "Imaging/neg_od.json",
        &run_doc(json!({"compartment": "nuclear", "width": 10, "height": 10, "cells": [[1, 1, -0.2]]})),
    );
    assert_eq!(f.widget("pixelogy", "Imaging/neg_od.json")["status"], "invalid");

    f.write(
        "CellCounts/null_events_hist.json",
        &run_doc(json!({
            "events": null,
            "histograms": [{"min": 0, "max": 32, "counts": vec![1u64; 32]}],
            "channels": ["GFP"]
        })),
    );
    assert_eq!(f.widget("cytocount", "CellCounts/null_events_hist.json")["status"], "ready");

    f.write(
        "Imaging/bad_cs.json",
        &json!({"schema": "osi.contact-sheet/1", "items": ["not-an-object"]}),
    );
    assert_eq!(f.widget("pixelogy", "Imaging/bad_cs.json")["status"], "invalid");
}
