//! `openscienceinfra store ...`, the same upgrade through MCP, and `recipe pull`.

#[path = "../../osi-supervisor/tests/support/mod.rs"]
mod support;

use osi_cli::mcp_server::{McpServer, McpServerOptions};
use osi_core::canonical::{canonical_sha256, sha256_hex};
use osi_core::privacy::PrivacyTier;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;
use support::{Fixture, Release};
use tempfile::tempdir;

/// Run the real binary. Success gives stdout, failure gives the `error.v1` from stderr.
fn cli(args: &[&str], vault: &Path, osi_home: &Path) -> Result<Value, Value> {
    let out = Command::new(env!("CARGO_BIN_EXE_openscienceinfra"))
        .args(args)
        .arg("--vault")
        .arg(vault)
        .arg("--osi-home")
        .arg(osi_home)
        .output()
        .unwrap();
    let parse = |bytes: &[u8]| {
        serde_json::from_slice(bytes)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(bytes)))
    };
    if out.status.success() {
        Ok(parse(&out.stdout))
    } else {
        Err(parse(&out.stderr))
    }
}

fn upgrade() -> (Fixture, Release, Release) {
    let fx = Fixture::new();
    let old = Release::new("sigcurve", "0.3.2", |_| {});
    let new = Release::new("sigcurve", "0.4.0", |m| {
        m["permissions"]["networkAllowlist"] = json!(["api.notion.com", "*.benchling.com"]);
    });
    fx.publish(1, &[&old]);
    (fx, old, new)
}

#[test]
fn store_commands_install_upgrade_with_consent_and_roll_back() {
    let (fx, old, new) = upgrade();
    let home = fx.osi_home();
    let store = |args: &[&str]| cli(&[&["store"], args].concat(), fx.home.path(), &home);

    let first = store(&["diff-permissions", "sigcurve"]).unwrap();
    assert_eq!(
        (&first["firstInstall"], &first["requiresConsent"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(store(&["list"]).unwrap()["apps"], json!([]));
    let receipt = store(&["install", "sigcurve", "--json"]).unwrap();
    assert_eq!(receipt["bundleSha256"], sha256_hex(&old.bundle));

    fx.publish(2, &[&new, &old]);
    let diff = store(&["diff-permissions", "sigcurve", "--version", "0.4.0"]).unwrap();
    assert_eq!(diff["fromVersion"], "0.3.2");
    assert_eq!(diff["requiresConsent"], true);
    assert_eq!(diff["addedNetworkAllowlist"], json!(["*.benchling.com"]));
    let sha = diff["diffSha256"].as_str().unwrap();

    let install = ["install", "sigcurve", "--version", "0.4.0"];
    assert_eq!(store(&install).unwrap_err()["code"], "APPROVAL_REQUIRED");
    let zeros = "0".repeat(64);
    let stale = [&install[..], &["--consent", &zeros]].concat();
    assert_eq!(store(&stale).unwrap_err()["code"], "APPROVAL_REQUIRED");
    assert_eq!(store(&["list"]).unwrap()["apps"][0]["version"], "0.3.2");
    let consented = [&install[..], &["--consent", sha]].concat();
    assert_eq!(store(&consented).unwrap()["version"], "0.4.0");

    let back = store(&["rollback", "sigcurve"]).unwrap();
    assert_eq!(back["activeVersion"], "0.3.2");
    let listed = store(&["list", "--json"]).unwrap();
    assert_eq!(listed["apps"][0]["version"], "0.3.2");
    assert_eq!(listed["broken"], json!([]));

    assert_eq!(
        store(&["install", "sigcurve", "--version", "7.0.0"]).unwrap_err()["code"],
        "NOT_FOUND"
    );
    assert_eq!(
        store(&["rollback", "../sigcurve"]).unwrap_err()["code"],
        "PATH_TRAVERSAL"
    );
    // A bundle that was changed after signing.
    fs::write(home.join("cache/sigcurve/0.4.0/bundle.bin"), b"evil").unwrap();
    assert_eq!(
        store(&consented).unwrap_err()["code"],
        "SIGNATURE_VERIFICATION_FAILED"
    );
}

#[test]
fn an_assistant_cannot_accept_new_permissions_for_the_user() {
    let (fx, _, new) = upgrade();
    let mut server = McpServer::open(McpServerOptions {
        vault_root: fx.home.path().join("vault"),
        repo_root: Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
        privacy: PrivacyTier::SummaryOnly,
        osi_home: Some(fx.osi_home()),
        ..McpServerOptions::default()
    })
    .unwrap();
    let mut install = |arguments: Value| {
        let approve_sha = arguments
            .as_object()
            .unwrap()
            .get("approveSha")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let approve_fallback = arguments.as_object().unwrap().get("approve").is_some();
        let mut arguments = arguments;
        arguments.as_object_mut().unwrap().remove("approve");
        arguments.as_object_mut().unwrap().remove("approveSha");
        if let Some(sha) = approve_sha {
            let token = server
                .broker()
                .jobs()
                .issue_approval("osi_install", &sha, None, 60)
                .unwrap();
            arguments["approvalToken"] = token.into();
        } else if approve_fallback {
            let sha = canonical_sha256(&arguments).unwrap();
            let token = server
                .broker()
                .jobs()
                .issue_approval("osi_install", &sha, None, 60)
                .unwrap();
            arguments["approvalToken"] = token.into();
        }
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "osi_install", "arguments": arguments}});
        server.handle_request(request).unwrap()["result"]["structuredContent"].clone()
    };

    let asked = install(json!({"app": "sigcurve"}));
    assert_eq!(asked["status"], "approval_required");
    assert_eq!(asked["permissionChange"]["firstInstall"], true);
    let resolved_sha = asked["argsSha256"].as_str().unwrap().to_owned();
    assert_eq!(
        install(json!({"app": "sigcurve", "approveSha": resolved_sha}))["version"],
        "0.3.2"
    );

    fx.publish(2, &[&new]);
    let asked = install(json!({"app": "sigcurve"}));
    assert_eq!(asked["status"], "consent_required");
    assert_eq!(
        asked["permissionChange"]["addedNetworkAllowlist"],
        json!(["*.benchling.com"])
    );
    // An ordinary install approval is not consent to wider permissions.
    let refused = install(json!({"app": "sigcurve", "approve": true}));
    assert_eq!(refused["code"], "APPROVAL_REQUIRED");
    assert_eq!(fx.active("sigcurve"), "0.3.2");
}

#[test]
fn recipe_pull_writes_a_blinded_contact_sheet() {
    let tmp = tempdir().unwrap();
    let (vault, home, source) = (
        tmp.path().join("vault"),
        tmp.path().join("osi"),
        tmp.path().join("run"),
    );
    fs::create_dir_all(source.join("logs")).unwrap();
    let files: [(&str, &[u8], &str); 4] = [
        ("control_01.png", b"png-a", "figure"),
        ("treated_01.PNG", b"png-b", "figure"),
        ("counts.csv", b"a,b\n1,2\n", "table"),
        ("run.log", b"done", "file"),
    ];
    for (name, bytes, _) in files {
        fs::write(source.join(name), bytes).unwrap();
    }
    fs::write(source.join("contact-sheet.json"), b"{\"blinded\":false}").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hostname", source.join("link.txt")).unwrap();

    let from = source.to_str().unwrap();
    let out = cli(
        &["recipe", "pull", from, "--out", "Imaging/run1"],
        &vault,
        &home,
    )
    .unwrap();
    assert_eq!(out["contactSheet"], "Imaging/run1/contact-sheet.json");
    assert_eq!(out["pulled"].as_array().unwrap().len(), 4);
    let mut skipped = vec!["contact-sheet.json", "logs"];
    if cfg!(unix) {
        skipped.insert(1, "link.txt");
    }
    assert_eq!(out["skipped"], json!(skipped));

    let bytes = fs::read(vault.join("Imaging/run1/contact-sheet.json")).unwrap();
    let sheet: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(sheet["schemaVersion"], "osi.contact-sheet/1");
    assert_eq!(sheet["blinded"], true);
    let items = sheet["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    let mut hashes = Vec::new();
    for (i, item) in items.iter().enumerate() {
        // The sheet reopens the very bytes that were pulled.
        let path = item["path"].as_str().unwrap();
        let name = path.strip_prefix("Imaging/run1/").unwrap();
        let (_, bytes, viewer) = files.iter().find(|f| f.0 == name).unwrap();
        assert_eq!(fs::read(vault.join(path)).unwrap(), *bytes);
        assert_eq!(item["sha256"], sha256_hex(bytes));
        assert_eq!(item["sizeBytes"], bytes.len());
        assert_eq!(item["viewer"], *viewer);
        assert_eq!(item["blinded"], true);
        assert_eq!(item["label"], format!("Item {}", i + 1));
        hashes.push(item["sha256"].as_str().unwrap());
    }
    assert!(
        hashes.is_sorted(),
        "the order must not follow the file names"
    );
}

/// Pull `source` into `Raw/<folder>` and return the sheet.
fn pull(source: &Path, folder: &str, vault: &Path, home: &Path) -> Value {
    let out = format!("Raw/{folder}");
    let args = ["recipe", "pull", source.to_str().unwrap(), "--out", &out];
    let report = cli(&args, vault, home).unwrap();
    let sheet = vault.join(report["contactSheet"].as_str().unwrap());
    serde_json::from_slice(&fs::read(sheet).unwrap()).unwrap()
}

fn item<'a>(sheet: &'a Value, name: &str) -> &'a Value {
    let items = sheet["items"].as_array().unwrap();
    items.iter().find(|i| i["fileName"] == name).unwrap()
}

#[test]
fn every_pulled_image_says_that_it_has_no_scale() {
    let tmp = tempdir().unwrap();
    let source = tmp.path().join("run");
    fs::create_dir(&source).unwrap();
    let names = ["counts.csv", "a.tif", "b.PNG", "c.fcs", "slide.svs"];
    for name in names {
        fs::write(source.join(name), name.repeat(3)).unwrap();
    }
    // The sheet is ordered by hash. Pick the table's content so that it comes first: the Hub
    // takes the kind of the run from the first item.
    let first = (0..)
        .map(|n| format!("a,b\n1,{n}\n"))
        .find(|text| sha256_hex(text.as_bytes()).starts_with("000"))
        .unwrap();
    fs::write(source.join("counts.csv"), &first).unwrap();

    let sheet = pull(
        &source,
        "mixed",
        &tmp.path().join("vault"),
        &tmp.path().join("osi"),
    );
    assert_eq!(sheet["schema"], "osi.contact-sheet/1");
    assert_eq!(sheet["schemaVersion"], "osi.contact-sheet/1");
    assert_eq!(sheet["items"].as_array().unwrap().len(), 5);
    assert_eq!(sheet["items"][0]["fileName"], "counts.csv");
    for name in names {
        let entry = item(&sheet, name);
        let size = fs::metadata(source.join(name)).unwrap().len();
        assert_eq!(
            entry["metrics"],
            json!([{"key": "size_bytes", "label": "File size", "value": size, "unit": "B"}]),
            "{name}"
        );
        if matches!(name, "a.tif" | "b.PNG" | "slide.svs") {
            assert_eq!(
                entry["calibration"],
                json!({"status": "refused", "umPerPx": null}),
                "{name}"
            );
        } else {
            assert!(entry.get("calibration").is_none(), "{name} is not an image");
        }
    }
}

#[test]
fn two_pulls_never_share_a_run_or_artifact_id() {
    let tmp = tempdir().unwrap();
    let (vault, home) = (tmp.path().join("vault"), tmp.path().join("osi"));
    let source = tmp.path().join("run");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a.csv"), "same").unwrap();
    fs::write(source.join("b.csv"), "same").unwrap();

    // Even the same bytes, pulled again, are a new review.
    let sheets = [
        pull(&source, "one", &vault, &home),
        pull(&source, "two", &vault, &home),
    ];
    let is_id = |id: &str| {
        id.len() <= 64
            && id.starts_with(|c: char| c.is_ascii_alphanumeric())
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let mut runs = Vec::new();
    let mut artifacts = Vec::new();
    for sheet in &sheets {
        runs.push(sheet["runId"].as_str().unwrap());
        for (i, entry) in sheet["items"].as_array().unwrap().iter().enumerate() {
            let id = entry["artifactId"].as_str().unwrap();
            assert!(id.starts_with(&format!("pull_{}_", &sha256_hex(b"same")[..12])));
            assert_eq!(entry["id"], id);
            assert_eq!(entry["sampleId"], format!("S{:02}", i + 1));
            artifacts.push(id);
        }
    }
    assert!(runs.iter().chain(&artifacts).all(|id| is_id(id)));
    assert!(runs.iter().all(|id| id.starts_with("run_pull_")));
    assert_ne!(runs[0], runs[1]);
    artifacts.sort();
    artifacts.dedup();
    assert_eq!(artifacts.len(), 4);
}

#[test]
fn metrics_files_add_numbers_to_the_sample_they_name() {
    let tmp = tempdir().unwrap();
    let source = tmp.path().join("run");
    fs::create_dir(&source).unwrap();
    for name in ["a.tif", "b.tif", "c.tif"] {
        fs::write(source.join(name), name).unwrap();
    }
    fs::write(source.join("c.osi.json"), "not json").unwrap();
    let companion = json!({"metrics": [
        {"key": "cell_count", "label": "treated wells", "value": 120, "unit": "cells"},
        {"key": "size_bytes", "value": 1},
        {"key": "note", "value": "treated"},
    ]});
    fs::write(source.join("a.osi.json"), companion.to_string()).unwrap();
    // `total` names no sample, so it must not appear on any of them.
    let by_file = json!({"total": 7, "a.tif": {"area": 2.5}, "b": {"area": 3.5, "ok": true}});
    fs::write(source.join("metrics.json"), by_file.to_string()).unwrap();

    let sheet = pull(
        &source,
        "metrics",
        &tmp.path().join("vault"),
        &tmp.path().join("osi"),
    );
    let extra = |name: &str| {
        let metrics = item(&sheet, name)["metrics"].as_array().unwrap();
        assert_eq!(metrics[0]["key"], "size_bytes");
        assert_eq!(metrics[0]["value"], item(&sheet, name)["sizeBytes"]);
        metrics[1..].to_vec()
    };
    let area = |value: f64| json!({"key": "area", "label": "area", "value": value, "unit": ""});
    let cells = json!({"key": "cell_count", "label": "cell count", "value": 120, "unit": "cells"});
    let mut a = extra("a.tif");
    a.sort_by_key(|m| m["key"].to_string());
    assert_eq!(a, [area(2.5), cells]);
    assert_eq!(extra("b.tif"), [area(3.5)]);
    assert!(extra("c.tif").is_empty());
}
