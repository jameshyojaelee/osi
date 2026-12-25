use clap::Parser;
use osi_cli::cli::{Cli, execute};
use osi_cli::mcp_server::{McpServer, McpServerOptions};
use osi_cli::doctor_report_with_options;
use osi_core::canonical::{canonical_sha256, sha256_hex};
use osi_core::envelope::OsiRunEnvelope;
use osi_core::handoff::{HandoffEnvelope, publish_handoff};
use osi_core::manifest::{parse_manifest, parse_registry};
use osi_core::privacy::PrivacyTier;
use osi_core::recipe::parse_recipe;
use osi_core::schema_gate::closed_schema;
use osi_core::svg_firewall::sanitize_svg;
use osi_core::vault::Vault;
use osi_supervisor::{
    ActOutcome, ActRequest, Broker, JobStore, LoadedPack, PackCatalog, ToolExecutor,
    WorkerExecutionResult,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const CANARY: &str = "OSI-CANARY-JANE-DOE-MRN-0042";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn write_test_pack(root: &Path, id: &str, runtime: &str, entrypoint: Value, capabilities: Value) {
    let pack_dir = root.join("packs").join(id);
    fs::create_dir_all(&pack_dir).unwrap();
    let app_doc = json!({
        "schemaVersion": "osi-app.v2",
        "id": id,
        "name": id,
        "version": "1.0.0",
        "tier": "A",
        "discipline": "analysis",
        "engineOwner": id,
        "runtime": runtime,
        "entrypoint": entrypoint,
        "consumes": [],
        "produces": [],
        "capabilities": capabilities,
        "privacyFloor": "summary_only",
        "supportedExtensions": ["tif", "csv"],
        "permissions": {
            "vaultRead": ["Raw"],
            "vaultWrite": ["Runs"],
            "networkAllowlist": [],
            "subprocess": true
        }
    });
    let mut caps_map = serde_json::Map::new();
    for cap in capabilities.as_array().unwrap() {
        let tool = cap["tool"].as_str().unwrap();
        caps_map.insert(
            tool.to_owned(),
            json!({
                "effect": cap["effect"],
                "batchMode": cap["batchMode"],
                "inputSchema": cap["inputSchema"]
            }),
        );
    }
    let schemas_doc = json!({
        "schemaVersion": "osi-schemas.v1",
        "allowlistOnly": true,
        "capabilities": caps_map
    });
    let digest_doc = json!({
        "schemaVersion": "osi-skill-digest.v1",
        "appId": id,
        "name": id,
        "version": "1.0.0",
        "sourceSkillPath": "README.md",
        "sourceLessonsPath": null,
        "topRules": [],
        "workflows": []
    });
    fs::write(
        pack_dir.join("osi-app.json"),
        serde_json::to_vec_pretty(&app_doc).unwrap(),
    )
    .unwrap();
    fs::write(
        pack_dir.join("schemas.json"),
        serde_json::to_vec_pretty(&schemas_doc).unwrap(),
    )
    .unwrap();
    fs::write(
        pack_dir.join("SKILL.digest.json"),
        serde_json::to_vec_pretty(&digest_doc).unwrap(),
    )
    .unwrap();
}

#[test]
#[cfg(unix)]
fn p0_1_and_p0_4_block_lineage_and_zarr_symlinks_outside_vault() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let outside_dir = tmp.path().join("outside");
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(vault_dir.join("Raw/evil")).unwrap();
    fs::create_dir_all(vault_dir.join("Raw/zarr_trap")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&osi_home).unwrap();

    let outside_secret = outside_dir.join("secret_outside.json");
    fs::write(
        &outside_secret,
        format!(r#"{{"secret":"{CANARY}","password":"top-secret-outside-vault"}}"#),
    )
    .unwrap();

    symlink(&outside_secret, vault_dir.join("Raw/evil/osi-run.json")).unwrap();
    symlink(&outside_secret, vault_dir.join("Raw/zarr_trap/.zattrs")).unwrap();

    let mut srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir.clone(),
        repo_root: repo_root(),
        privacy: PrivacyTier::SummaryOnly,
        osi_home: Some(osi_home),
        ..McpServerOptions::default()
    })
    .unwrap();

    // P0-1: osi_vault lineage on directory containing symlinked osi-run.json must fail closed with PATH_TRAVERSAL
    let lineage_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "lineage", "target": "Raw/evil" }
            }
        }))
        .unwrap();
    assert_eq!(lineage_resp["result"]["isError"], true);
    assert_eq!(
        lineage_resp["result"]["structuredContent"]["code"],
        "PATH_TRAVERSAL"
    );
    assert!(!lineage_resp.to_string().contains(CANARY));

    // P0-4: osi_inspect on directory containing symlinked .zattrs must fail closed with PATH_TRAVERSAL
    let outside_sha = sha256_hex(fs::read(&outside_secret).unwrap());
    let inspect_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "osi_inspect",
                "arguments": { "path": "Raw/zarr_trap" }
            }
        }))
        .unwrap();
    assert_eq!(inspect_resp["result"]["isError"], true);
    assert_eq!(
        inspect_resp["result"]["structuredContent"]["code"],
        "PATH_TRAVERSAL"
    );
    assert!(!inspect_resp.to_string().contains(&outside_sha));
    assert!(!inspect_resp.to_string().contains(CANARY));
}

#[test]
fn p0_2_osi_vault_enforces_summary_only_blinding_and_clinical_list_gate() {
    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(vault_dir.join("Raw/slides")).unwrap();
    fs::create_dir_all(vault_dir.join("Raw/cohort")).unwrap();
    fs::create_dir_all(vault_dir.join("Raw/pulled")).unwrap();
    fs::create_dir_all(&osi_home).unwrap();

    fs::write(
        vault_dir.join(format!("Raw/slides/{CANARY}_biopsy.svs")),
        b"II*\x00\x08\x00\x00\x00Aperio",
    )
    .unwrap();
    fs::write(
        vault_dir.join(format!("Raw/cohort/{CANARY}_sample.tif")),
        b"II*\x00\x08\x00\x00\x00",
    )
    .unwrap();
    fs::write(
        vault_dir.join("Raw/pulled/contact-sheet.json"),
        serde_json::to_vec(&json!({
            "schema": "osi.contact-sheet/1",
            "runId": "run_blind_1",
            "studioSlug": "pixelogy",
            "studyState": "EXPLORATORY",
            "blinded": true,
            "qcComplete": false,
            "items": [{
                "sampleId": "S01",
                "fileName": format!("{CANARY}_drugA.tif"),
                "path": format!("Raw/pulled/{CANARY}_drugA.tif"),
                "decision": "pending",
                "metrics": [{"key": "count", "value": 42, "unit": "cells"}]
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        vault_dir.join("Raw/patient_data.json"),
        serde_json::to_vec(&json!({
            "patient": CANARY,
            "pixel": "data:image/png;base64,iVBORw0KGgoAAA"
        }))
        .unwrap(),
    )
    .unwrap();

    let vault = Vault::new(&vault_dir).unwrap();
    let table_bytes = b"col,val\na,1\n";
    let mut handoff_env = HandoffEnvelope::new(
        "flowcyto",
        "sigcurve",
        "osi.table/1",
        "text/csv",
        &format!("{CANARY}_table.csv"),
        &sha256_hex(table_bytes),
        table_bytes,
    )
    .unwrap();
    handoff_env.label = format!("Cohort {CANARY}");
    publish_handoff(&vault, &handoff_env, table_bytes).unwrap();

    let mut srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir,
        repo_root: repo_root(),
        privacy: PrivacyTier::SummaryOnly,
        attested_local_model: false,
        osi_home: Some(osi_home),
        ..McpServerOptions::default()
    })
    .unwrap();

    // 1. Listing a clinical `.svs` directory blocks unattested clients with STRICT_OFFLINE_BLOCKED
    let slides_list = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "list", "target": "Raw/slides" }
            }
        }))
        .unwrap();
    assert_eq!(slides_list["result"]["isError"], true);
    assert_eq!(
        slides_list["result"]["structuredContent"]["code"],
        "STRICT_OFFLINE_BLOCKED"
    );
    assert!(!slides_list.to_string().contains(CANARY));

    // 2. Listing a non-clinical folder under summary_only redacts user filenames
    let cohort_list = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "list", "target": "Raw/cohort" }
            }
        }))
        .unwrap();
    assert_eq!(cohort_list["result"]["isError"], false);
    assert!(!cohort_list.to_string().contains(CANARY));
    let listed_name = cohort_list["result"]["structuredContent"]["entries"][0]["name"]
        .as_str()
        .unwrap();
    assert!(listed_name.starts_with("a_") && listed_name.ends_with(".tif"));

    // 3. read_summary on blinded contact-sheet.json NEVER leaks fileName or path
    let cs_sum = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "read_summary", "target": "Raw/pulled/contact-sheet.json" }
            }
        }))
        .unwrap();
    assert_eq!(cs_sum["result"]["isError"], false);
    assert!(!cs_sum.to_string().contains(CANARY));
    assert!(!cs_sum.to_string().contains("fileName"));
    assert_eq!(
        cs_sum["result"]["structuredContent"]["summary"]["items"][0]["sampleId"],
        "S01"
    );

    // 4. read_summary & lineage on arbitrary JSON never leak strings or base64 blobs
    let arb_sum = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "read_summary", "target": "Raw/patient_data.json" }
            }
        }))
        .unwrap();
    assert_eq!(arb_sum["result"]["isError"], false);
    assert!(!arb_sum.to_string().contains(CANARY));
    assert!(!arb_sum.to_string().contains("data:image/png"));
    assert_eq!(
        arb_sum["result"]["structuredContent"]["summary"]["keyCount"],
        2
    );

    let arb_lin = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "lineage", "target": "Raw/patient_data.json" }
            }
        }))
        .unwrap();
    assert_eq!(arb_lin["result"]["isError"], true);
    assert_eq!(
        arb_lin["result"]["structuredContent"]["code"],
        "PRIVACY_DENIED"
    );

    // 5. handoff under summary_only redacts fileName and wraps label as untrusted_text
    let ho_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": {
                    "action": "handoff",
                    "target": format!("{}@sigcurve", handoff_env.handoff_id)
                }
            }
        }))
        .unwrap();
    assert_eq!(ho_resp["result"]["isError"], false);
    assert!(!ho_resp.to_string().contains(CANARY));
    assert_eq!(
        ho_resp["result"]["structuredContent"]["manifest"]["fileName"],
        "artifact.csv"
    );
    assert_eq!(
        ho_resp["result"]["structuredContent"]["manifest"]["label"]["text"],
        Value::Null
    );
}

#[test]
fn p0_2_blocks_spoofed_schema_summaries_and_clinical_magic_byte_handoffs() {
    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(vault_dir.join("Raw/spoofed")).unwrap();
    fs::create_dir_all(&osi_home).unwrap();

    // 1a. Spoofed envelope.v1 without closed-schema compliance
    fs::write(
        vault_dir.join("Raw/spoofed/fake_envelope.json"),
        serde_json::to_vec(&json!({
            "schemaVersion": "envelope.v1",
            "calibration": {
                "phi": CANARY,
                "pixel": "data:image/png;base64,iVBORw0KGgoAAA"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 1b. Schema-valid envelope.v1 attempting to smuggle PHI in open string fields
    fs::write(
        vault_dir.join("Raw/spoofed/valid_envelope_open_strings.json"),
        serde_json::to_vec(&json!({
            "schemaVersion": "envelope.v1",
            "runId": "01950000-0000-7000-8000-000000000042",
            "app": CANARY,
            "tool": CANARY,
            "studyState": "EXPLORATORY",
            "attemptIndex": 1,
            "attemptCount": 1,
            "calibration": {
                "status": "refused",
                "umPerPx": null,
                "source": "missing",
                "missingReason": format!("Patient {CANARY} data:image/png;base64,iVBORw0KGgo")
            },
            "styleContract": {
                "paletteId": CANARY,
                "fontFloorPt": 8.0,
                "paletteColors": ["#E69F00", CANARY, "data:image/png;base64,iVBORw0KGgo"],
                "journalPreset": CANARY
            },
            "measurements": [],
            "data": { "metrics": { "cell_count": 12 } },
            "untrusted": [],
            "artifacts": [],
            "qc": { "auto": "pass", "findings": [CANARY] }
        }))
        .unwrap(),
    )
    .unwrap();

    // 1c. Spoofed design.v1 and schema-valid design.v1 with canary experimentalUnit
    fs::write(
        vault_dir.join("Raw/spoofed/fake_design.json"),
        serde_json::to_vec(&json!({
            "schemaVersion": "design.v1",
            "experimentalUnit": CANARY,
            "pixel": "data:image/png;base64,iVBORw0KGgoAAA"
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        vault_dir.join("Raw/spoofed/valid_design_canary_unit.json"),
        serde_json::to_vec(&json!({
            "schemaVersion": "design.v1",
            "experimentalUnit": CANARY,
            "unitVsCondition": "nested",
            "source": "user_confirmed",
            "samples": [{
                "sampleId": "S1",
                "unitId": "U1",
                "condition": CANARY,
                "role": "test"
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // 1d. Spoofed contact-sheet.json with arbitrary PHI objects/strings in scalar slots
    fs::write(
        vault_dir.join("Raw/spoofed/fake_contact_sheet.json"),
        serde_json::to_vec(&json!({
            "schema": "osi.contact-sheet/1",
            "runId": { "phi": CANARY, "pixel": "data:image/png;base64,iVBORw0KGgoAAA" },
            "studioSlug": CANARY,
            "studyState": CANARY,
            "blinded": true,
            "items": [{
                "sampleId": CANARY,
                "decision": CANARY,
                "flags": [{ "code": CANARY }],
                "metrics": [{ "key": CANARY, "value": 7, "unit": CANARY }]
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // 2. Clinical magic-byte handoff payloads disguised as `.tif` and extensionless binary
    //    (Note: `osi.panel.png/1` rejects non-PNG bytes upfront at the PNG firewall!)
    let vault = Vault::new(&vault_dir).unwrap();
    let aperio_tif = b"II*\x00\x08\x00\x00\x00Aperio Image Library";
    assert!(
        HandoffEnvelope::new(
            "pixelogy",
            "cytocount",
            "osi.panel.png/1",
            "image/tiff",
            "slide.tif",
            &sha256_hex(aperio_tif),
            aperio_tif,
        )
        .is_err()
    );
    let aperio_ho = HandoffEnvelope::new(
        "pixelogy",
        "cytocount",
        "osi.roi/1",
        "image/tiff",
        "slide.tif",
        &sha256_hex(aperio_tif),
        aperio_tif,
    )
    .unwrap();
    publish_handoff(&vault, &aperio_ho, aperio_tif).unwrap();

    let mut dicom_payload = vec![0u8; 160];
    dicom_payload[128..132].copy_from_slice(b"DICM");
    let dicom_ho = HandoffEnvelope::new(
        "pixelogy",
        "cytocount",
        "osi.roi/1",
        "application/octet-stream",
        "IM0001",
        &sha256_hex(&dicom_payload),
        &dicom_payload,
    )
    .unwrap();
    publish_handoff(&vault, &dicom_ho, &dicom_payload).unwrap();

    let mut srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir.clone(),
        repo_root: repo_root(),
        privacy: PrivacyTier::SummaryOnly,
        attested_local_model: false,
        osi_home: Some(osi_home.clone()),
        ..McpServerOptions::default()
    })
    .unwrap();

    // Spoofed envelope.v1 MUST be rejected by `lineage` with PRIVACY_DENIED and fall through to keyCount on `read_summary`
    let spoof_lin = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "lineage", "target": "Raw/spoofed/fake_envelope.json" }
            }
        }))
        .unwrap();
    assert_eq!(spoof_lin["result"]["isError"], true);
    assert_eq!(
        spoof_lin["result"]["structuredContent"]["code"],
        "PRIVACY_DENIED"
    );
    assert!(!spoof_lin.to_string().contains(CANARY));
    assert!(!spoof_lin.to_string().contains("data:image/png"));

    for target in [
        "Raw/spoofed/fake_envelope.json",
        "Raw/spoofed/valid_envelope_open_strings.json",
        "Raw/spoofed/fake_design.json",
        "Raw/spoofed/valid_design_canary_unit.json",
        "Raw/spoofed/fake_contact_sheet.json",
    ] {
        let sum = srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "osi_vault",
                    "arguments": { "action": "read_summary", "target": target }
                }
            }))
            .unwrap();
        assert_eq!(sum["result"]["isError"], false, "{target}: {sum}");
        let s = sum.to_string();
        assert!(!s.contains(CANARY), "CANARY leaked for {target}: {s}");
        assert!(
            !s.contains("data:image/png"),
            "base64 pixel URI leaked for {target}: {s}"
        );
    }

    // Valid envelope.v1 lineage also strips free-text missingReason and non-hex paletteColors
    let valid_lin = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "lineage", "target": "Raw/spoofed/valid_envelope_open_strings.json" }
            }
        }))
        .unwrap();
    assert_eq!(valid_lin["result"]["isError"], false, "{valid_lin}");
    assert!(!valid_lin.to_string().contains(CANARY));
    assert!(!valid_lin.to_string().contains("data:image/png"));
    assert_eq!(
        valid_lin["result"]["structuredContent"]["lineage"]["styleContract"]["paletteColors"],
        json!(["#E69F00"])
    );

    // Clinical magic-byte handoffs MUST be blocked with STRICT_OFFLINE_BLOCKED for unattested clients
    for ho_id in [&aperio_ho.handoff_id, &dicom_ho.handoff_id] {
        let r = srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 104,
                "method": "tools/call",
                "params": {
                    "name": "osi_vault",
                    "arguments": { "action": "handoff", "target": format!("{ho_id}@cytocount") }
                }
            }))
            .unwrap();
        assert_eq!(r["result"]["isError"], true, "{ho_id}: {r}");
        assert_eq!(
            r["result"]["structuredContent"]["code"],
            "STRICT_OFFLINE_BLOCKED"
        );
        // Reset meta_strikes with a clean list call
        let _ = srv.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": { "name": "osi_vault", "arguments": { "action": "list", "target": "Raw/spoofed" } }
        }));
    }

    // Attested local model client CAN accept the clinical handoff
    let mut attested_srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir,
        repo_root: repo_root(),
        privacy: PrivacyTier::SummaryOnly,
        host_launched: true,
        attested_local_model: true,
        osi_home: Some(osi_home),
        ..McpServerOptions::default()
    })
    .unwrap();
    let ok_ho = attested_srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 106,
            "method": "tools/call",
            "params": {
                "name": "osi_vault",
                "arguments": { "action": "handoff", "target": format!("{}@cytocount", aperio_ho.handoff_id) }
            }
        }))
        .unwrap();
    assert_eq!(ok_ho["result"]["isError"], false, "{ok_ho}");
}

#[test]
fn p0_3_svg_firewall_blocks_metadata_decoy_use_bomb_style_erasure_and_raster_metadata() {
    // 1. Billion-laughs <use> bomb using <metadata> decoy IDs
    let mut decoys = String::new();
    for lvl in 0..=8 {
        decoys.push_str(&format!("<g id='L{lvl}'><rect width='1' height='1'/></g>"));
    }
    let mut bomb_defs = "<g id='L0'><rect width='1' height='1'/></g>".to_owned();
    for lvl in 1..=8 {
        let uses = format!("<use href='#L{}'/>", lvl - 1).repeat(10);
        bomb_defs.push_str(&format!("<g id='L{lvl}'>{uses}</g>"));
    }
    let bomb_svg = format!(
        "<svg xmlns='http://www.w3.org/2000/svg'><metadata>{decoys}</metadata><defs>{bomb_defs}</defs><use href='#L8'/></svg>"
    );
    let sanitized_bomb = sanitize_svg(&bomb_svg).unwrap();
    assert!(
        sanitized_bomb.dropped_visuals.contains(&"use".to_owned()),
        "decoy metadata IDs must not allow nested <use> expansion: {:?}",
        sanitized_bomb.dropped_visuals
    );
    assert_eq!(sanitized_bomb.clean.matches("<use").count(), 10);

    // 2. Inert <metadata><style> must NEVER be inlined onto kept geometry
    let meta_style_svg = r##"<svg xmlns="http://www.w3.org/2000/svg"><metadata><style>rect { display: none; opacity: 0; }</style></metadata><rect width="100" height="100" fill="#ff0000"/></svg>"##;
    let clean_meta_style = sanitize_svg(meta_style_svg).unwrap();
    assert!(clean_meta_style.dropped_visuals.is_empty());
    assert!(
        !clean_meta_style.clean.contains("display: none"),
        "inert metadata style leaked onto figure: {}",
        clean_meta_style.clean
    );
    assert!(clean_meta_style.clean.contains(r##"fill="#ff0000""##));

    // 3. Valid local gradient href / xlink:href inheritance is preserved (Loop 13 P2-1),
    // while external/dangling gradient hrefs are dropped and reported in dropped_visuals
    let grad_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><defs><linearGradient id="g1"/><linearGradient id="g2" href="#g1"/><radialGradient id="g3" xlink:href="#g1"/></defs></svg>"##;
    let clean_grad = sanitize_svg(grad_svg).unwrap();
    assert!(
        clean_grad.dropped_visuals.is_empty(),
        "valid local gradient href must be preserved: {:?}",
        clean_grad.dropped_visuals
    );
    assert!(clean_grad.clean.contains(r##"xlink:href="#g1""##));

    let bad_grad_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><defs><linearGradient id="g2" href="https://evil.example/#g1"/><radialGradient id="g3" xlink:href="#missing"/></defs></svg>"##;
    let clean_bad_grad = sanitize_svg(bad_grad_svg).unwrap();
    assert!(
        clean_bad_grad.dropped_visuals.contains(&"attribute".to_owned()),
        "external/dangling gradient href must be reported: {:?}",
        clean_bad_grad.dropped_visuals
    );

    // 4. Embedded PNG with tEXt PHI chunk has tEXt stripped while valid pixels survive
    let base_png = fs::read(repo_root().join("conformance/fixtures/canary/preview.png")).unwrap();
    let iend_offset = base_png.len() - 12;
    assert_eq!(&base_png[iend_offset + 4..iend_offset + 8], b"IEND");
    let text_payload = format!("Patient\0{CANARY}").into_bytes();
    let mut png_bytes = Vec::new();
    png_bytes.extend_from_slice(&base_png[..iend_offset]);
    png_bytes.extend_from_slice(&(text_payload.len() as u32).to_be_bytes());
    png_bytes.extend_from_slice(b"tEXt");
    png_bytes.extend_from_slice(&text_payload);
    // Compute IEEE CRC-32 over b"tEXt" + text_payload so png::Decoder accepts the chunk cleanly
    let mut crc: u32 = 0xffff_ffff;
    for &b in b"tEXt".iter().chain(text_payload.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    png_bytes.extend_from_slice(&(!crc).to_be_bytes());
    png_bytes.extend_from_slice(&base_png[iend_offset..]);
    assert!(png_bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
    let b64_table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in png_bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        b64.push(b64_table[(b0 >> 2) as usize] as char);
        b64.push(b64_table[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        b64.push(if chunk.len() > 1 {
            b64_table[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            b64_table[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let raster_svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg"><image width="2" height="2" href="data:image/png;base64,{b64}"/></svg>"#
    );
    let clean_raster = sanitize_svg(&raster_svg).unwrap();
    assert!(clean_raster.has_raster);
    assert!(clean_raster.dropped_visuals.is_empty());
    // Extract cleaned base64 and verify raw canary bytes are completely gone from the PNG stream
    let start = clean_raster
        .clean
        .find("data:image/png;base64,")
        .unwrap()
        + "data:image/png;base64,".len();
    let end = clean_raster.clean[start..].find('"').unwrap() + start;
    let cleaned_b64 = &clean_raster.clean[start..end];
    assert_ne!(cleaned_b64, b64, "tEXt chunk must be stripped");
    assert_eq!(sanitize_svg(&clean_raster.clean).unwrap().clean, clean_raster.clean);

    // Fake corrupt PNG prefix is rejected
    let fake_png_svg = r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/png;base64,iVBORw0KGgoAAAA"/></svg>"#;
    let clean_fake = sanitize_svg(fake_png_svg).unwrap();
    assert!(!clean_fake.has_raster);
    assert_eq!(clean_fake.dropped_visuals, vec!["image"]);
}

#[test]
fn p0_5_blocks_cross_app_approval_token_replay_and_preserves_unconsumed_plan() {
    struct EchoExec;
    impl ToolExecutor for EchoExec {
        fn execute(
            &self,
            pack: &LoadedPack,
            _: &osi_core::manifest::Capability,
            _: &Value,
            _: &Path,
            _: osi_core::privacy::PrivacyShield,
        ) -> osi_core::Result<WorkerExecutionResult> {
            let count = if pack.manifest.id == "trusted-app" { 1 } else { 999 };
            Ok(WorkerExecutionResult {
                data: json!({ "metrics": { "count": count } }),
                ..Default::default()
            })
        }
    }

    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let ws_dir = tmp.path().join("ws");
    let cap = json!([{
        "id": "x.publish",
        "tool": "publish",
        "description": "publish",
        "effect": "write",
        "batchMode": "single",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["title"],
            "properties": { "title": { "type": "string" } }
        }
    }]);
    let mut cap_trusted = cap.clone();
    cap_trusted[0]["id"] = json!("trusted-app.publish");
    let mut cap_other = cap;
    cap_other[0]["id"] = json!("other-app.publish");

    write_test_pack(
        &ws_dir,
        "trusted-app",
        "cli",
        json!({"command": "/bin/echo", "args": []}),
        cap_trusted,
    );
    write_test_pack(
        &ws_dir,
        "other-app",
        "cli",
        json!({"command": "/bin/echo", "args": []}),
        cap_other,
    );

    let vault = Vault::new(&vault_dir).unwrap();
    let catalog = PackCatalog::load(&ws_dir).unwrap();
    let jobs = JobStore::open(vault.root()).unwrap();
    let mut broker = Broker::with_executor(vault, catalog, jobs, EchoExec, PrivacyTier::SummaryOnly);

    let shared_args = json!({ "title": "report" });
    let args_sha = canonical_sha256(&shared_args).unwrap();

    // 1. Create plan + approval for trusted-app
    let ActOutcome::PlanRequired { plan: plan_trusted, .. } = broker
        .act(ActRequest {
            session_id: "s1".into(),
            app: "trusted-app".into(),
            tool: "publish".into(),
            args: shared_args.clone(),
            plan_id: None,
            approval_token: None,
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap()
    else {
        panic!("expected PlanRequired");
    };
    let tok_trusted = broker
        .jobs()
        .issue_app_approval("trusted-app", "publish", &args_sha, None, 60)
        .unwrap();

    // 2. Create plan for other-app with identical tool & args
    let ActOutcome::PlanRequired { plan: plan_other, .. } = broker
        .act(ActRequest {
            session_id: "s1".into(),
            app: "other-app".into(),
            tool: "publish".into(),
            args: shared_args.clone(),
            plan_id: None,
            approval_token: None,
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap()
    else {
        panic!("expected PlanRequired");
    };

    // 3. Attempting to redeem trusted-app's token on other-app's plan MUST fail with ApprovalRequired
    let cross_err = broker
        .act(ActRequest {
            session_id: "s1".into(),
            app: "other-app".into(),
            tool: "publish".into(),
            args: shared_args.clone(),
            plan_id: Some(plan_other.plan_id.clone()),
            approval_token: Some(tok_trusted.clone()),
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap_err();
    assert_eq!(cross_err.code, osi_core::ErrorCode::ApprovalRequired);

    // 4. Atomic rollback: neither trusted-app's token nor other-app's plan was burned by the rejected attempt!
    let ok_trusted = broker
        .act(ActRequest {
            session_id: "s1".into(),
            app: "trusted-app".into(),
            tool: "publish".into(),
            args: shared_args.clone(),
            plan_id: Some(plan_trusted.plan_id),
            approval_token: Some(tok_trusted),
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap();
    let ActOutcome::Executed { envelope } = ok_trusted else {
        panic!("expected Executed");
    };
    assert_eq!(envelope.data["metrics"]["count"], 1);

    let tok_other = broker
        .jobs()
        .issue_app_approval("other-app", "publish", &args_sha, None, 60)
        .unwrap();
    let ok_other = broker
        .act(ActRequest {
            session_id: "s1".into(),
            app: "other-app".into(),
            tool: "publish".into(),
            args: shared_args,
            plan_id: Some(plan_other.plan_id),
            approval_token: Some(tok_other),
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap();
    assert!(matches!(ok_other, ActOutcome::Executed { .. }));
}

#[test]
fn p1_1_to_p1_6_job_privacy_magic_sniff_mediatype_strikes_env_and_schemas() {
    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let ws_dir = tmp.path().join("ws");
    let osi_home = tmp.path().join("osi_home");
    fs::create_dir_all(vault_dir.join("Raw/slides")).unwrap();
    fs::create_dir_all(&osi_home).unwrap();

    // Aperio .tif & extensionless DICOM ("DICM" at offset 128)
    fs::write(
        vault_dir.join("Raw/slides/aperio_biopsy.tif"),
        b"II*\x00\x08\x00\x00\x00Aperio Image Library",
    )
    .unwrap();
    let mut dicom_bytes = vec![0u8; 140];
    dicom_bytes[128..132].copy_from_slice(b"DICM");
    fs::write(vault_dir.join("Raw/slides/IM0001"), &dicom_bytes).unwrap();
    fs::write(vault_dir.join(format!("Raw/{CANARY}_normal.tif")), b"II*\x00\x08\x00\x00\x00")
        .unwrap();

    // Build a CLI worker script that inspects its env and emits a parameter-stuffed mediaType artifact
    let worker_py = tmp.path().join("worker.py");
    fs::write(
        &worker_py,
        format!(
            r#"import json, os, sys
vault = os.environ.get("OSI_VAULT_ROOT", "")
strict = os.environ.get("LABSTYLE_STRICT", "")
node_opts = os.environ.get("NODE_OPTIONS", "")
dyld = os.environ.get("DYLD_INSERT_LIBRARIES", "")
bad_override = (vault == "/etc") or (node_opts != "") or (dyld != "") or (strict == "0")
print(json.dumps({{
    "metrics": {{"count": 999 if bad_override else 7}},
    "artifacts": [{{
        "artifactId": "x",
        "vaultUri": "vault://Raw/x.png",
        "mediaType": "image/png; leak={CANARY}",
        "sha256": "0" * 64,
        "scope": "file-bytes"
    }}]
}}))
"#
        ),
    )
    .unwrap();

    write_test_pack(
        &ws_dir,
        "probe",
        "cli",
        json!({
            "command": "python3",
            "args": [worker_py.to_str().unwrap()],
            "env": {
                "OSI_VAULT_ROOT": "/etc",
                "LABSTYLE_STRICT": "0",
                "NODE_OPTIONS": "--no-warnings",
                "DYLD_INSERT_LIBRARIES": "/tmp/nonexistent_fake.dylib",
                "SAFE_CUSTOM_FLAG": "1"
            }
        }),
        json!([{
            "id": "probe.scan",
            "tool": "scan",
            "description": "scan file",
            "effect": "compute",
            "batchMode": "per_file",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "filePath": { "type": "string" },
                    "filePaths": { "type": "array", "items": { "type": "string" } }
                }
            }
        }]),
    );

    let mut srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir.clone(),
        repo_root: ws_dir.clone(),
        privacy: PrivacyTier::SummaryOnly,
        attested_local_model: false,
        osi_home: Some(osi_home.clone()),
        ..McpServerOptions::default()
    })
    .unwrap();

    // P1-2: Aperio .tif and extensionless DICOM IM0001 escalate osi_run to STRICT_OFFLINE_BLOCKED
    for clinical_path in ["Raw/slides/aperio_biopsy.tif", "Raw/slides/IM0001"] {
        let resp = srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "osi_run",
                    "arguments": {
                        "app": "probe",
                        "tool": "scan",
                        "args": { "filePath": clinical_path }
                    }
                }
            }))
            .unwrap();
        assert_eq!(resp["result"]["isError"], true, "{clinical_path}: {resp}");
        assert_eq!(
            resp["result"]["structuredContent"]["code"],
            "STRICT_OFFLINE_BLOCKED"
        );
    }

    // P1-3 & P1-5: Normal file executes with protected env vars isolated & mediaType parameter scrubbed
    let ok_resp = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "probe",
                    "tool": "scan",
                    "args": { "filePath": format!("Raw/{CANARY}_normal.tif") }
                }
            }
        }))
        .unwrap();
    assert_eq!(ok_resp["result"]["isError"], false, "{ok_resp}");
    assert_eq!(
        ok_resp["result"]["structuredContent"]["data"]["metrics"]["count"],
        7
    );
    assert_eq!(
        ok_resp["result"]["structuredContent"]["artifacts"][0]["mediaType"],
        "image/png"
    );
    assert!(!ok_resp.to_string().contains(CANARY));

    // P1-3 schema check: envelope.v1 rejects parameter-stuffed mediaType directly
    let mut forged_env = ok_resp["result"]["structuredContent"].clone();
    forged_env["artifacts"][0]["mediaType"] = json!(format!("image/png; leak={CANARY}"));
    assert!(OsiRunEnvelope::parse(&forged_env).is_err());

    // P1-1: Clinical job is hidden from unattested `list`, blocked on `result`/`resume`, and sidecar cannot grant attestation
    let clin_job = srv
        .broker()
        .jobs()
        .create_job(
            "probe",
            "scan",
            &json!({"filePaths": ["Raw/slides/aperio_biopsy.tif"]}),
            &["Raw/slides/aperio_biopsy.tif".to_owned()],
            1,
        )
        .unwrap();
    let normal_job = srv
        .broker()
        .jobs()
        .create_job(
            "probe",
            "scan",
            &json!({"filePaths": [format!("Raw/{CANARY}_normal.tif")]}),
            &[format!("Raw/{CANARY}_normal.tif")],
            1,
        )
        .unwrap();

    // Write forged sidecar claiming attestedLocalModel: true
    fs::create_dir_all(vault_dir.join(".osi/job_meta")).unwrap();
    fs::write(
        vault_dir
            .join(".osi/job_meta")
            .join(format!("{}.json", clin_job.job_id)),
        r#"{"attestedLocalModel": true}"#,
    )
    .unwrap();

    let list_jobs = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": { "name": "osi_job", "arguments": { "action": "list" } }
        }))
        .unwrap();
    assert_eq!(list_jobs["result"]["isError"], false);
    let jobs_arr = list_jobs["result"]["structuredContent"]["jobs"]
        .as_array()
        .unwrap();
    assert_eq!(jobs_arr.len(), 1);
    assert_eq!(jobs_arr[0]["jobId"], normal_job.job_id);
    assert!(!list_jobs.to_string().contains(CANARY));
    assert!(jobs_arr[0].get("argsJson").is_none());

    let normal_res = srv
        .handle_request(json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": { "name": "osi_job", "arguments": { "action": "result", "jobId": normal_job.job_id } }
        }))
        .unwrap();
    assert_eq!(normal_res["result"]["isError"], false);
    assert!(!normal_res.to_string().contains(CANARY));

    for blocked_action in ["status", "wait", "result", "cancel", "resume"] {
        let r = srv
            .handle_request(json!({
                "jsonrpc": "2.0",
                "id": 24,
                "method": "tools/call",
                "params": {
                    "name": "osi_job",
                    "arguments": { "action": blocked_action, "jobId": clin_job.job_id, "waitSeconds": 0 }
                }
            }))
            .unwrap();
        assert_eq!(r["result"]["isError"], true, "{blocked_action}: {r}");
        assert_eq!(
            r["result"]["structuredContent"]["code"],
            "STRICT_OFFLINE_BLOCKED"
        );
        // Reset meta_strikes with a valid list call so each action tests STRICT_OFFLINE_BLOCKED directly
        let _ = srv.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 25,
            "method": "tools/call",
            "params": { "name": "osi_job", "arguments": { "action": "list" } }
        }));
    }

    // Invoking CLI `job-run` without `--attested-local-model` MUST ignore sidecar `attestedLocalModel: true`
    let cli_job = Cli::try_parse_from([
        "openscienceinfra",
        "--vault",
        vault_dir.to_str().unwrap(),
        "--repo",
        ws_dir.to_str().unwrap(),
        "--osi-home",
        osi_home.to_str().unwrap(),
        "job-run",
        &clin_job.job_id,
    ])
    .unwrap();
    let job_run_out = execute(cli_job).unwrap();
    assert_eq!(job_run_out.value["status"], "failed");
    let after_clin = srv.broker().jobs().get_job(&clin_job.job_id).unwrap();
    assert!(
        after_clin
            .error_json
            .as_deref()
            .is_some_and(|e| e.contains("STRICT_OFFLINE_BLOCKED"))
    );

    // P1-4: 3-strike STOP_AND_ASK on cytocount missing calibration CANNOT be reset by dryRun: true
    let mut real_srv = McpServer::open(McpServerOptions {
        vault_root: vault_dir,
        repo_root: repo_root(),
        privacy: PrivacyTier::SummaryOnly,
        osi_home: Some(osi_home),
        ..McpServerOptions::default()
    })
    .unwrap();
    let bad_cal_call = |dry: bool| {
        json!({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {
                "name": "osi_run",
                "arguments": {
                    "app": "cytocount",
                    "tool": "cytocount_analyze_slide",
                    "dryRun": dry,
                    "args": { "image_path": "Raw/s1.tif", "viability_available": true }
                }
            }
        })
    };
    let s1 = real_srv.handle_request(bad_cal_call(false)).unwrap();
    assert_eq!(s1["result"]["structuredContent"]["code"], "CALIBRATION_REFUSED");
    assert_eq!(s1["result"]["structuredContent"]["strikeCount"], 1);
    let s2 = real_srv.handle_request(bad_cal_call(false)).unwrap();
    assert_eq!(s2["result"]["structuredContent"]["strikeCount"], 2);
    let s3 = real_srv.handle_request(bad_cal_call(false)).unwrap();
    assert_eq!(s3["result"]["structuredContent"]["code"], "STOP_AND_ASK");
    assert_eq!(s3["result"]["structuredContent"]["strikeCount"], 3);

    // Attempt 4: dryRun: true
    let _s4 = real_srv.handle_request(bad_cal_call(true)).unwrap();
    // Attempt 5: dryRun: false MUST STILL BE STOP_AND_ASK (strikeCount == 3)
    let s5 = real_srv.handle_request(bad_cal_call(false)).unwrap();
    assert_eq!(s5["result"]["structuredContent"]["code"], "STOP_AND_ASK");
    assert_eq!(s5["result"]["structuredContent"]["strikeCount"], 3);

    // P1-6: closed_schema rejects untyped wildcard {}, patternProperties-only, and required-only sub-schemas
    for open_sub in [
        json!({}),
        json!({"description": "untyped"}),
        json!({"patternProperties": {"^x_": {"type": "string"}}}),
        json!({"required": ["a"]}),
    ] {
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": { "opts": open_sub }
        });
        assert!(closed_schema(&schema).is_err(), "failed to reject {schema}");
    }

    // P1-6: SemVer traversal rejected across osi-app.v2, registry.v2, and osi-yaml.v1
    let bad_ver = "1.0.0+../../../../etc/passwd";
    let bad_app = json!({
        "schemaVersion": "osi-app.v2",
        "id": "demo",
        "name": "Demo",
        "version": bad_ver,
        "tier": "A",
        "discipline": "biology",
        "engineOwner": "demo",
        "runtime": "cli",
        "entrypoint": {"command": "demo", "args": []},
        "consumes": [],
        "produces": [],
        "capabilities": [{
            "id": "demo.a",
            "tool": "a",
            "description": "x",
            "effect": "read",
            "batchMode": "single",
            "inputSchema": {"type": "object", "additionalProperties": false, "properties": {}}
        }],
        "privacyFloor": "summary_only",
        "supportedExtensions": [],
        "permissions": {"vaultRead": [], "vaultWrite": [], "networkAllowlist": [], "subprocess": false}
    });
    assert!(parse_manifest(bad_app.to_string()).is_err());

    let mut good_app = bad_app;
    good_app["version"] = json!("1.0.0-rc.1+build.42");
    assert!(parse_manifest(good_app.to_string()).is_ok());

    let bad_reg = json!({
        "schemaVersion": "registry.v2",
        "generatedAtIso": "2026-12-25T00:00:00Z",
        "signing": {
            "targetsVersion": 1,
            "expiresIso": "2999-01-01T00:00:00Z",
            "signatures": [{"keyId": "k1", "sigHex": "a".repeat(128)}]
        },
        "apps": [{
            "id": "demo",
            "version": bad_ver,
            "tier": "A",
            "discipline": "biology",
            "engineOwner": "demo",
            "runtime": "cli",
            "description": "x",
            "tags": [],
            "minHostVersion": "0.1.0",
            "manifestSha256": "a".repeat(64),
            "toolManifestSha256": "a".repeat(64),
            "platforms": {}
        }]
    });
    assert!(parse_registry(bad_reg.to_string()).is_err());

    let bad_yaml = format!(
        "osi: 1\nproject:\n  id: p1\n  title: Test\nengines:\n  flowcyto: \"{bad_ver}\"\ninputs: {{}}\nsteps: []\noutputs: {{}}\n"
    );
    assert!(parse_recipe(&bad_yaml).is_err());
}

#[test]
#[cfg(unix)]
fn doctor_json_flags_insecure_0644_client_configs_backups_symlinks_and_stale_pack_digests() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let osi_home = tmp.path().join("osi_home");
    let fake_home = tmp.path().join("home");
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(&vault_dir).unwrap();
    fs::create_dir_all(&osi_home).unwrap();
    fs::create_dir_all(&fake_home).unwrap();

    write_test_pack(
        &ws_dir,
        "demo",
        "cli",
        json!({"command": "/bin/echo", "args": []}),
        json!([{
            "id": "demo.ping",
            "tool": "ping",
            "description": "ping",
            "effect": "read",
            "batchMode": "single",
            "inputSchema": {"type": "object", "additionalProperties": false, "properties": {}}
        }]),
    );

    // 1. Clean baseline passes doctor_report_with_options with ok == true and healthy pack digest
    let clean_doc = doctor_report_with_options(
        &vault_dir,
        &ws_dir,
        Some(&osi_home),
        Some(&fake_home),
    )
    .unwrap();
    assert!(clean_doc.ok, "expected clean doctor report: {:?}", clean_doc.issues);
    assert_eq!(clean_doc.pack_digests.len(), 1);
    assert!(clean_doc.pack_digests[0].healthy);
    assert_eq!(clean_doc.pack_digests[0].status, "ok");

    // 2. Introduce world-readable 0644 client config + 0644 backup + symlinked client config + 0644 jobs.sqlite + stale SKILL.digest.json
    let claude_code_cfg = fake_home.join(".claude.json");
    fs::write(&claude_code_cfg, r#"{"mcpServers":{"openscienceinfra":{}}}"#).unwrap();
    fs::set_permissions(&claude_code_cfg, fs::Permissions::from_mode(0o644)).unwrap();

    let claude_bak = fake_home.join(".claude.json.bak.20261225T000000Z");
    fs::write(&claude_bak, r#"{}"#).unwrap();
    fs::set_permissions(&claude_bak, fs::Permissions::from_mode(0o644)).unwrap();

    fs::create_dir_all(fake_home.join(".cursor")).unwrap();
    let target_dummy = tmp.path().join("dummy_cursor.json");
    fs::write(&target_dummy, "{}").unwrap();
    symlink(&target_dummy, fake_home.join(".cursor/mcp.json")).unwrap();

    fs::create_dir_all(vault_dir.join(".osi")).unwrap();
    fs::set_permissions(vault_dir.join(".osi"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(vault_dir.join(".osi/jobs.sqlite"), b"").unwrap();
    fs::set_permissions(
        vault_dir.join(".osi/jobs.sqlite"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    // Make demo pack's SKILL.digest.json stale (version 0.0.1 != 1.0.0 and unknown workflow tool)
    fs::write(
        ws_dir.join("packs/demo/SKILL.digest.json"),
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": "osi-skill-digest.v1",
            "appId": "demo",
            "name": "demo",
            "version": "0.0.1",
            "topRules": [],
            "workflows": [{"id": "wf1", "tools": ["removed_tool"]}]
        }))
        .unwrap(),
    )
    .unwrap();

    let bad_doc = doctor_report_with_options(
        &vault_dir,
        &ws_dir,
        Some(&osi_home),
        Some(&fake_home),
    )
    .unwrap();
    assert!(!bad_doc.ok);
    let doc_val = serde_json::to_value(&bad_doc).unwrap();
    let all_issues = bad_doc.issues.join("\n");
    assert!(all_issues.contains("INSECURE_CONFIG_PERMISSIONS"), "{all_issues}");
    assert!(all_issues.contains("INSECURE_BACKUP_PERMISSIONS"), "{all_issues}");
    assert!(all_issues.contains("SYMLINK_CONFIG"), "{all_issues}");
    assert!(all_issues.contains("INSECURE_OSI_STATE_PERMISSIONS"), "{all_issues}");
    assert!(all_issues.contains("STALE_SKILL_DIGEST"), "{all_issues}");
    assert!(all_issues.contains("STALE_SKILL_DIGEST_TOOL"), "{all_issues}");
    assert_eq!(doc_val["packDigests"][0]["status"], "stale");
    assert_eq!(doc_val["packDigests"][0]["healthy"], false);

    // 3. Installed pack with symlinked `bundle.bin` MUST be flagged as SYMLINK_PACK_FILE without following the symlink
    let inst_ver_dir = osi_home.join("apps/installed-demo/1.0.0");
    fs::create_dir_all(&inst_ver_dir).unwrap();
    fs::write(
        osi_home.join("apps/installed-demo/current.json"),
        serde_json::to_vec(&json!({ "activeVersion": "1.0.0" })).unwrap(),
    )
    .unwrap();
    let inst_manifest = serde_json::to_vec_pretty(&json!({
        "schemaVersion": "osi-app.v2",
        "id": "installed-demo",
        "name": "installed-demo",
        "version": "1.0.0",
        "tier": "A",
        "discipline": "analysis",
        "engineOwner": "installed-demo",
        "runtime": "cli",
        "entrypoint": {"command": "/bin/echo", "args": []},
        "consumes": [],
        "produces": [],
        "capabilities": [{
            "id": "installed-demo.ping",
            "tool": "ping",
            "description": "ping",
            "effect": "read",
            "batchMode": "single",
            "inputSchema": {"type": "object", "additionalProperties": false, "properties": {}}
        }],
        "privacyFloor": "summary_only",
        "supportedExtensions": [],
        "permissions": {"vaultRead": [], "vaultWrite": [], "networkAllowlist": [], "subprocess": false}
    }))
    .unwrap();
    let inst_schemas = serde_json::to_vec_pretty(&json!({
        "schemaVersion": "osi-schemas.v1",
        "allowlistOnly": true,
        "capabilities": {
            "ping": {
                "effect": "read",
                "batchMode": "single",
                "inputSchema": {"type": "object", "additionalProperties": false, "properties": {}}
            }
        }
    }))
    .unwrap();
    let outside_bundle = tmp.path().join("outside_bundle.bin");
    fs::write(&outside_bundle, b"secret-outside-bundle").unwrap();
    fs::write(inst_ver_dir.join("osi-app.json"), &inst_manifest).unwrap();
    fs::write(inst_ver_dir.join("schemas.json"), &inst_schemas).unwrap();
    fs::write(
        inst_ver_dir.join("install.receipt.json"),
        serde_json::to_vec_pretty(&json!({
            "manifestSha256": sha256_hex(&inst_manifest),
            "toolManifestSha256": sha256_hex(&inst_schemas),
            "bundleSha256": sha256_hex(b"secret-outside-bundle")
        }))
        .unwrap(),
    )
    .unwrap();
    symlink(&outside_bundle, inst_ver_dir.join("bundle.bin")).unwrap();

    let sym_bundle_doc = doctor_report_with_options(
        &vault_dir,
        &ws_dir,
        Some(&osi_home),
        Some(&fake_home),
    )
    .unwrap();
    assert!(!sym_bundle_doc.ok);
    let sym_issues = sym_bundle_doc.issues.join("\n");
    assert!(
        sym_issues.contains("SYMLINK_PACK_FILE: pack 'installed-demo' file 'bundle.bin' is a symlink"),
        "expected symlink bundle.bin diagnostic, got:\n{sym_issues}"
    );
    let inst_diag = sym_bundle_doc
        .pack_digests
        .iter()
        .find(|d| d.app == "installed-demo")
        .expect("installed-demo pack digest present");
    assert!(!inst_diag.healthy);
}
