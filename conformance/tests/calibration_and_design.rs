//! A missing scale stays missing, and repeated measurements never become extra animals.
use osi_conformance::{Host, Mcp, Sandbox, read_json, repo_root, write_json};
use osi_core::ErrorCode;
use osi_core::design::validate_design;
use osi_core::envelope::OsiRunEnvelope;
use serde_json::{Value, json};
use std::fs;

const BIN: &str = env!("CARGO_BIN_EXE_osi-conformance-cli");

/// PNG header with no pHYs chunk, so the file itself carries no scale.
const PNG: &[u8] =
    b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x10\x08\x02\0\0\0\x90\x91\x68\x36";

fn slide(mcp: &mut Mcp, scale: Value) -> Result<Value, Value> {
    let mut args = json!({"image_path": "CellCounts/slide.png", "viability_available": true});
    for (key, value) in scale.as_object().unwrap() {
        args[key] = value.clone();
    }
    mcp.run("cytocount", "cytocount_analyze_slide", args)
}

#[test]
fn missing_calibration_is_null_and_refused_never_one() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    sandbox.put("CellCounts/slide.png", PNG);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);

    let error = slide(&mut mcp, json!({})).unwrap_err();
    assert_eq!(error["code"], "CALIBRATION_REFUSED");
    assert_eq!(error["executed"], false);

    // The pooled tool reports counts without a scale. Its envelope must say so.
    let args = json!({"control_sha256s": ["a", "b"]});
    let host_env = mcp
        .call(
            "osi_run",
            json!({
                "app": "cytocount", "tool": "cytocount_calibrate_control_and_spillover",
                "args": args, "dryRun": true
            }),
        )
        .unwrap();
    assert_eq!(host_env["calibration"]["status"], "refused");
    assert_eq!(host_env["calibration"]["source"], "missing");
    assert_eq!(host_env["calibration"]["umPerPx"], Value::Null);

    // The contract itself has no room for an invented or contradictory scale.
    OsiRunEnvelope::parse(&host_env).unwrap();
    for (pointer, value) in [
        ("/calibration/umPerPx", json!(1.0)),
        ("/calibration/status", json!("measured")),
    ] {
        let mut forged = host_env.clone();
        *forged.pointer_mut(pointer).unwrap() = value;
        assert!(OsiRunEnvelope::parse(&forged).is_err(), "{pointer}");
    }

    // Zero, negative and contradictory scales are refused too.
    for scale in [
        json!({"um_per_px": 0}),
        json!({"px_per_um": -2}),
        json!({"um_per_px": 1.0, "px_per_um": 1.1481}),
    ] {
        let error = slide(&mut mcp, scale.clone()).unwrap_err();
        assert_eq!(error["executed"], false, "{scale}");
    }
}

#[test]
fn cytocount_px_per_um_is_inverted_once_at_the_adapter() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    sandbox.put("CellCounts/slide.png", PNG);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);

    // 1 / 1.1481 worked out by hand. SPEC section 1.2 prints 0.8710025, which is an arithmetic slip.
    let expected = 0.871_004_267_920_912_9;
    let result = slide(&mut mcp, json!({"px_per_um": 1.1481})).unwrap();
    let calibration = &result["calibration"];
    assert_eq!(calibration["status"], "measured");
    let scale = calibration["umPerPx"].as_f64().unwrap();
    assert!((scale - expected).abs() < 1e-12, "{scale}");

    // The same physical scale in either unit gives the same concentration, so the adapter
    // neither skipped the conversion nor applied it twice.
    let direct = slide(&mut mcp, json!({"um_per_px": expected})).unwrap();
    assert_eq!(
        direct["data"]["metrics"]["total_cells_per_ml"],
        result["data"]["metrics"]["total_cells_per_ml"]
    );
    assert!(direct["data"]["metrics"]["total_cells_per_ml"].as_f64() > Some(0.0));
}

// ---- Design -----------------------------------------------------------------------------------

fn design(kind: &str, unit: &str, samples: Vec<Value>) -> Value {
    json!({
        "schemaVersion": "design.v1", "experimentalUnit": unit, "unitVsCondition": kind,
        "source": "user_confirmed", "samples": samples
    })
}

/// 30 fields of view from three mice per arm. The first field of each mouse is the primary sample.
fn thirty_fields(unit_of: impl Fn(usize, usize) -> String) -> Vec<Value> {
    let mut rows = Vec::new();
    for arm in ["control", "treated"] {
        for mouse in 0..3 {
            for field in 0..5 {
                let id = |field| format!("{arm}_m{mouse}_f{field}");
                let mut row = json!({
                    "sampleId": id(field), "unitId": format!("{arm}_{}", unit_of(mouse, field)),
                    "condition": arm, "role": if arm == "control" { "control_baseline" } else { "test" }
                });
                if field > 0 {
                    row["technicalRepOf"] = json!(id(0));
                }
                rows.push(row);
            }
        }
    }
    assert_eq!(rows.len(), 30);
    rows
}

#[test]
fn thirty_fields_from_three_mice_count_as_three() {
    let honest = design(
        "nested",
        "mouse",
        thirty_fields(|mouse, _| format!("m{mouse}")),
    );
    let parsed = validate_design(&honest, true).unwrap();
    for arm in ["control", "treated"] {
        assert_eq!(parsed.biological_n(Some(arm)).unwrap(), 3);
    }
    assert_eq!(parsed.biological_n(None).unwrap(), 6);

    // Leaving out the replicate links does not help: rows of one mouse still count once.
    let mut unlinked = honest.clone();
    for row in unlinked["samples"].as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("technicalRepOf");
    }
    let parsed = validate_design(&unlinked, true).unwrap();
    assert_eq!(parsed.biological_n(Some("treated")).unwrap(), 3);
}

#[test]
fn inference_is_refused_for_pseudoreplicated_or_unconfirmed_designs() {
    let sandbox = Sandbox::new();
    // The gates run before the studio starts, so the shipped pack is safe to use as it is.
    let host = Host::new().real("sigcurve");
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut test = |design: Option<&Value>| {
        let mut call = json!({
            "app": "sigcurve", "tool": "run_hypothesis_test", "dryRun": true,
            "args": {"kind": "two_sample_test", "method": "welch_t"}
        });
        if let Some(design) = design {
            write_json(sandbox.vault().join("Stats/design.json"), design);
            call["designRef"] = json!("Stats/design.json");
        }
        mcp.call("osi_run", call)
            .map_err(|e| e["code"].as_str().unwrap().to_owned())
    };
    let mice = |mouse: usize, _| format!("m{mouse}");

    assert_eq!(test(None).unwrap_err(), "DESIGN_UNCONFIRMED");
    let mut guessed = design("nested", "mouse", thirty_fields(mice));
    guessed["source"] = json!("inferred_from_filename");
    assert_eq!(test(Some(&guessed)).unwrap_err(), "DESIGN_UNCONFIRMED");

    // Every field is given its own animal while still being linked to one primary sample.
    let inflated = design(
        "nested",
        "mouse",
        thirty_fields(|mouse, field| format!("m{mouse}_f{field}")),
    );
    assert_eq!(test(Some(&inflated)).unwrap_err(), "INVALID_ARGUMENT");

    // One mouse in both arms of a nested design.
    let mut shared = design("nested", "mouse", thirty_fields(mice));
    for row in shared["samples"].as_array_mut().unwrap() {
        row["unitId"] = json!("m1");
    }
    assert_eq!(test(Some(&shared)).unwrap_err(), "DESIGN_CROSSED_CONFLICT");

    test(Some(&design("nested", "mouse", thirty_fields(mice)))).unwrap();
}

#[test]
fn crossed_design_keeps_every_donor_pair() {
    let rows: Vec<Value> = (0..6)
        .flat_map(|donor| {
            [("vehicle", "control_baseline"), ("drug", "test")].map(|(condition, role)| {
                json!({
                    "sampleId": format!("d{donor}_{condition}"), "unitId": format!("d{donor}"),
                    "condition": condition, "role": role
                })
            })
        })
        .collect();
    let paired = design("crossed", "donor", rows.clone());
    let parsed = validate_design(&paired, true).unwrap();
    assert_eq!(parsed.biological_n(None).unwrap(), 6, "12 rows, 6 donors");
    for condition in ["vehicle", "drug"] {
        assert_eq!(parsed.biological_n(Some(condition)).unwrap(), 6);
    }
    // Parsing and writing back loses no pairing.
    assert_eq!(serde_json::to_value(&parsed).unwrap(), paired);

    // Calling the same data unpaired is a contradiction, not a silent downgrade.
    let error = validate_design(&design("nested", "donor", rows), true).unwrap_err();
    assert_eq!(error.code, ErrorCode::DesignCrossedConflict);
}

#[test]
fn okabe_ito_is_the_default_everywhere() {
    let colors = json!([
        "#E69F00", "#56B4E9", "#009E73", "#F0E442", "#0072B2", "#D55E00", "#CC79A7", "#000000"
    ]);
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    sandbox.put("CellCounts/slide.png", PNG);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let result = slide(&mut mcp, json!({"um_per_px": 0.5})).unwrap();
    assert_eq!(result["styleContract"]["paletteId"], "okabe-ito");
    assert_eq!(result["styleContract"]["paletteColors"], colors);
    assert!(result["styleContract"]["fontFloorPt"].as_f64() >= Some(7.0));

    let mut small = result.clone();
    small["styleContract"]["fontFloorPt"] = json!(6.9);
    assert!(OsiRunEnvelope::parse(&small).is_err());

    let mut packs = 0;
    for pack in fs::read_dir(repo_root().join("packs")).unwrap() {
        let schemas = read_json(pack.unwrap().path().join("schemas.json"));
        assert_eq!(
            schemas["defaults"]["palette"], "okabe-ito",
            "{}",
            schemas["appId"]
        );
        packs += 1;
    }
    assert_eq!(packs, 8);
}
