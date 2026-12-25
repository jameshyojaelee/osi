//! Five lab workflows from raw files to figure, through the real `openscienceinfra` binary.
//!
//! The studios are small stand-ins (`adapters/*.mjs`) that keep the shipped packs' allowlists and
//! schemas and compute from the input files. So these tests cover the brokered path and what the
//! user ends up with. They do not measure the accuracy of the real studios.
use ed25519_dalek::SigningKey;
use osi_conformance::{
    Bundle, Host, Mcp, Sandbox, capability, copy_dir, manifest, publish_registry, read_json,
    write_json,
};
use osi_core::canonical::sha256_hex;
use osi_core::design::validate_design;
use osi_supervisor::JobStore;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

const BIN: &str = env!("CARGO_BIN_EXE_osi-eval-cli");
const WF1: &str = "wf1_liver_histology_flow";
const WF2: &str = "wf2_cell_cloning_qc";
const WF3: &str = "wf3_medchem_sar";
const WF4: &str = "wf4_spatial_roundtrip";
const WF5: &str = "wf5_elisalab_app_factory";

fn here(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(name)
}
fn adapter(slug: &str) -> PathBuf {
    here("adapters").join(format!("{slug}.mjs"))
}
fn expected(workflow: &str) -> Value {
    read_json(here(workflow).join("expected.json"))
}
fn stage(sandbox: &Sandbox, workflow: &str, folder: &str) {
    copy_dir(&here(workflow).join("input"), &sandbox.vault().join(folder));
}
fn num(value: &Value) -> f64 {
    value
        .as_f64()
        .unwrap_or_else(|| panic!("not a number: {value}"))
}
#[track_caller]
fn close(actual: &Value, wanted: &Value, tolerance: f64) {
    let (a, w) = (num(actual), num(wanted));
    assert!(
        (a - w).abs() <= tolerance,
        "{a} is not within {tolerance} of {w}"
    );
}
/// The studio refused. Its own words stay local because they may hold names or paths, so each bad
/// input below differs from an accepted one in a single respect.
#[track_caller]
fn refused(outcome: Result<impl std::fmt::Debug, Value>) {
    assert_eq!(
        outcome.expect_err("bad input was accepted")["code"],
        "SUBPROCESS_ERROR"
    );
}

// ---- WF1: liver histology and flow cytometry --------------------------------------------------

struct Liver {
    sandbox: Sandbox,
    host: Host,
}

impl Liver {
    fn new() -> Self {
        let sandbox = Sandbox::new();
        stage(&sandbox, WF1, "Raw/liver");
        let host = ["pixelogy", "flowcyto", "sigcurve"]
            .into_iter()
            .fold(Host::new(), |host, slug| {
                host.stand_in(slug, &adapter(slug))
            });
        Self { sandbox, host }
    }
    fn mcp(&self) -> Mcp {
        Mcp::start(&self.sandbox, BIN, self.host.root(), &[], &[])
    }
    /// One row per mouse, with the arm taken from the confirmed design.
    fn write_table(&self, values: &BTreeMap<String, [f64; 2]>, arm: impl Fn(&str) -> String) {
        let mut csv = "mouse,arm,positive_pct,macrophage_pct\n".to_owned();
        for (mouse, [stain, cells]) in values {
            csv += &format!("{mouse},{},{stain},{cells}\n", arm(mouse));
        }
        self.sandbox.put("Stats/per_mouse.csv", csv);
    }
}

fn welch(column: &str, design: Option<&str>) -> Value {
    let mut call = json!({
        "app": "sigcurve", "tool": "run_hypothesis_test",
        "args": {
            "kind": "two_sample_test", "method": "welch_t", "sourceId": "Stats/per_mouse.csv",
            "groupAId": "control", "groupBId": "treated", "columnIds": [column]
        }
    });
    if let Some(design) = design {
        call["designRef"] = json!(design);
    }
    call
}

fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

#[test]
fn wf1_liver_counts_mice_not_sections() {
    let liver = Liver::new();
    let truth = expected(WF1);
    let mut mcp = liver.mcp();
    let raw = liver.sandbox.vault().join("Raw/liver");

    for (folder, modality) in [("histology", "tiff_image"), ("flow", "flow_cytometry")] {
        let seen = mcp
            .call("osi_inspect", json!({"path": raw.join(folder)}))
            .unwrap();
        assert_eq!(seen["modalities"][modality], 24, "{seen}");
    }

    // Images, one at a time. File names carry the mouse, and the design says what a mouse is.
    let design = read_json(raw.join("design.json"));
    let confirmed = validate_design(&design, true).unwrap();
    let mut stain: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for (name, wanted) in truth["images"].as_object().unwrap() {
        let args = json!({"assay": "ihc", "filePath": format!("Raw/liver/histology/{name}")});
        let reply = mcp
            .run("pixelogy", "pixelogy_pathology_analyze", args)
            .unwrap();
        let metrics = &reply["data"]["metrics"];
        assert_eq!(metrics["tissue_px"], wanted["tissue_px"], "{name}");
        assert_eq!(metrics["positive_px"], wanted["positive_px"], "{name}");
        // No scale in the file, so the envelope says so instead of assuming 1.0.
        assert_eq!(reply["calibration"]["status"], "refused");
        stain
            .entry(name[..3].into())
            .or_default()
            .push(num(&metrics["positive_pct"]));
    }

    let tubes = truth["tubes"].as_object().unwrap();
    let ids: Vec<_> = tubes
        .keys()
        .map(|n| format!("Raw/liver/flow/{n}"))
        .collect();
    let flow = mcp
        .run("flowcyto", "analyze_study", json!({"sampleIds": ids}))
        .unwrap();
    assert_eq!(flow["data"]["metrics"]["count_requested"], 24);
    assert_eq!(flow["data"]["metrics"]["count_processed"], 24);
    assert_eq!(
        flow["qc"]["auto"], "flagged",
        "one tube has no parent events"
    );
    let mut cells: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for ((name, wanted), row) in tubes.iter().zip(flow["data"]["rows"].as_array().unwrap()) {
        for i in 0..3 {
            assert_eq!(num(&row[i]), num(&wanted[i]), "{name} column {i}");
        }
        assert_eq!(
            row[3].is_null(),
            wanted[1] == 0,
            "{name}: 0/0 must stay empty, not 0 %"
        );
        cells
            .entry(name[..3].into())
            .or_default()
            .extend(row[3].as_f64());
    }
    assert_eq!(cells["m07"].len(), 1);

    let arm_of = |mouse: &str| {
        let row = confirmed.samples.iter().find(|s| s.unit_id == mouse);
        row.unwrap().condition.clone()
    };
    let values: BTreeMap<_, _> = stain
        .iter()
        .map(|(mouse, v)| (mouse.clone(), [mean(v), mean(&cells[mouse])]))
        .collect();
    liver.write_table(&values, arm_of);

    // No p-value without a confirmed design.
    let error = mcp
        .call("osi_run", welch("positive_pct", None))
        .unwrap_err();
    assert_eq!(error["code"], "DESIGN_UNCONFIRMED");
    for column in ["positive_pct", "macrophage_pct"] {
        let reply = mcp
            .call("osi_run", welch(column, Some("Raw/liver/design.json")))
            .unwrap();
        let (got, wanted) = (&reply["data"]["metrics"], &truth["tests"][column]);
        let n = num(&got["n_a"]) + num(&got["n_b"]);
        assert_eq!(n as usize, confirmed.biological_n(None).unwrap());
        assert_eq!(n, 12.0, "24 sections are 12 animals");
        for key in ["difference", "t", "df", "p"] {
            close(&got[key], &wanted[key], 1e-6);
        }
        assert!(
            (num(&got["p"]) / num(&wanted["p"])).ln().abs() < 1e-6,
            "relative error of p"
        );
        assert!(
            num(&got["difference"]) > 0.0,
            "treatment raises both readouts"
        );
    }
    // The pseudoreplicated answer would look far stronger. It is not the one above.
    assert!(num(&truth["wrong_n24"]["p"]) < num(&truth["tests"]["positive_pct"]["p"]) / 1e6);

    // Two swapped labels change the result, so the comparison above does test the metadata.
    liver.write_table(&values, |mouse| {
        arm_of(match mouse {
            "m01" => "m12",
            "m12" => "m01",
            other => other,
        })
    });
    let swapped = mcp
        .call(
            "osi_run",
            welch("positive_pct", Some("Raw/liver/design.json")),
        )
        .unwrap();
    let t = num(&swapped["data"]["metrics"]["t"]);
    assert!(t < num(&truth["tests"]["positive_pct"]["t"]) / 2.0, "{t}");

    let report = mcp
        .call("osi_vault", json!({"action": "provenance", "target": "."}))
        .unwrap();
    assert_eq!(report["summary"]["attempts"], 24 + 1 + 3);
}

/// Four panels travel to FigSmith with hashes back to the table they were drawn from.
#[test]
fn wf1_figure_panels_are_traceable_and_tamper_evident() {
    let liver = Liver::new();
    // The table behind the figure, and one bar per arm drawn from its rows.
    let mut table = "mouse,arm,positive_pct,macrophage_pct\n".to_owned();
    for (mouse, row) in expected(WF1)["per_mouse"].as_object().unwrap() {
        let (arm, stain, cells) = (&row["arm"], &row["positive_pct"], &row["macrophage_pct"]);
        table += &format!("{mouse},{},{stain},{cells}\n", arm.as_str().unwrap());
    }
    liver.sandbox.put("Stats/per_mouse.csv", &table);
    let table_hash =
        || sha256_hex(fs::read(liver.sandbox.vault().join("Stats/per_mouse.csv")).unwrap());
    let source = table_hash();
    let bar = |arm: &str, column: usize| {
        let rows = table.lines().map(|l| l.split(',').collect::<Vec<_>>());
        mean(
            &rows
                .filter(|r| r[1] == arm)
                .map(|r| r[column].parse().unwrap())
                .collect::<Vec<_>>(),
        )
    };
    let mut accepted = Vec::new();
    let panels = [
        ("pixelogy", 2),
        ("flowcyto", 3),
        ("sigcurve", 2),
        ("sigcurve", 3),
    ];
    for (i, (from, column)) in panels.into_iter().enumerate() {
        let file = liver.sandbox.work().join(format!("panel_{i}.svg"));
        let svg = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 80 60\">\
             <metadata>drawn on a private machine</metadata>\
             <rect width=\"{:.2}\" height=\"20\" fill=\"#E69F00\"/>\
             <rect y=\"30\" width=\"{:.2}\" height=\"20\" fill=\"#56B4E9\"/></svg>",
            bar("control", column),
            bar("treated", column)
        );
        fs::write(&file, &svg).unwrap();
        let sent = liver
            .sandbox
            .cli(
                BIN,
                liver.host.root(),
                &[
                    "vault",
                    "handoff",
                    "publish",
                    "--from",
                    from,
                    "--to",
                    "figsmith",
                    "--contract",
                    "osi.panel.svg/1",
                    "--mime",
                    "image/svg+xml",
                    "--source-sha256",
                    &source,
                    "--file",
                    file.to_str().unwrap(),
                    "--label",
                    &format!("Panel {i}"),
                    "--json",
                ],
            )
            .unwrap();
        assert_eq!(sent["rawSha256"], sha256_hex(svg.as_bytes()));
        assert_ne!(sent["rawSha256"], sent["cleanSha256"]);
        assert_eq!(sent["provenance"]["sourceSha256"], source.as_str());
        accepted.push(sent["handoffId"].as_str().unwrap().to_owned());
    }
    let accept = |id: &str, consumer: &str| {
        liver.sandbox.cli(
            BIN,
            liver.host.root(),
            &[
                "vault",
                "handoff",
                "accept",
                "--id",
                id,
                "--consumer",
                consumer,
                "--json",
            ],
        )
    };
    for id in &accepted {
        let got = accept(id, "figsmith").unwrap();
        assert_eq!(
            got["manifest"]["provenance"]["sourceSha256"],
            source.as_str()
        );
        assert!(accept(id, "pstash").is_err(), "addressed to FigSmith only");
    }
    // Edit one panel after it was sent.
    let payload = find_file(&liver.sandbox.vault(), "panel_2.svg");
    let mut bytes = fs::read(&payload).unwrap();
    let at = bytes.windows(7).position(|w| w == b"width=\"").unwrap() + 7;
    bytes[at] = b'9'; // The control bar starts with another digit, so this makes it taller.
    fs::write(&payload, bytes).unwrap();
    assert_eq!(
        accept(&accepted[2], "figsmith").unwrap_err()["code"],
        "COUNT_MISMATCH"
    );
    accept(&accepted[3], "figsmith").unwrap();
    // Edit the table after the figure was sent: the panel no longer points at it.
    liver.sandbox.put(
        "Stats/per_mouse.csv",
        table.replace("m01,control", "m01,treated"),
    );
    let got = accept(&accepted[3], "figsmith").unwrap();
    assert_ne!(got["manifest"]["provenance"]["sourceSha256"], table_hash());
}

fn find_file(dir: &Path, name: &str) -> PathBuf {
    fn walk(dir: &Path, name: &str, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, name, found);
            } else if path.file_name().is_some_and(|n| n == name) {
                found.push(path);
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, name, &mut found);
    assert_eq!(found.len(), 1, "{name}: {found:?}");
    found.remove(0)
}

#[test]
fn wf1_ledger_shows_that_a_data_file_was_replaced() {
    let liver = Liver::new();
    let mut mcp = liver.mcp();
    let args = json!({"assay": "ihc", "filePath": "Raw/liver/histology/m01_s1.tif"});
    mcp.run("pixelogy", "pixelogy_pathology_analyze", args.clone())
        .unwrap();
    let folder = liver.sandbox.vault().join("Raw/liver/histology");
    fs::copy(folder.join("m12_s1.tif"), folder.join("m01_s1.tif")).unwrap();
    mcp.run("pixelogy", "pixelogy_pathology_analyze", args)
        .unwrap();
    let report = mcp
        .call("osi_vault", json!({"action": "provenance", "target": "."}))
        .unwrap();
    let inputs: Vec<_> = report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["inputSha256s"].clone())
        .collect();
    assert_ne!(inputs[0], inputs[1], "same path, other image, same record");
}

// ---- WF2: cell counting and cloning QC --------------------------------------------------------

#[test]
fn wf2_counts_four_tubes_and_plans_only_what_the_stock_allows() {
    let sandbox = Sandbox::new();
    stage(&sandbox, WF2, "Raw");
    let host = Host::new().real("cytocount");
    let truth = expected(WF2);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let seen = mcp
        .call(
            "osi_inspect",
            json!({"path": sandbox.vault().join("Raw/photos")}),
        )
        .unwrap();
    assert_eq!(seen["totalFiles"], 16);

    for (tube, wanted) in truth["tubes"].as_object().unwrap() {
        let (mut total, mut viable, mut density) = (0.0, 0.0, 0.0);
        for (i, photo) in wanted["photos"].as_array().unwrap().iter().enumerate() {
            let args = json!({
                "image_path": format!("Raw/photos/tube{tube}_{}.png", i + 1),
                "viability_available": true, "px_per_um": truth["px_per_um"],
                "dilution_factor": truth["dilution"]
            });
            let reply = mcp
                .run("cytocount", "cytocount_analyze_slide", args)
                .unwrap();
            let metrics = &reply["data"]["metrics"];
            assert_eq!(metrics["total_cells"], photo["total_cells"]);
            assert_eq!(metrics["viable_cells"], photo["viable_cells"]);
            // The engine rounds to whole cells per mL.
            close(
                &metrics["total_cells_per_ml"],
                &photo["total_cells_per_ml"],
                0.51,
            );
            total += num(&metrics["total_cells"]);
            viable += num(&metrics["viable_cells"]);
            density += num(&metrics["total_cells_per_ml"]) / 4.0;
        }
        close(&json!(density), &wanted["cells_per_ml"], 0.51);
        let mut plan = |target: f64| {
            let args = json!({
                "viability_available": true, "stock_concentration_cells_per_ml": density,
                "stock_volume_ul": truth["stock_ul"], "target_cells": target,
                "viability_percent": 100.0 * viable / total
            });
            mcp.run("cytocount", "cytocount_plan_workflow", args)
                .unwrap()["data"]["metrics"]
                .clone()
        };
        // Volume on the viable count. The total count would plate 8 % too few living cells.
        let target = num(&truth["target_viable_cells"]);
        let enough = plan(target);
        close(&enough["required_volume_ul"], &wanted["required_ul"], 1e-3);
        assert_eq!(enough["deficit_ul"], 0);
        let short = plan(4.0 * target);
        let missing = 4.0 * num(&wanted["required_ul"]) - num(&truth["stock_ul"]);
        close(&short["deficit_ul"], &json!(missing), 4e-3);
    }

    // Without a viability stain there is no viable count, and no made-up one either.
    let args = json!({
        "image_path": "Raw/photos/tubeA_1.png", "viability_available": false, "um_per_px": 0.5
    });
    let reply = mcp
        .run("cytocount", "cytocount_analyze_slide", args)
        .unwrap();
    assert!(reply["data"]["metrics"].get("viable_cells").is_none());
    assert!(reply["data"]["metrics"].get("viability_percent").is_none());
}

#[test]
fn wf2_a_refused_seeding_plan_does_not_pass_qc() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let args = json!({
        "viability_available": true, "stock_concentration_cells_per_ml": 1e5,
        "stock_volume_ul": 100, "target_cells": 1e6
    });
    let outcome = mcp.run("cytocount", "cytocount_plan_workflow", args);
    assert!(
        outcome.is_err() || outcome.as_ref().unwrap()["qc"]["auto"] != "pass",
        "{outcome:?}"
    );
}

#[test]
fn wf2_partial_sequence_and_clipped_gel_are_not_a_pass() {
    let sandbox = Sandbox::new();
    stage(&sandbox, WF2, "Raw");
    let host = Host::new()
        .stand_in("pstash", &adapter("pstash"))
        .stand_in("lab-skills", &adapter("lab-skills"));
    let truth = expected(WF2);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut args = json!({
        "reference": "Raw/bench/reference.fasta",
        "tracePaths": ["Raw/bench/fwd.ab1", "Raw/bench/rev.ab1"]
    });
    // The coverage limit is the user's decision, so there is no default.
    let error = mcp
        .run("pstash", "verify_sanger_ab1", args.clone())
        .unwrap_err();
    assert_eq!(error["executed"], false);
    for (limit, incomplete) in [(100, 1), (75, 0)] {
        args["minCoveragePercent"] = json!(limit);
        let reply = mcp
            .run("pstash", "verify_sanger_ab1", args.clone())
            .unwrap();
        let metrics = &reply["data"]["metrics"];
        for key in ["reference_bp", "covered_bp", "variants"] {
            assert_eq!(metrics[key], truth["sanger"][key], "{key}");
        }
        close(
            &metrics["coverage_pct"],
            &truth["sanger"]["coverage_pct"],
            1e-9,
        );
        assert_eq!(metrics["insufficient_coverage"], incomplete);
        assert_eq!(
            num(&reply["data"]["rows"][0][0]),
            num(&truth["sanger"]["variant_position"])
        );
        assert_eq!(reply["qc"]["auto"], "flagged");
    }

    let gel = mcp
        .run(
            "lab-skills",
            "gel_quant",
            json!({"config": "Raw/bench/gel.json"}),
        )
        .unwrap();
    let (clean, clipped) = (&gel["data"]["rows"][0], &gel["data"]["rows"][1]);
    close(&clean[0], &truth["gel"]["lane1_product_pct"], 5.0 / 100.0);
    assert!(
        clipped[0].is_null(),
        "a saturated band has no point estimate"
    );
    close(
        &clipped[1],
        &truth["gel"]["lane2_product_pct_at_least"],
        5.0 / 100.0,
    );
    assert_eq!(num(&clipped[2]), num(&truth["gel"]["clipped_px"][1]));
    assert_eq!(gel["qc"]["auto"], "flagged");
}

// ---- WF3: structure-activity ------------------------------------------------------------------

#[test]
fn wf3_recovers_potency_and_refuses_wrong_units() {
    let sandbox = Sandbox::new();
    stage(&sandbox, WF3, "Raw");
    let host = Host::new().stand_in("sigcurve", &adapter("sigcurve"));
    let truth = expected(WF3);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut fit = |source: &str, series: &str| {
        let args = json!({
            "sourceId": source, "equationId": "log_inhibitor_4pl", "seriesIds": [series],
            "saveAnalysis": true
        });
        mcp.run("sigcurve", "fit_curve", args)
    };
    let table = "Raw/response_log10_molar.csv";
    let identifiable = truth["identifiable"].as_array().unwrap();
    for (series, wanted) in truth["fits"].as_object().unwrap() {
        let reply = fit(table, series).unwrap();
        let metrics = &reply["data"]["metrics"];
        assert_eq!(metrics["points"], 24, "eight doses, three readings");
        if identifiable.contains(&json!(series)) {
            assert_eq!(reply["qc"]["auto"], "pass", "{series}");
            close(&metrics["log10_ic50"], &wanted["log10_ic50"], 1e-3);
            close(&metrics["hill"], &wanted["hill"], 1e-3);
            close(&metrics["bottom"], &wanted["bottom"], 0.05);
            close(&metrics["top"], &wanted["top"], 0.05);
        } else {
            assert_eq!(reply["qc"]["auto"], "flagged", "{series}");
            assert!(
                metrics.get("log10_ic50").is_none(),
                "{series} has no measurable IC50"
            );
        }
    }
    let weak = fit(table, "CMP-5@B3").unwrap();
    let bound = &weak["data"]["metrics"]["log10_ic50_at_least"];
    close(bound, &truth["top_dose_log10_molar"], 1e-9);

    // The same data in nM is refused, whether the column says so or hides it.
    refused(fit("Raw/response_nM.csv", "CMP-1@B1"));
    let mislabelled: String = fs::read_to_string(sandbox.vault().join(table))
        .unwrap()
        .lines()
        .map(|line| {
            let (x, rest) = line.split_once(',').unwrap();
            let x = x
                .parse::<f64>()
                .map_or(x.to_owned(), |x| (x + 9.0).to_string());
            format!("{x},{rest}\n")
        })
        .collect();
    sandbox.put("Raw/mislabelled.csv", mislabelled);
    fit(table, "CMP-1@B1").unwrap();
    refused(fit("Raw/mislabelled.csv", "CMP-1@B1"));
    fit(table, "CMP-1@B1").unwrap();
    // A compound without its batch is ambiguous.
    refused(fit(table, "CMP-1"));
}

#[test]
fn wf3_nmr_needs_its_acquisition_parameters() {
    let sandbox = Sandbox::new();
    stage(&sandbox, WF3, "Raw");
    let host = Host::new().stand_in("bondsmith", &adapter("bondsmith"));
    let truth = expected(WF3);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut nmr = |name: &str| {
        let args = json!({"bruker_path": format!("Raw/nmr/{name}")});
        mcp.run("bondsmith", "process_bruker_1d_nmr", args)
    };
    let reply = nmr("complete").unwrap();
    let peaks = reply["data"]["rows"].as_array().unwrap();
    let wanted = truth["nmr"]["ppm"].as_array().unwrap();
    assert_eq!(peaks.len(), wanted.len(), "{peaks:?}");
    for (peak, ppm) in peaks.iter().zip(wanted) {
        close(&peak[0], ppm, num(&truth["nmr"]["bin_ppm"]));
    }
    // The same acquisition without its frequency axis.
    fs::remove_file(sandbox.vault().join("Raw/nmr/complete/acqus")).unwrap();
    refused(nmr("complete"));
}

// ---- WF4: spatial round trip ------------------------------------------------------------------

fn spatial_host() -> Host {
    let text = json!({"type": "string"});
    let tools = [
        capability(
            "spatial",
            "register",
            "compute",
            "pooled",
            json!({"landmarks": text}),
        ),
        capability(
            "spatial",
            "assign",
            "compute",
            "pooled",
            json!({
                "cells": text, "expression": text, "regions": text, "transform": text,
                "signature": {"type": "array", "items": {"type": "string"}}
            }),
        ),
    ];
    let source = fs::read_to_string(adapter("spatial")).unwrap();
    Host::new().js_pack(&manifest("spatial", "web-wasm", &["node"], &tools), &source)
}

#[test]
fn wf4_locked_recipe_maps_cells_and_ignores_row_order() {
    let sandbox = Sandbox::new();
    let host = spatial_host();
    let truth = expected(WF4);
    sandbox
        .cli(
            BIN,
            host.root(),
            &["vault", "init", "--project", "p", "--json"],
        )
        .unwrap();
    stage(&sandbox, WF4, "p/Raw");
    let project = sandbox.vault().join("p");
    fs::rename(project.join("Raw/osi.yaml"), project.join("osi.yaml")).unwrap();
    let recipe = project.join("osi.yaml");
    let replay = || {
        let out = sandbox.cli(
            BIN,
            host.root(),
            &[
                "recipe",
                "run",
                recipe.to_str().unwrap(),
                "--project",
                "p",
                "--offline",
                "--locked",
                "--json",
            ],
        )?;
        let steps = out["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 2);
        Ok::<_, Value>([steps[0]["data"].clone(), steps[1]["data"].clone()])
    };
    let compare = |[register, assign]: &[Value; 2]| {
        close(
            &register["metrics"]["determinant"],
            &truth["determinant"],
            1e-9,
        );
        assert!(num(&register["metrics"]["max_um"]) <= 1.0);
        for (row, wanted) in register["rows"]
            .as_array()
            .unwrap()
            .iter()
            .zip(truth["matrix"].as_array().unwrap())
        {
            for i in 0..3 {
                close(&row[i], &wanted[i], 1e-6);
            }
        }
        assert_eq!(assign["metrics"]["assigned"], 60);
        for (row, wanted) in assign["rows"]
            .as_array()
            .unwrap()
            .iter()
            .zip(truth["regions"].as_array().unwrap())
        {
            for i in 0..7 {
                close(&row[i], &wanted[i], 1e-9);
            }
        }
    };
    let first = replay().unwrap();
    compare(&first);
    let strip = |steps: [Value; 2]| steps.map(|s| (s["metrics"].clone(), s["rows"].clone()));
    assert_eq!(
        strip(replay().unwrap()),
        strip(first.clone()),
        "a replay repeats every number"
    );

    // Cells and genes in another order: identity travels with cell_id, not with the row.
    for name in ["cells", "expression"] {
        let raw = project.join("Raw");
        let (shuffled, target) = (format!("{name}_shuffled.csv"), format!("{name}.csv"));
        assert_ne!(
            fs::read(raw.join(&shuffled)).unwrap(),
            fs::read(raw.join(&target)).unwrap()
        );
        fs::copy(raw.join(shuffled), raw.join(target)).unwrap();
        assert_eq!(
            strip(replay().unwrap())[1],
            strip(first.clone())[1],
            "{name}"
        );
    }

    // A duplicated or missing cell stops the run.
    let cells = project.join("Raw/cells.csv");
    let good = fs::read_to_string(&cells).unwrap();
    let last = good.lines().last().unwrap();
    for bad in [
        format!("{good}{last}\n"),
        good.replace(&format!("{last}\n"), ""),
    ] {
        assert_ne!(bad, good);
        fs::write(&cells, bad).unwrap();
        refused(replay());
    }
    fs::write(&cells, good).unwrap();
    replay().unwrap();
}

#[test]
fn wf4_a_mirrored_slide_is_flagged_although_it_fits() {
    let sandbox = Sandbox::new();
    let host = spatial_host();
    stage(&sandbox, WF4, "Raw");
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut register = |file: &str| {
        mcp.run("spatial", "register", json!({"landmarks": file}))
            .unwrap()
    };
    assert_eq!(register("Raw/landmarks.csv")["qc"]["auto"], "pass");
    let mirrored: String = fs::read_to_string(sandbox.vault().join("Raw/landmarks.csv"))
        .unwrap()
        .lines()
        .map(|line| match line.split_once(',').unwrap() {
            ("x_px", _) => format!("{line}\n"),
            (x, rest) => format!("{},{rest}\n", 900 - x.parse::<i32>().unwrap()),
        })
        .collect();
    sandbox.put("Raw/mirrored.csv", mirrored);
    let reply = register("Raw/mirrored.csv");
    assert!(num(&reply["data"]["metrics"]["rms_um"]) < 1e-6);
    assert!(num(&reply["data"]["metrics"]["determinant"]) < 0.0);
    assert_eq!(reply["qc"]["auto"], "flagged");
}

// ---- WF5: a new app without touching the host -------------------------------------------------

/// Scaffold ElisaLab into `<host>/packs`, add its adapter, and return the pack folder. The host
/// binary was compiled before the app existed, and nothing outside the pack folder is written.
fn build_elisalab(sandbox: &Sandbox, host: &Host) -> PathBuf {
    let packs = host.root().join("packs");
    let made = sandbox
        .cli(
            BIN,
            host.root(),
            &[
                "new",
                "elisalab",
                "--tier",
                "B",
                "--engine-owner",
                "sigcurve",
                "--runtime",
                "web-wasm",
                "--out",
                packs.to_str().unwrap(),
                "--json",
            ],
        )
        .unwrap();
    assert_eq!(made["validated"], true);
    let pack = packs.join("elisalab");
    fs::copy(adapter("elisalab"), pack.join("adapter.mjs")).unwrap();
    let mut app = read_json(pack.join("osi-app.json"));
    let args = app["entrypoint"]["args"].as_array_mut().unwrap();
    args.insert(1, json!("--adapter"));
    args.insert(2, json!("packs/elisalab/adapter.mjs"));
    write_json(pack.join("osi-app.json"), &app);
    pack
}

/// Fit the standards with SigCurve, then read the unknowns with ElisaLab.
fn elisa(sandbox: &Sandbox, mcp: &mut Mcp) -> Value {
    let args = json!({
        "sourceId": "Raw/standards.csv", "equationId": "log_agonist_4pl", "seriesIds": ["standard"]
    });
    let curve = mcp.run("sigcurve", "fit_curve", args).unwrap()["data"]["metrics"].clone();
    let input = json!({"plate": "Raw/plate.csv", "curve": curve}).to_string();
    sandbox.put("Stats/elisa.json", input);
    let reply = mcp
        .run(
            "elisalab",
            "analyze",
            json!({"inputPath": "Stats/elisa.json"}),
        )
        .unwrap();
    json!({"curve": curve, "rows": reply["data"]["rows"], "qc": reply["qc"]["auto"]})
}

fn check_elisa(result: &Value) {
    let truth = expected(WF5);
    for key in ["bottom", "top", "log10_ic50", "hill"] {
        close(&result["curve"][key], &truth["curve"][key], 1e-3);
    }
    for (row, wanted) in result["rows"]
        .as_array()
        .unwrap()
        .iter()
        .zip(truth["pg_ml"].as_array().unwrap())
    {
        if wanted.is_null() {
            assert!(
                row[0].is_null(),
                "above the curve there is no concentration"
            );
        } else {
            close(&row[0], wanted, 0.005 * num(wanted));
        }
    }
    assert_eq!(result["qc"], "flagged");
}

#[test]
fn wf5_new_app_is_scaffolded_verified_found_and_run() {
    let sandbox = Sandbox::new();
    stage(&sandbox, WF5, "Raw");
    let host = Host::new().stand_in("sigcurve", &adapter("sigcurve"));
    let pack = build_elisalab(&sandbox, &host);
    let verify = |host: &Host| {
        sandbox.cli(
            BIN,
            host.root(),
            &["verify", "--pack", pack.to_str().unwrap(), "--json"],
        )
    };
    assert_eq!(verify(&host).unwrap()["ok"], true);

    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let tools = mcp.rpc("tools/list", json!({}))["result"]["tools"].clone();
    assert_eq!(
        tools.as_array().unwrap().len(),
        8,
        "a new app adds no startup cost"
    );
    let found = mcp.call("osi_find", json!({"query": "elisalab"})).unwrap();
    assert_eq!(found["matches"][0]["app"], "elisalab");
    check_elisa(&elisa(&sandbox, &mut mcp));

    // The same gates apply to the new app from the first call.
    let error = mcp
        .run(
            "elisalab",
            "analyze",
            json!({"inputPaht": "Stats/elisa.json"}),
        )
        .unwrap_err();
    assert_eq!(error["code"], "UNKNOWN_ARGUMENT");
    assert_eq!(error["executed"], false);

    // An open schema does not pass verification.
    let mut app = read_json(pack.join("osi-app.json"));
    app["capabilities"][0]["inputSchema"]["additionalProperties"] = json!(true);
    write_json(pack.join("osi-app.json"), &app);
    let failed = sandbox
        .command(BIN, host.root())
        .args(["verify", "--pack", pack.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!failed.status.success());
}

struct Store<'a> {
    sandbox: &'a Sandbox,
    mcp: Mcp,
}

impl Store<'_> {
    /// `osi_install` with a fresh approval for exactly this app and version.
    fn install(&mut self, version: &str) -> Result<Value, Value> {
        let mut args = json!({"app": "elisalab", "version": version});
        let asked = self.mcp.call("osi_install", args.clone())?;
        assert_eq!(asked["status"], "approval_required");
        let sha = asked["argsSha256"].as_str().unwrap();
        let token = JobStore::open(&self.sandbox.vault())
            .unwrap()
            .issue_approval("osi_install", sha, None, 60)
            .unwrap();
        args["approvalToken"] = json!(token);
        self.mcp.call("osi_install", args)
    }
    fn active(&self) -> Option<Value> {
        let app = self.sandbox.osi_home().join("apps/elisalab");
        let installed = app.join("0.1.0/osi-app.json");
        installed.is_file().then(|| read_json(installed))
    }
}

#[test]
fn wf5_only_the_signed_bundle_installs() {
    let sandbox = Sandbox::new();
    let host = Host::new();
    let pack = build_elisalab(&sandbox, &host);
    let bundle = Bundle::of(&pack);
    let home = sandbox.osi_home();
    let key = SigningKey::from_bytes(&[7; 32]);
    publish_registry(&home, &key, 2, &bundle);
    let trusted = fs::read(home.join("trusted_keys.json")).unwrap();
    let mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut store = Store {
        sandbox: &sandbox,
        mcp,
    };

    // One changed byte in any part of the download.
    for part in ["osi-app.json", "schemas.json", "bundle.bin"] {
        bundle.stage(&home, "elisalab", "0.1.0");
        let file = home.join("cache/elisalab/0.1.0").join(part);
        let mut bytes = fs::read(&file).unwrap();
        let last = bytes.len() - 2;
        bytes[last] ^= 1;
        fs::write(&file, bytes).unwrap();
        assert!(store.install("0.1.0").is_err(), "{part}");
        assert!(
            store.active().is_none(),
            "{part}: half an install was left behind"
        );
        // A success in between keeps the three-strike rule out of this loop.
        store
            .mcp
            .call("osi_find", json!({"query": "elisalab"}))
            .unwrap();
    }
    bundle.stage(&home, "elisalab", "0.1.0");

    // A registry signed by somebody else.
    publish_registry(&home, &SigningKey::from_bytes(&[8; 32]), 2, &bundle);
    fs::write(home.join("trusted_keys.json"), &trusted).unwrap();
    assert!(store.install("0.1.0").is_err());
    assert!(store.active().is_none());

    publish_registry(&home, &key, 2, &bundle);
    let mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut store = Store {
        sandbox: &sandbox,
        mcp,
    };
    store.install("0.1.0").unwrap();
    assert_eq!(store.active().unwrap()["id"], "elisalab");

    // An older, correctly signed catalog cannot bring back an old version.
    publish_registry(&home, &key, 1, &bundle);
    assert!(store.install("0.1.0").is_err());
}

#[test]
fn wf5_an_installed_app_can_be_found() {
    let sandbox = Sandbox::new();
    let factory = Host::new();
    let bundle = Bundle::of(&build_elisalab(&sandbox, &factory));
    let home = sandbox.osi_home();
    publish_registry(&home, &SigningKey::from_bytes(&[7; 32]), 1, &bundle);
    bundle.stage(&home, "elisalab", "0.1.0");
    // A user's machine: the pack is not in the program folder.
    let host = Host::new();
    let mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    Store {
        sandbox: &sandbox,
        mcp,
    }
    .install("0.1.0")
    .unwrap();
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let found = mcp
        .call(
            "osi_find",
            json!({"query": "elisalab", "installedOnly": true}),
        )
        .unwrap();
    assert_eq!(found["matches"][0]["app"], "elisalab", "{found}");
}

/// Scaffold, sign and install ElisaLab, then use it on a computer that only has the download.
#[test]
fn wf5_an_installed_app_runs() {
    let sandbox = Sandbox::new();
    stage(&sandbox, WF5, "Raw");
    let factory = Host::new();
    let bundle = Bundle::of(&build_elisalab(&sandbox, &factory));
    let home = sandbox.osi_home();
    publish_registry(&home, &SigningKey::from_bytes(&[7; 32]), 1, &bundle);
    bundle.stage(&home, "elisalab", "0.1.0");
    let host = Host::new().stand_in("sigcurve", &adapter("sigcurve"));
    let mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    Store {
        sandbox: &sandbox,
        mcp,
    }
    .install("0.1.0")
    .unwrap();
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    check_elisa(&elisa(&sandbox, &mut mcp));
}

/// One cheap call to each real studio that is built on this computer. Not part of the default run,
/// because the studios live in other repositories and may be missing or half built.
///
/// `cargo test -p osi-eval-workflows real_studios -- --ignored --nocapture`
#[test]
#[ignore = "needs the studios built next to this repository; run by hand"]
fn real_studios_answer_through_the_broker() {
    let sandbox = Sandbox::new();
    stage(&sandbox, WF1, "Raw/liver");
    let calls = [
        (
            "sigcurve",
            "run_self_test",
            json!({"categories": ["math_distributions"]}),
        ),
        (
            "flowcyto",
            "inspect",
            json!({"filePath": "Raw/liver/flow/m01_a1.fcs"}),
        ),
        (
            "pixelogy",
            "inspect_image",
            json!({"filePath": "Raw/liver/histology/m01_s1.tif"}),
        ),
        (
            "pstash",
            "oligo_thermodynamics",
            json!({"sequence": "ACGTGCATTGCAAGCTTGCA"}),
        ),
        (
            "bondsmith",
            "compute_medchem_descriptors",
            json!({"smiles": "CC(=O)Oc1ccccc1C(=O)O"}),
        ),
        ("figsmith", "list_journal_presets", json!({})),
    ];
    let host = calls
        .iter()
        .fold(Host::new(), |host, (app, _, _)| host.real(app));
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let mut failed = Vec::new();
    for (app, tool, args) in calls {
        match mcp.run(app, tool, args) {
            Ok(reply) => {
                println!("{app}: {} {}", reply["qc"]["auto"], reply["data"]);
                if reply["data"].get("metrics").is_none() && reply["data"].get("rows").is_none() {
                    failed.push(app); // It answered, and the answer was lost on the way.
                }
            }
            Err(error) if error["code"] == "NOT_BUILT" => println!("{app}: not built, skipped"),
            Err(error) => {
                println!("{app}: {error}");
                failed.push(app);
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}
