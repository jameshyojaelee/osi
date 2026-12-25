//! The attempt ledger cannot be edited quietly, and a recipe replays to the same calls.
use osi_conformance::{Host, Sandbox, fixture, read_json};
use osi_core::canonical::{canonical_json, canonical_sha256, sha256_hex};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path, process::Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_osi-conformance-cli");

fn plan(target: u32) -> String {
    json!({
        "viability_available": true, "stock_concentration_cells_per_ml": 1.0e6,
        "stock_volume_ul": 1000, "target_cells": target
    })
    .to_string()
}

fn run_args(args: &str) -> [&str; 6] {
    [
        "run",
        "cytocount",
        "cytocount_plan_workflow",
        "--args",
        args,
        "--json",
    ]
}

#[test]
fn canonical_json_matches_rfc_8785() {
    let vectors = read_json(fixture("rfc8785/vectors.json"));
    let numbers = vectors["numbers"].as_array().unwrap();
    assert_eq!(numbers.len(), 24);
    for number in numbers {
        let bits = u64::from_str_radix(number["bits"].as_str().unwrap(), 16).unwrap();
        assert_eq!(
            canonical_json(&f64::from_bits(bits)).unwrap(),
            number["canonical"].as_str().unwrap()
        );
    }
    for document in vectors["documents"].as_array().unwrap() {
        let input: Value = serde_json::from_str(document["input"].as_str().unwrap()).unwrap();
        assert_eq!(
            canonical_json(&input).unwrap(),
            document["canonical"].as_str().unwrap()
        );
        assert_eq!(canonical_sha256(&input).unwrap(), document["sha256"]);
    }
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(canonical_json(&json!({"ok": 1})).is_ok());
        assert!(canonical_json(&vec![value]).is_err(), "{value}");
    }
}

#[test]
fn any_edit_to_the_ledger_is_detected() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    for target in [100, 200, 300, 400] {
        sandbox
            .cli(BIN, host.root(), &run_args(&plan(target)))
            .unwrap();
    }
    let check = || sandbox.cli(BIN, host.root(), &["vault", "check", "--json"]);
    assert_eq!(check().unwrap()["ledgerEntries"], 4);

    let ledger = sandbox.vault().join("Ledger/attempts.jsonl");
    let original = fs::read_to_string(&ledger).unwrap();
    let lines: Vec<&str> = original.lines().collect();
    let join = |lines: &[&str]| lines.join("\n") + "\n";
    // A careful forger also refreshes the hash of the row that was changed.
    let mut row: Value = serde_json::from_str(lines[1]).unwrap();
    row["status"] = json!("refused");
    row.as_object_mut().unwrap().remove("entryHash");
    row["entryHash"] = json!(canonical_sha256(&row).unwrap());
    let rehashed = canonical_json(&row).unwrap();

    for (name, forged) in [
        (
            "changed value",
            original.replacen("\"ok\"", "\"flagged\"", 1),
        ),
        ("deleted row", join(&[lines[0], lines[2], lines[3]])),
        ("deleted tail", join(&lines[..3])),
        (
            "repeated row",
            join(&[lines[0], lines[1], lines[1], lines[2], lines[3]]),
        ),
        (
            "reordered rows",
            join(&[lines[1], lines[0], lines[2], lines[3]]),
        ),
        (
            "rehashed row",
            join(&[lines[0], &rehashed, lines[2], lines[3]]),
        ),
        ("emptied", String::new()),
    ] {
        assert_ne!(forged, original, "{name}");
        fs::write(&ledger, forged).unwrap();
        assert!(check().is_err(), "{name} went unnoticed");
        let methods = sandbox.cli(BIN, host.root(), &["vault", "provenance", "--json"]);
        assert!(methods.is_err(), "{name}: Methods were still written");
        // A damaged chain is not extended either.
        let more = sandbox.cli(BIN, host.root(), &run_args(&plan(500)));
        assert!(more.is_err(), "{name}: the chain was extended");
    }
    fs::write(&ledger, &original).unwrap();
    assert_eq!(check().unwrap()["ledgerEntries"], 4);

    // Deleting or rolling back Ledger/.attempts.head must also be detected.
    let head = sandbox.vault().join("Ledger/.attempts.head");
    let head_orig = fs::read_to_string(&head).unwrap();
    fs::remove_file(&head).unwrap();
    assert!(check().is_err(), "deleted .attempts.head went unnoticed");
    let entry2: Value = serde_json::from_str(lines[1]).unwrap();
    let rolled_back = format!("2 {}", entry2["entryHash"].as_str().unwrap());
    assert_ne!(rolled_back, head_orig.trim());
    fs::write(&head, &rolled_back).unwrap();
    assert!(check().is_err(), "rolled-back .attempts.head went unnoticed");
    fs::write(&head, &head_orig).unwrap();
    assert_eq!(check().unwrap()["ledgerEntries"], 4);
}

#[test]
fn an_empty_session_claims_no_analyses() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let methods = || {
        sandbox
            .cli(BIN, host.root(), &["vault", "provenance", "--json"])
            .unwrap()
    };
    let empty = methods();
    assert_eq!(empty["entries"], json!([]));
    assert_eq!(empty["summary"]["attempts"], 0);
    assert_eq!(empty["summary"]["executedAnalyses"], 0);

    // A refusal is recorded as an attempt and is not an analysis.
    sandbox.put("CellCounts/a.png", b"");
    let args = r#"{"image_path":"CellCounts/a.png","viability_available":true}"#;
    let refused = [
        "run",
        "cytocount",
        "cytocount_analyze_slide",
        "--args",
        args,
        "--require-calibration",
        "--json",
    ];
    let error = sandbox.cli(BIN, host.root(), &refused).unwrap_err();
    assert_eq!(error["code"], "CALIBRATION_REFUSED");
    let after = methods();
    assert_eq!(after["summary"]["refused"], 1);
    assert_eq!(after["summary"]["executedAnalyses"], 0);
}

#[test]
fn parallel_processes_share_one_chain_and_a_torn_write_is_recovered() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let children: Vec<_> = (1..=6)
        .map(|i| {
            sandbox
                .command(BIN, host.root())
                .args(run_args(&plan(i * 100)))
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for child in children {
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{text}");
    }
    let entries = |sandbox: &Sandbox| {
        sandbox
            .cli(BIN, host.root(), &["vault", "provenance", "--json"])
            .unwrap()["entries"]
            .as_array()
            .unwrap()
            .clone()
    };
    let chain = entries(&sandbox);
    let seqs: Vec<_> = chain.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5, 6]);
    let args: BTreeSet<_> = chain.iter().map(|e| e["argsSha256"].to_string()).collect();
    assert_eq!(args.len(), 6, "no attempt was lost");

    // Power loss in the middle of a line.
    let ledger = sandbox.vault().join("Ledger/attempts.jsonl");
    let mut bytes = fs::read(&ledger).unwrap();
    bytes.extend_from_slice(b"{\"seq\":7,\"app\":\"cyto");
    fs::write(&ledger, bytes).unwrap();
    sandbox
        .cli(BIN, host.root(), &run_args(&plan(700)))
        .unwrap();
    assert_eq!(entries(&sandbox).len(), 7);
    let saved = fs::read(sandbox.vault().join("Ledger/.partial_recovery.log")).unwrap();
    assert!(saved.starts_with(b"{\"seq\":7,\"app\":\"cyto"));
}

// ---- Recipes ----------------------------------------------------------------------------------

fn recipe(scale: f64, native_sha256: &str) -> String {
    format!(
        r#"osi: 1
project: {{id: replay, title: Replay}}
engines: {{cytocount: "2.5.0"}}
inputs:
  slides: {{type: image/png, refs: Raw/batch}}
steps:
  - id: count
    op: cytocount.analyze_slide/1
    foreach: image_path
    in: {{image_path: inputs.slides}}
    native: {{path: CellCounts/view.json, sha256: {native_sha256}}}
    with: {{viability_available: true, px_per_um: {scale:?}}}
    out: {{total_cells: osi.metric}}
    resources: {{shards: 2}}
outputs: [count.total_cells]
"#
    )
}

/// A project with five different slides and a saved native recipe.
fn project(sandbox: &Sandbox, host: &Host) -> String {
    sandbox
        .cli(
            BIN,
            host.root(),
            &["vault", "init", "--project", "p", "--json"],
        )
        .unwrap();
    for i in 0..5u8 {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x10\x08\x02\0\0\0".to_vec();
        png.extend([i; 8]);
        sandbox.put(&format!("p/Raw/batch/s{i}.png"), png);
    }
    let native = b"{\"threshold\":0.4}";
    sandbox.put("p/CellCounts/view.json", native);
    sandbox.put("p/osi.yaml", recipe(1.1481, &sha256_hex(native)));
    sandbox.vault().join("p/osi.yaml").to_str().unwrap().into()
}

fn replay(sandbox: &Sandbox, host: &Path, path: &str, extra: &[&str]) -> Result<Vec<Value>, Value> {
    let mut args = vec![
        "recipe",
        "run",
        path,
        "--project",
        "p",
        "--offline",
        "--locked",
        "--json",
    ];
    args.extend(extra);
    let out = sandbox.cli(BIN, host, &args)?;
    Ok(out["steps"].as_array().unwrap().clone())
}

/// What each step computed, without the identifiers that are new on every run.
fn results(steps: &[Value]) -> Vec<(String, Value)> {
    steps
        .iter()
        .map(|s| {
            let item = s["item"].as_str().unwrap().to_owned();
            (item, s["data"]["metrics"].clone())
        })
        .collect()
}

fn args_hashes(sandbox: &Sandbox, host: &Host) -> Vec<String> {
    let args = ["vault", "provenance", "--project", "p", "--json"];
    let out = sandbox.cli(BIN, host.root(), &args).unwrap();
    out["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["argsSha256"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn locked_recipe_replays_identically_and_a_changed_parameter_shows_up() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let path = project(&sandbox, &host);

    let first = replay(&sandbox, host.root(), &path, &[]).unwrap();
    let second = replay(&sandbox, host.root(), &path, &[]).unwrap();
    assert_eq!(first.len(), 5);
    assert_eq!(results(&first), results(&second));
    let hashes = args_hashes(&sandbox, &host);
    assert_eq!(hashes.len(), 10);
    assert_eq!(hashes[..5], hashes[5..], "both runs made the same calls");

    // One digit of the scale. The ledger and the result both differ, for every slide.
    let native = sha256_hex(fs::read(sandbox.vault().join("p/CellCounts/view.json")).unwrap());
    sandbox.put("p/osi.yaml", recipe(1.1482, &native));
    let changed = replay(&sandbox, host.root(), &path, &[]).unwrap();
    let hashes = args_hashes(&sandbox, &host);
    for i in 0..5 {
        assert_ne!(hashes[i], hashes[i + 10]);
        assert_ne!(
            results(&first)[i].1["total_cells_per_ml"],
            results(&changed)[i].1["total_cells_per_ml"]
        );
    }

    // A native recipe edited after locking is refused, and so is one that was never locked.
    sandbox.put("p/CellCounts/view.json", b"{\"threshold\":0.5}");
    let error = replay(&sandbox, host.root(), &path, &[]).unwrap_err();
    assert_eq!(error["code"], "REPLAY_UNSUPPORTED");
    sandbox.put("p/osi.yaml", recipe(1.1481, "null"));
    let error = replay(&sandbox, host.root(), &path, &[]).unwrap_err();
    assert_eq!(error["code"], "REPLAY_UNSUPPORTED");
    assert_eq!(args_hashes(&sandbox, &host).len(), 15, "nothing else ran");
}

#[test]
fn shards_split_the_work_without_gaps_or_overlap() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let path = project(&sandbox, &host);
    let whole = results(&replay(&sandbox, host.root(), &path, &[]).unwrap());

    let zero = results(&replay(&sandbox, host.root(), &path, &["--shard=0/2"]).unwrap());
    let one = results(&replay(&sandbox, host.root(), &path, &["--shard=1/2"]).unwrap());
    assert_eq!((zero.len(), one.len()), (3, 2));
    let items = |part: &[(String, Value)]| -> BTreeSet<String> {
        part.iter().map(|(item, _)| item.clone()).collect()
    };
    assert!(items(&zero).is_disjoint(&items(&one)));
    let mut union = [zero, one].concat();
    union.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(union, whole, "shards compute what the whole run computes");

    for bad in ["--shard=2/2", "--shard=0/0", "--shard=x/2"] {
        assert!(
            replay(&sandbox, host.root(), &path, &[bad]).is_err(),
            "{bad}"
        );
    }
}

/// Two array tasks run at different times, then a later step reads the combined output.
#[test]
fn sharded_step_output_keeps_every_shard() {
    let sandbox = Sandbox::new();
    let host = Host::new().real("cytocount");
    let path = project(&sandbox, &host);
    let output = || {
        let file = sandbox
            .vault()
            .join("p/Stats/recipe_replay_count_total_cells.json");
        let mut values = read_json(file).as_array().cloned().unwrap_or_default();
        values.sort_by(|a, b| a.as_f64().unwrap().total_cmp(&b.as_f64().unwrap()));
        values
    };
    replay(&sandbox, host.root(), &path, &[]).unwrap();
    let whole = output();
    assert_eq!(whole.len(), 5);
    replay(&sandbox, host.root(), &path, &["--shard=0/2"]).unwrap();
    replay(&sandbox, host.root(), &path, &["--shard=1/2"]).unwrap();
    assert_eq!(output(), whole);
}
