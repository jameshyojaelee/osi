//! `osi.yaml` parsing, planning, locking and the compiled scripts.
use osi_core::{
    ErrorCode::{self, *},
    canonical::sha256_hex,
    manifest::parse_manifest,
    recipe::*,
    vault::Vault,
};
use serde_json::{Value, json};
use std::fs;
use tempfile::{TempDir, tempdir};

/// Steps are out of order on purpose. NATIVE is replaced with the template's hash.
const RECIPE: &str = r#"
osi: 1
project: { id: "kras-knockdown", title: "KRAS $(touch pwned)\n`touch pwned`" }
samples: "samples.csv"
engines: { imager: "0.2.0", stats: "0.3.2", imager-hpc: "0.2.0" }
inputs:
  images: { type: "osi.image/1", refs: "Raw/batch1/osi-refs.json" }
steps:
  - id: "figure"
    op: "stats.render/1"
    where: "desktop"
    in: { plot: "fit.plot" }
    out: { page: "osi.figure.page/1" }
  - id: "fit"
    op: "stats.nested/1"
    in: { table: "nuclei.per_image", samples: "samples" }
    native: { path: "Stats/template.json", sha256: NATIVE }
    with: { value: "nuclei_count" }
    out: { plot: "osi.figure.panel/1" }
  - id: "nuclei"
    op: "imager.batch/1"
    foreach: "images"
    in: { image: "inputs.images" }
    with: { mode: "segment", min_area: 12.5 }
    out: { per_image: "osi.records/1" }
    resources: { shards: 8, cpus: 8, mem_gb: 1.5, time_min: 30 }
outputs: ["figure.page"]
"#;

fn draft() -> String {
    RECIPE.replace("NATIVE", "null")
}
fn pack(
    id: &str,
    version: &str,
    tools: &[(&str, &str, Option<bool>, Value)],
) -> (String, osi_core::manifest::AppManifest) {
    let tools: Vec<Value> = tools
        .iter()
        .map(|(name, effect, replays, properties)| {
            let mut tool = json!({
                "id": format!("{id}.{name}"), "tool": format!("{id}_{name}"), "description": "x",
                "effect": effect, "batchMode": "per_file",
                "inputSchema": {"type": "object", "additionalProperties": false,
                    "properties": properties, "required": ["never_checked_here"]}
            });
            tool["inputSchema"]["properties"]["never_checked_here"] = json!({"type": "string"});
            if let Some(replays) = replays {
                tool["replaysNative"] = json!(replays);
            }
            tool
        })
        .collect();
    let app = json!({
        "schemaVersion": "osi-app.v2", "id": id, "name": id, "version": version, "tier": "A",
        "discipline": "biology", "engineOwner": id, "runtime": "cli",
        "entrypoint": {"command": id, "args": []}, "consumes": [], "produces": [],
        "capabilities": tools, "privacyFloor": "summary_only", "supportedExtensions": [],
        "permissions": {"vaultRead": [], "vaultWrite": [], "networkAllowlist": [], "subprocess": false}
    });
    (id.into(), parse_manifest(app.to_string()).unwrap())
}
fn packs() -> Packs {
    let text = json!({"type": "string"});
    Packs::from([
        pack(
            "imager",
            "0.2.0",
            &[
                (
                    "batch",
                    "compute",
                    None,
                    json!({"image": text, "mode": text, "min_area": {"type": "number"}}),
                ),
                ("publish", "egress", None, json!({"image": text})),
            ],
        ),
        pack(
            "stats",
            "0.3.2",
            &[
                (
                    "nested",
                    "compute",
                    Some(true),
                    json!({"table": text, "value": text}),
                ),
                ("render", "read", Some(false), json!({"plot": text})),
            ],
        ),
    ])
}
fn code(yaml: &str) -> ErrorCode {
    parse_recipe(yaml).unwrap_err().code
}

#[test]
fn draft_parses_and_orders_steps() {
    let recipe = parse_recipe(&draft()).unwrap();
    let ids: Vec<_> = recipe
        .order()
        .unwrap()
        .iter()
        .map(|s| s.id.clone())
        .collect();
    assert_eq!(ids, ["nuclei", "fit", "figure"]);
    assert_eq!(recipe.source_sha256(), sha256_hex(draft()));

    let plan = recipe.plan(&packs()).unwrap();
    let nuclei = &plan.steps[0];
    assert_eq!(
        (nuclei.app.as_str(), nuclei.tool.as_str()),
        ("imager", "imager_batch")
    );
    assert_eq!(nuclei.foreach.as_deref(), Some("image"));
    assert_eq!(nuclei.args["min_area"], 12.5);
    assert_eq!(plan.steps[1].bindings["samples"], Reference::Samples);
    assert_eq!(
        plan.steps[1].bindings["table"],
        Reference::Step {
            step: "nuclei".into(),
            port: "per_image".into()
        }
    );
    assert_eq!(plan.warnings.len(), 1, "{:?}", plan.warnings);
    assert!(plan.warnings[0].contains("imager-hpc"));
}

#[test]
fn independent_steps_keep_written_order() {
    let steps: String = (0..20)
        .rev()
        .map(|i| format!("  - {{id: s{i}, op: a.b/1, in: {{}}, out: {{x: t}}}}\n"))
        .collect();
    let yaml = format!(
        "osi: 1\nproject: {{id: p, title: t}}\nengines: {{}}\ninputs: {{}}\nsteps:\n{steps}outputs: []\n"
    );
    let recipe = parse_recipe(&yaml).unwrap();
    let order: Vec<_> = recipe
        .order()
        .unwrap()
        .iter()
        .map(|s| s.id.clone())
        .collect();
    let written: Vec<_> = (0..20).rev().map(|i| format!("s{i}")).collect();
    assert_eq!(order, written);
}

#[test]
fn ambiguous_yaml_ids_must_be_quoted() {
    let with_id = |id: &str| draft().replace("fit", id);
    for id in [
        "NO",
        "007",
        "1E5",
        "on",
        "1_000",
        "2026-12-23",
        "0x1F",
        "true",
        "null",
        "12",
        "1.5e3",
    ] {
        // A quoted ID is kept exactly as written.
        let key_safe = id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let quoted = with_id(id);
        if key_safe {
            let recipe = parse_recipe(&quoted).unwrap_or_else(|e| panic!("{id}: {e}"));
            assert_eq!(recipe.steps[1].id, id);
        }
        // The same text unquoted is an error, never a silently different ID.
        let plain = quoted.replace(&format!("id: \"{id}\""), &format!("id: {id}"));
        assert_ne!(plain, quoted);
        assert_eq!(code(&plain), InvalidArgument, "{id}");
    }
    let e = parse_recipe(&with_id("NO").replace("id: \"NO\"", "id: NO")).unwrap_err();
    assert!(
        e.message.contains("line 14") && e.message.contains("quote"),
        "{}",
        e.message
    );
    // Map keys, pins and tool arguments follow the same rule.
    for (from, to) in [
        ("imager-hpc:", "NO:"),
        ("imager-hpc:", "1E5:"),
        ("\"0.3.2\"", "0.3"),
        ("\"segment\"", "off"),
        ("12.5", "12:30"),
        ("12.5", "1e5"),
        ("12.5", ".inf"),
        ("12.5", ".nan"),
        ("12.5", "1.0e+999"),
        ("12.5", "99999999999999999999"),
    ] {
        assert_eq!(
            code(&draft().replacen(from, to, 1)),
            InvalidArgument,
            "{to}"
        );
    }
    let recipe = parse_recipe(&draft().replace("12.5", "1.5e-5")).unwrap();
    assert_eq!(recipe.steps[2].params["min_area"], 1.5e-5);
}

#[test]
fn unsafe_yaml_features_are_rejected() {
    for (from, to) in [
        ("osi: 1", "osi: 1\nosi: 1"),
        ("osi: 1", "osi: 2"),
        ("osi: 1", "osi: \"1\""),
        ("osi: 1", "osi: &a 1"),
        (
            "{ image: \"inputs.images\" }",
            "{ image: !!str \"inputs.images\" }",
        ),
        ("{ value: \"nuclei_count\" }", "{ <<: {value: \"x\"} }"),
        ("osi: 1", "osi: 1\nextra: 1"),
        ("min_area", "min_area\": [}"),
    ] {
        let yaml = draft().replacen(from, to, 1);
        assert_ne!(yaml, draft());
        assert_eq!(code(&yaml), InvalidArgument, "{to}");
    }
    assert_eq!(code(&format!("{}---\nosi: 1\n", draft())), InvalidArgument);
    assert_eq!(code(&"[".repeat(5000)), InvalidArgument);
    assert_eq!(code(&" ".repeat(1024 * 1024 + 1)), InvalidArgument);
    assert_eq!(code(""), InvalidArgument);
}

#[test]
fn graph_errors_are_found() {
    // Loop over the port, so replacing its source tests only the graph.
    let base = draft().replace("foreach: \"images\"", "foreach: \"image\"");
    parse_recipe(&base).unwrap();
    for (from, to, expected) in [
        ("image: \"inputs.images\"", "image: \"fit.plot\"", "cycle"),
        (
            "image: \"inputs.images\"",
            "image: \"nuclei.per_image\"",
            "cycle",
        ),
        (
            "\"nuclei.per_image\"",
            "\"nuclei.per_imge\"",
            "Unknown reference",
        ),
        (
            "[\"figure.page\"]",
            "[\"figure.none\"]",
            "Unknown reference",
        ),
        ("[\"figure.page\"]", "[\"inputs.images\"]", "step outputs"),
        ("samples: \"samples.csv\"", "", "Unknown reference"),
        ("id: \"figure\"", "id: \"fit\"", "duplicate"),
        ("id: \"figure\"", "id: \"inputs\"", "reserved"),
        ("value: \"nuclei_count\"", "table: \"nuclei_count\"", "both"),
        ("foreach: \"image\"", "foreach: \"plates\"", "foreach"),
        ("foreach: \"image\"", "", "shards"),
        ("\"samples.csv\"", "\"/etc/passwd\"", "path"),
        ("\"Raw/batch1/osi-refs.json\"", "\"../secret\"", "path"),
        ("\"Stats/template.json\"", "\".osi/x\"", "path"),
    ] {
        let yaml = base.replacen(from, to, 1);
        assert_ne!(yaml, base, "{from}");
        let e = parse_recipe(&yaml).unwrap_err();
        assert!(e.message.contains(expected), "{to}: {}", e.message);
    }
    let typo = parse_recipe(&draft().replace("\"nuclei.per_image\"", "\"nuclei.per_imge\""));
    assert_eq!(typo.unwrap_err().did_you_mean, ["nuclei.per_image"]);
}

#[test]
fn packs_decide_what_can_replay() {
    let plan = |from: &str, to: &str| {
        let yaml = draft().replacen(from, to, 1);
        assert_ne!(yaml, draft(), "{from}");
        parse_recipe(&yaml).unwrap().plan(&packs())
    };
    let native = "with: { mode: \"segment\", min_area: 12.5 }";
    let with_native = format!("{native}\n    native: {{ path: \"a.json\", sha256: null }}");
    for (from, to, expected) in [
        // replaysNative absent, then false.
        (native, with_native.as_str(), ReplayUnsupported),
        (
            "where: \"desktop\"",
            "native: { path: \"a.json\", sha256: null }",
            ReplayUnsupported,
        ),
        ("stats: \"0.3.2\"", "stats: \"0.3.3\"", ReplayUnsupported),
        ("imager.batch/1", "imager.batch/2", ReplayUnsupported),
        ("imager.batch/1", "imager.bach/1", NotFound),
        ("imager.batch/1", "other.batch/1", NotFound),
        (native, "with: { mod: \"segment\" }", UnknownArgument),
        (native, "with: { mode: 3 }", InvalidArgument),
        (
            "op: \"imager.batch/1\"\n    foreach: \"images\"\n    in: { image: \"inputs.images\" }\n    with: { mode: \"segment\", min_area: 12.5 }",
            "op: \"imager.publish/1\"\n    foreach: \"images\"\n    in: { image: \"inputs.images\" }",
            ApprovalRequired,
        ),
    ] {
        assert_eq!(plan(from, to).unwrap_err().code, expected, "{to}");
    }
    let typo = plan("imager.batch/1", "imager.bach/1").unwrap_err();
    assert_eq!(typo.did_you_mean, ["imager.batch"]);
    let unpinned = plan("stats: \"0.3.2\", ", "").unwrap();
    assert!(
        unpinned
            .warnings
            .iter()
            .any(|w| w.contains("stats is not pinned"))
    );
}

fn project() -> (TempDir, Vault, Recipe) {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path().join("my project")).unwrap();
    vault.write_atomic("Stats/template.json", b"{}").unwrap();
    let yaml = RECIPE.replace("NATIVE", &format!("\"{}\"", sha256_hex("{}")));
    vault.write_atomic("osi.yaml", yaml.as_bytes()).unwrap();
    (dir, vault, parse_recipe(&yaml).unwrap())
}

#[test]
fn locked_check_needs_a_matching_hash() {
    let (_dir, vault, recipe) = project();
    recipe.check_locked(&vault).unwrap();
    let draft = parse_recipe(&draft()).unwrap();
    assert_eq!(
        draft.check_locked(&vault).unwrap_err().code,
        ReplayUnsupported
    );
    assert!(draft.compile(Target::Cli, &packs(), &vault).is_err());
    vault.write_atomic("Stats/template.json", b"{ }").unwrap();
    assert_eq!(
        recipe.check_locked(&vault).unwrap_err().code,
        ReplayUnsupported
    );
    assert!(recipe.compile(Target::Cli, &packs(), &vault).is_err());
    fs::remove_file(vault.root().join("Stats/template.json")).unwrap();
    assert_eq!(recipe.check_locked(&vault).unwrap_err().code, NotFound);
}

#[test]
fn changed_fields_cannot_reach_a_script() {
    let (_dir, vault, recipe) = project();
    let mut bad = recipe.clone();
    bad.project.id = "x\ntouch pwned".into();
    assert!(bad.compile(Target::Cli, &packs(), &vault).is_err());
    let mut bad = recipe.clone();
    bad.steps[0].id = "$(touch pwned)".into();
    assert!(bad.compile(Target::Slurm, &packs(), &vault).is_err());
    let direct: Recipe = serde_json::from_value(serde_json::to_value(&recipe).unwrap()).unwrap();
    assert!(direct.plan(&packs()).is_err());
}

#[test]
fn slurm_refuses_work_that_needs_the_desktop() {
    let (_dir, vault, recipe) = project();
    let mut fit_on_desktop = recipe.clone();
    fit_on_desktop.steps[1].place = Place::Desktop;
    fit_on_desktop.steps[0].place = Place::Any;
    let e = fit_on_desktop
        .compile(Target::Slurm, &packs(), &vault)
        .unwrap_err();
    assert!(e.message.contains("desktop-only"), "{}", e.message);
    let compiled = recipe.compile(Target::Slurm, &packs(), &vault).unwrap();
    assert_eq!(compiled.omitted, ["figure"]);
}

/// Run the exported scripts against stand-ins that log their arguments.
#[cfg(unix)]
mod scripts {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, path::Path, process::Command};

    fn stub(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/bash\n{body}")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fn setup(target: Target) -> (TempDir, Vault, Compiled) {
        let (dir, vault, recipe) = project();
        let compiled = recipe.compile(target, &packs(), &vault).unwrap();
        for (name, text) in &compiled.files {
            assert!(!text.contains("pwned"), "{name}");
            vault.write_atomic(name, text.as_bytes()).unwrap();
        }
        let log = dir.path().join("log");
        // Fails on the step named in $FAIL.
        stub(
            &dir.path().join("openscienceinfra"),
            &format!(
                "echo \"osi $PWD|$OSI_VAULT_ROOT|$*\" >> '{}'\n[[ -z \"$FAIL\" || \"$*\" != *\"--step=$FAIL\"* ]] || exit 7\n",
                log.display()
            ),
        );
        stub(
            &dir.path().join("sbatch"),
            &format!(
                "printf 'sbatch' >> '{0}'; printf ' [%s]' \"$@\" >> '{0}'; echo >> '{0}'\n\
                 n=$(grep -c ^sbatch '{0}'); echo \"$((100 + n));cluster\"\n",
                log.display()
            ),
        );
        (dir, vault, compiled)
    }
    fn run(
        dir: &TempDir,
        program: &str,
        script: &Path,
        env: &[(&str, &str)],
    ) -> (Option<i32>, Vec<String>) {
        let path = format!(
            "{}:/usr/bin:/bin:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap()
        );
        let log = dir.path().join("log");
        let _ = fs::remove_file(&log);
        let status = Command::new(program)
            .arg(script)
            .current_dir(dir.path())
            .env("PATH", path)
            .env_remove("OSI_BIN")
            .envs(env.iter().copied())
            .output()
            .unwrap()
            .status;
        let text = fs::read_to_string(&log).unwrap_or_default();
        (status.code(), text.lines().map(str::to_owned).collect())
    }
    fn step(vault: &Vault, rest: &str) -> String {
        format!(
            "osi {0}|{0}|recipe run osi.yaml --offline --locked --step={rest}",
            vault.root().display()
        )
    }

    #[test]
    fn cli_and_python_run_every_step_in_order_and_stop_on_failure() {
        for (target, program, file) in [
            (Target::Cli, "bash", "compiled/run.sh"),
            (Target::Python, "python3", "compiled/run.py"),
        ] {
            let (dir, vault, _) = setup(target);
            let script = vault.root().join(file);
            let all = [
                step(&vault, "nuclei --shard=0/1"),
                step(&vault, "fit"),
                step(&vault, "figure"),
            ];
            assert_eq!(run(&dir, program, &script, &[]), (Some(0), all.to_vec()));
            assert_eq!(
                run(&dir, program, &script, &[("FAIL", "fit")]),
                (Some(7), all[..2].to_vec())
            );
            // Editing the recipe after export stops the script before any step.
            let mut yaml = fs::read(vault.root().join("osi.yaml")).unwrap();
            yaml.push(b'\n');
            fs::write(vault.root().join("osi.yaml"), yaml).unwrap();
            assert_eq!(run(&dir, program, &script, &[]), (Some(1), vec![]));
            assert!(!dir.path().join("pwned").exists() && !vault.root().join("pwned").exists());
        }
    }

    #[test]
    fn slurm_submits_an_array_with_dependencies() {
        let (dir, vault, compiled) = setup(Target::Slurm);
        let names: Vec<_> = compiled.files.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "compiled/01-nuclei.sbatch",
                "compiled/02-fit.sbatch",
                "compiled/submit.sh"
            ]
        );
        let (code, log) = run(&dir, "bash", &vault.root().join("compiled/submit.sh"), &[]);
        assert_eq!(code, Some(0));
        assert_eq!(log, [
            format!("osi {0}|{0}|recipe check osi.yaml --locked", vault.root().display()),
            "sbatch [--parsable] [--job-name=osi-nuclei] [--array=0-7] [--cpus-per-task=8] [--mem=1536M] [--time=30] [--output=.osi/logs/%x-%A_%a.log] [compiled/01-nuclei.sbatch]".into(),
            "sbatch [--parsable] [--job-name=osi-fit] [--dependency=afterok:101] [--kill-on-invalid-dep=yes] [--output=.osi/logs/%x-%j.log] [compiled/02-fit.sbatch]".into(),
        ]);
        assert!(vault.root().join(".osi/logs").is_dir());

        // SLURM runs a spooled copy, so the script must not rely on its own location.
        let spool = dir.path().join("slurm_script");
        fs::copy(vault.root().join("compiled/01-nuclei.sbatch"), &spool).unwrap();
        let root = vault.root().to_str().unwrap();
        let task = [("SLURM_SUBMIT_DIR", root), ("SLURM_ARRAY_TASK_ID", "3")];
        assert_eq!(
            run(&dir, "bash", &spool, &task),
            (Some(0), vec![step(&vault, "nuclei --shard=3/8")])
        );
        let (code, log) = run(&dir, "bash", &spool, &[]);
        assert!(code != Some(0) && log.is_empty(), "needs SLURM's variables");
    }

    /// Cluster homes often link to scratch, and `Vault::new` refuses a linked root.
    #[test]
    fn scripts_use_the_real_path_of_a_linked_project() {
        for (target, program, file) in [
            (Target::Cli, "bash", "compiled/run.sh"),
            (Target::Python, "python3", "compiled/run.py"),
            (Target::Slurm, "bash", "compiled/submit.sh"),
            (Target::Slurm, "bash", "compiled/02-fit.sbatch"),
        ] {
            let (dir, vault, _) = setup(target);
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(vault.root(), &link).unwrap();
            let env = [("SLURM_SUBMIT_DIR", link.to_str().unwrap())];
            let (code, log) = run(&dir, program, &link.join(file), &env);
            assert_eq!(code, Some(0), "{file}");
            let real = format!("osi {0}|{0}|", vault.root().display());
            assert!(log[0].starts_with(&real), "{file}: {}", log[0]);
        }
    }
}

#[test]
fn inspect_recipe_verifies_dag_order_bindings_pins_calibration_and_design() {
    let mut test_packs = packs();
    // Add a spatial imaging pack requiring `um_per_px` calibration and an inferential stats pack reporting pValue
    let cal_pack = parse_manifest(
        json!({
            "schemaVersion": "osi-app.v2",
            "id": "cytocount",
            "name": "CytoCount",
            "version": "2.5.0",
            "tier": "A",
            "discipline": "biology",
            "engineOwner": "cytocount",
            "runtime": "web-wasm",
            "entrypoint": { "command": "node", "args": [] },
            "consumes": [{ "type": "image/tiff", "requires": ["um_per_px"] }],
            "produces": ["osi.table/1"],
            "capabilities": [{
                "id": "cytocount.analyze_slide",
                "tool": "cytocount_analyze_slide",
                "description": "Count cells",
                "effect": "compute",
                "batchMode": "per_file",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "image_path": { "type": "string" },
                        "viability_available": { "type": "boolean" },
                        "um_per_px": { "type": "number", "exclusiveMinimum": 0 }
                    }
                }
            }],
            "privacyFloor": "summary_only",
            "supportedExtensions": [".tif"],
            "permissions": { "vaultRead": [], "vaultWrite": [], "networkAllowlist": [], "subprocess": false }
        })
        .to_string(),
    )
    .unwrap();
    test_packs.insert("cytocount".into(), cal_pack);

    let sig_pack = parse_manifest(
        json!({
            "schemaVersion": "osi-app.v2",
            "id": "sigcurve",
            "name": "SigCurve",
            "version": "0.3.2",
            "tier": "A",
            "discipline": "analysis",
            "engineOwner": "sigcurve",
            "runtime": "mcp-stdio",
            "entrypoint": { "command": "node", "args": [] },
            "consumes": [{ "type": "text/csv", "requires": [] }],
            "produces": ["osi.table/1"],
            "capabilities": [{
                "id": "sigcurve.run_hypothesis_test",
                "tool": "run_hypothesis_test",
                "description": "Inferential hypothesis test",
                "effect": "compute",
                "batchMode": "single",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "table": { "type": "string" },
                        "method": { "type": "string" }
                    }
                },
                "outputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "pValue": { "type": "number" }
                    }
                }
            }],
            "privacyFloor": "summary_only",
            "supportedExtensions": [".csv"],
            "permissions": { "vaultRead": [], "vaultWrite": [], "networkAllowlist": [], "subprocess": false }
        })
        .to_string(),
    )
    .unwrap();
    test_packs.insert("sigcurve".into(), sig_pack);

    // 1. Valid multi-step recipe (declared out-of-order, with `app@version` + `@sha256:` pin,
    //    `${step.output}` interpolation, explicit calibration `um_per_px`, and `samples: design.json`)
    let valid_digest = "a".repeat(64);
    let valid_yaml = format!(
        r#"
osi: 1
project: {{ id: "assay-dag", title: "Assay Preflight" }}
samples: "Stats/design.json"
engines:
  cytocount: "2.5.0@sha256:{valid_digest}"
  sigcurve: "sigcurve@0.3.2"
inputs:
  slides: {{ type: "image/tiff", refs: "Raw/slides/osi-refs.json" }}
steps:
  - id: "stats_step"
    op: "sigcurve.run_hypothesis_test/1"
    in: {{ table: "${{count_step.counts}}" }}
    with: {{ method: "welch_t" }}
    out: {{ summary: "osi.table/1" }}
  - id: "count_step"
    op: "cytocount.analyze_slide/1"
    foreach: "slides"
    in: {{ image_path: "inputs.slides" }}
    with: {{ viability_available: true, um_per_px: 0.325 }}
    out: {{ counts: "osi.table/1" }}
outputs: ["stats_step.summary"]
"#
    );
    let ok_report = inspect_recipe(&valid_yaml, &test_packs);
    assert!(ok_report.ok, "expected ok report, got {:?}", ok_report.findings);
    assert!(ok_report.acyclic);
    assert_eq!(ok_report.execution_order, ["count_step", "stats_step"]);
    assert!(ok_report.steps_missing_calibration.is_empty());
    assert!(ok_report.steps_missing_design.is_empty());
    let human = format_recipe_inspection_human(&ok_report);
    assert!(human.contains("[PASS]") && human.contains("count_step -> stats_step"));

    // Also supports JSON-formatted recipe identically
    let valid_json = json!({
        "osi": 1,
        "project": { "id": "json-dag", "title": "JSON Recipe" },
        "samples": "Stats/design.json",
        "engines": { "cytocount": "2.5.0", "sigcurve": "0.3.2" },
        "inputs": { "slides": { "type": "image/tiff", "refs": "Raw/slides/osi-refs.json" } },
        "steps": [
            {
                "id": "count_step",
                "op": "cytocount.analyze_slide/1",
                "in": { "image_path": "inputs.slides" },
                "with": { "viability_available": true, "um_per_px": 0.5 },
                "out": { "counts": "osi.table/1" }
            },
            {
                "id": "stats_step",
                "op": "sigcurve.run_hypothesis_test/1",
                "in": { "table": "count_step.counts" },
                "with": { "method": "welch_t" },
                "out": { "summary": "osi.table/1" }
            }
        ],
        "outputs": ["stats_step.summary"]
    })
    .to_string();
    let json_report = inspect_recipe(&valid_json, &test_packs);
    assert!(json_report.ok && json_report.format == "json");

    // 2. Defective recipe collecting MULTIPLE findings in a single pass:
    //    - Duplicate step ID ("dup_step")
    //    - DAG cycle (cycle_a <-> cycle_b via `${cycle_b.out_b}`)
    //    - Unresolved `${count_step.missing_port}` variable binding (with didYouMean -> `count_step.counts`)
    //    - Malformed engine digest pin (`cytocount: "2.5.0@sha256:NOT_HEX"` and `sigcurve: "latest"`)
    //    - Missing calibration on `cytocount.analyze_slide`
    //    - Missing study design (`samples` omitted) on `sigcurve.run_hypothesis_test`
    let bad_yaml = r#"
osi: 1
project: { id: "broken-dag", title: "Broken Preflight" }
engines:
  cytocount: "2.5.0@sha256:NOT_HEX"
  sigcurve: "latest"
inputs:
  slides: { type: "image/tiff", refs: "Raw/slides/osi-refs.json" }
steps:
  - id: "count_step"
    op: "cytocount.analyze_slide/1"
    in: { image_path: "inputs.slides" }
    with: { viability_available: true }
    out: { counts: "osi.table/1" }
  - id: "dup_step"
    op: "imager.batch/1"
    in: { image: "inputs.slides" }
    out: { r: "osi.records/1" }
  - id: "dup_step"
    op: "imager.batch/1"
    in: { image: "inputs.slides" }
    out: { r: "osi.records/1" }
  - id: "stats_step"
    op: "sigcurve.run_hypothesis_test/1"
    in: { table: "${count_step.coutns}" }
    out: { summary: "osi.table/1" }
  - id: "cycle_a"
    op: "imager.batch/1"
    in: { image: "inputs.slides" }
    with: { mode: "${cycle_b.out_b}" }
    out: { out_a: "osi.records/1" }
  - id: "cycle_b"
    op: "imager.batch/1"
    in: { image: "cycle_a.out_a" }
    out: { out_b: "osi.records/1" }
outputs: ["stats_step.summary"]
"#;
    let bad_report = inspect_recipe(bad_yaml, &test_packs);
    assert!(!bad_report.ok);
    assert!(!bad_report.acyclic);
    assert_eq!(bad_report.duplicate_step_ids, ["dup_step"]);
    assert_eq!(bad_report.cycle_steps, ["cycle_a", "cycle_b"]);
    assert_eq!(bad_report.unresolved_bindings, ["${count_step.coutns}"]);
    assert_eq!(bad_report.steps_missing_calibration, ["count_step"]);
    assert_eq!(bad_report.steps_missing_design, ["stats_step"]);

    let codes: Vec<&str> = bad_report.findings.iter().map(|f| f.code.as_str()).collect();
    for expected_code in [
        "INVALID_ENGINE_PIN",
        "DUPLICATE_STEP_ID",
        "UNRESOLVED_VARIABLE_BINDING",
        "MISSING_CALIBRATION_INPUT",
        "MISSING_DESIGN_INPUT",
        "DAG_CYCLE_DETECTED",
    ] {
        assert!(
            codes.contains(&expected_code),
            "missing finding code {expected_code} in {codes:?}"
        );
    }
    let unresolved_finding = bad_report
        .findings
        .iter()
        .find(|f| f.code == "UNRESOLVED_VARIABLE_BINDING")
        .unwrap();
    assert_eq!(unresolved_finding.did_you_mean, Some("count_step.counts".into()));
}
