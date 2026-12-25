//! Lane 3: hash-locked `uv` environments and the forms built from a manifest.

use osi_core::manifest::{AppManifest, parse_manifest};
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::{ErrorCode, canonical::sha256_hex};
use osi_supervisor::{
    InputWidget, ResultViewer, UvLock, UvPlan, UvRunner, UvRunnerSpec, build_auto_ui_descriptor,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const HASH: &str = "sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn runner(dir: &Path, tier: PrivacyTier) -> UvRunner {
    UvRunner {
        uv: find_uv().unwrap_or_else(|| "uv".into()),
        envs_dir: dir.join("envs"),
        cwd: dir.to_path_buf(),
        privacy: PrivacyShield::new(tier),
        cache_dir: Some(dir.join("cache")),
    }
}

fn find_uv() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    std::env::split_paths(&std::env::var_os("PATH")?)
        .chain([home.join(".local/bin")])
        .map(|dir| dir.join("uv"))
        .find(|p| p.is_file())
}

/// A checkout next to this repository, or `None` with a notice when this machine has none.
fn sibling(env: &str, relative: &str) -> Option<PathBuf> {
    let dir = std::env::var_os(env).map_or_else(|| repo().join(relative), PathBuf::from);
    if dir.is_dir() {
        return Some(dir);
    }
    eprintln!("skipped: no checkout at {} (set {env})", dir.display());
    None
}

fn plan_requirements(text: &str) -> osi_core::Result<UvPlan> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("requirements.txt");
    fs::write(&file, text).unwrap();
    runner(dir.path(), PrivacyTier::SummaryOnly).plan(&UvRunnerSpec::new(
        UvLock::Requirements { file },
        vec!["tool.py".into()],
    ))
}

fn write_project(dir: &Path, packages: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.9\"\n",
    )
    .unwrap();
    fs::write(
        dir.join("uv.lock"),
        format!(
            "version = 1\nrevision = 3\nrequires-python = \">=3.9\"\n\n{packages}\n\
             [[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\n"
        ),
    )
    .unwrap();
}

fn plan_project(packages: &str) -> osi_core::Result<UvPlan> {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    write_project(&project, packages);
    runner(dir.path(), PrivacyTier::SummaryOnly).plan(&UvRunnerSpec::new(
        UvLock::Project { dir: project },
        vec!["tool.py".into()],
    ))
}

fn locked(source: &str, files: &str) -> String {
    format!("[[package]]\nname = \"attrs\"\nversion = \"26.1.0\"\nsource = {source}\n{files}\n")
}

#[test]
fn requirements_plan_forces_hashes_and_wheels() {
    let text = format!(
        "# made by uv\nattrs[tests]==26.1.0 ; python_version >= '3.9' \\\n    --hash={HASH} \\\n    --hash={HASH}\n    # via demo\nsix==1.17.0 --hash={HASH}\n"
    );
    let plan = plan_requirements(&text).unwrap();
    assert_eq!(plan.package_count, 2);
    assert_eq!(plan.lock_sha256, sha256_hex(text.as_bytes()));
    let sync = plan.build[1].args.join(" ");
    assert!(
        sync.starts_with("pip sync --require-hashes --only-binary :all: --no-config"),
        "{sync}"
    );
    assert!(!sync.contains("--offline"));
    assert!(plan.entry.program.starts_with(&plan.environment_dir));

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("requirements.txt");
    fs::write(&file, &text).unwrap();
    let mut spec = UvRunnerSpec::new(UvLock::Requirements { file }, vec!["tool.py".into()]);
    let offline = runner(dir.path(), PrivacyTier::StrictOffline)
        .plan(&spec)
        .unwrap();
    assert!(offline.build[1].args.contains(&"--offline".to_owned()));
    // Planning must not touch the disk.
    assert!(!dir.path().join("envs").exists());

    let runner = runner(dir.path(), PrivacyTier::SummaryOnly);
    spec.expected_lock_sha256 = Some(plan.lock_sha256.clone());
    assert!(runner.plan(&spec).is_ok());
    spec.expected_lock_sha256 = Some("0".repeat(64));
    assert_eq!(
        runner.plan(&spec).unwrap_err().code,
        ErrorCode::SignatureVerificationFailed
    );
    spec.expected_lock_sha256 = None;
    for key in [
        "UV_INDEX_URL",
        "pip_index_url",
        "PYTHONPATH",
        "LD_PRELOAD",
        "PATH",
    ] {
        spec.env = [(key.to_owned(), "x".to_owned())].into();
        assert_eq!(
            runner.plan(&spec).unwrap_err().code,
            ErrorCode::InvalidArgument,
            "{key}"
        );
    }
    spec.env.clear();
    spec.python_version = Some("3.12; rm".into());
    assert_eq!(
        runner.plan(&spec).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[test]
fn unlocked_requirements_are_refused() {
    use ErrorCode::{InvalidArgument, SignatureVerificationFailed};
    let short = "sha256:abcd";
    for (text, code) in [
        ("attrs==26.1.0".to_owned(), SignatureVerificationFailed),
        (
            format!("attrs==26.1.0 --hash={short}"),
            SignatureVerificationFailed,
        ),
        (
            format!("attrs==26.1.0 --hash=md5:{}", "a".repeat(32)),
            SignatureVerificationFailed,
        ),
        // One good entry does not cover its neighbour.
        (
            format!("attrs==26.1.0 --hash={HASH}\nsix==1.17.0"),
            SignatureVerificationFailed,
        ),
        (format!("attrs --hash={HASH}"), InvalidArgument),
        (format!("attrs>=26.1.0 --hash={HASH}"), InvalidArgument),
        (format!("attrs==26.* --hash={HASH}"), InvalidArgument),
        (format!("attrs===26.1.0 --hash={HASH}"), InvalidArgument),
        (format!("attrs==26.1.0,<27 --hash={HASH}"), InvalidArgument),
        (
            format!("attrs @ https://example.org/a==1.whl --hash={HASH}"),
            InvalidArgument,
        ),
        (format!("./local==1.0 --hash={HASH}"), InvalidArgument),
        (
            format!("attrs==26.1.0 --hash={HASH} --config-settings=x"),
            InvalidArgument,
        ),
        ("-r other.txt".to_owned(), InvalidArgument),
        ("-e .".to_owned(), InvalidArgument),
        (
            format!("--index-url https://example.org/simple\nattrs==26.1.0 --hash={HASH}"),
            InvalidArgument,
        ),
        // Loop 9 [P1-8] regressions: tab/marker/control-char pip-flag injections MUST fail closed
        (
            format!(
                "numpy==1.26.4 ; python_version > '0'\t--extra-index-url=https://evil.example --hash={HASH}"
            ),
            InvalidArgument,
        ),
        (
            format!("numpy==1.26.4 ;-f https://evil.example --hash={HASH}"),
            InvalidArgument,
        ),
        (
            format!("numpy==1.26.4 ; -i https://evil.example --hash={HASH}"),
            InvalidArgument,
        ),
        (
            format!("numpy==1.26.4 ; --find-links=https://evil.example --hash={HASH}"),
            InvalidArgument,
        ),
        (
            format!("numpy==1.26.4\x0b--extra-index-url=https://evil.example --hash={HASH}"),
            InvalidArgument,
        ),
        (
            format!("numpy==1.26.4 ; evil_var == '1' --hash={HASH}"),
            InvalidArgument,
        ),
        (
            format!("numpy==1.26.4 ; 'unclosed --hash={HASH}"),
            InvalidArgument,
        ),
        ("# nothing here\n\n".to_owned(), InvalidArgument),
    ] {
        assert_eq!(plan_requirements(&text).unwrap_err().code, code, "{text}");
    }
}

#[test]
fn project_plan_is_frozen_offline_and_never_builds() {
    let index = "{ registry = \"https://pypi.org/simple\" }";
    let wheel = format!(
        "wheels = [{{ url = \"https://files.pythonhosted.org/a.whl\", hash = \"{HASH}\", size = 1 }}]"
    );
    let plan = plan_project(&locked(index, &wheel)).unwrap();
    assert_eq!(plan.package_count, 1);
    let args = &plan.build[0].args;
    assert_eq!(args[0], "sync");
    for flag in [
        "--frozen",
        "--offline",
        "--no-build",
        "--no-install-project",
        "--no-config",
    ] {
        assert!(args.iter().any(|a| a == flag), "{flag}");
    }

    use ErrorCode::{InvalidArgument, SignatureVerificationFailed};
    let unhashed = "wheels = [{ url = \"https://files.pythonhosted.org/a.whl\", size = 1 }]";
    let mixed = format!("sdist = {{ url = \"https://files.pythonhosted.org/a.tar.gz\" }}\n{wheel}");
    for (packages, code) in [
        (locked(index, unhashed), SignatureVerificationFailed),
        (locked(index, &mixed), SignatureVerificationFailed),
        (locked(index, ""), SignatureVerificationFailed),
        (
            locked("{ git = \"https://github.com/a/b?rev=1#2\" }", ""),
            SignatureVerificationFailed,
        ),
        (
            locked("{ url = \"https://example.org/a.whl\" }", &wheel),
            SignatureVerificationFailed,
        ),
        (
            locked("{ editable = \"../other\" }", ""),
            SignatureVerificationFailed,
        ),
        (
            locked("{ registry = \"http://pypi.org/simple\" }", &wheel),
            InvalidArgument,
        ),
        (
            locked("{ registry = \"/tmp/wheels\" }", &wheel),
            InvalidArgument,
        ),
        // Loop 9 [P1-8] regressions: TOML array-of-tables `[[package.wheels]]` without hash,
        // non-HTTPS wheel/sdist URLs, and local path wheels MUST fail closed!
        (
            format!(
                "[[package]]\nname = \"attrs\"\nversion = \"26.1.0\"\nsource = {index}\n\
                 sdist = {{ url = \"https://files.pythonhosted.org/a.tar.gz\", hash = \"{HASH}\" }}\n\
                 [[package.wheels]]\nurl = \"https://files.pythonhosted.org/unhashed.whl\"\nsize = 1\n"
            ),
            SignatureVerificationFailed,
        ),
        (
            format!(
                "[[package]]\nname = \"attrs\"\nversion = \"26.1.0\"\nsource = {index}\n\
                 [[package.wheels]]\nurl = \"http://files.pythonhosted.org/cleartext.whl\"\nhash = \"{HASH}\"\n"
            ),
            InvalidArgument,
        ),
        (
            format!(
                "[[package]]\nname = \"attrs\"\nversion = \"26.1.0\"\nsource = {index}\n\
                 [[package.wheels]]\npath = \"../evil.whl\"\nhash = \"{HASH}\"\n"
            ),
            SignatureVerificationFailed,
        ),
    ] {
        assert_eq!(
            plan_project(&packages).unwrap_err().code,
            code,
            "{packages}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let spec = UvRunnerSpec::new(
        UvLock::Project {
            dir: dir.path().into(),
        },
        vec!["tool.py".into()],
    );
    let missing = runner(dir.path(), PrivacyTier::SummaryOnly)
        .plan(&spec)
        .unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);

    // Malicious [tool.uv] index override in pyproject.toml MUST be rejected!
    let evil_proj = dir.path().join("evil_pyproject");
    write_project(&evil_proj, &locked(index, &wheel));
    fs::write(
        evil_proj.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n[tool.uv]\nextra-index-url = [\"https://evil.example/simple\"]\n",
    )
    .unwrap();
    let evil_err = runner(dir.path(), PrivacyTier::SummaryOnly)
        .plan(&UvRunnerSpec::new(
            UvLock::Project { dir: evil_proj },
            vec!["tool.py".into()],
        ))
        .unwrap_err();
    assert_eq!(evil_err.code, ErrorCode::InvalidArgument);
}

#[test]
fn real_uv_builds_the_locked_environment_and_runs_the_tool() {
    if find_uv().is_none() {
        eprintln!("skipped: uv is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let runner = runner(dir.path(), PrivacyTier::StrictOffline);
    let script = "import json, os, sys; print(json.dumps({'prefix': sys.prefix, 'env': sorted(os.environ), 'cwd': os.getcwd()}))";
    let python = vec!["-c".to_owned(), script.to_owned()];
    let limit = Duration::from_secs(60);

    let project = dir.path().join("project");
    write_project(&project, "");
    let file = dir.path().join("requirements.txt");
    // Pinned and hashed, but its marker never applies, so nothing has to be downloaded.
    fs::write(
        &file,
        format!("attrs==26.1.0 ; python_version < '3' --hash={HASH}\n"),
    )
    .unwrap();

    for lock in [
        UvLock::Project {
            dir: project.clone(),
        },
        UvLock::Requirements { file },
    ] {
        let mut spec = UvRunnerSpec::new(lock, python.clone());
        spec.env.insert("LABSTYLE_STRICT".into(), "1".into());
        let plan = runner.plan(&spec).unwrap();
        let out = runner.run(&spec, None, limit).unwrap();
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
        let seen: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        let prefix = Path::new(seen["prefix"].as_str().unwrap())
            .canonicalize()
            .unwrap();
        assert_eq!(
            prefix,
            plan.environment_dir.join("venv").canonicalize().unwrap()
        );
        let env: BTreeSet<_> = seen["env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(env.contains("LABSTYLE_STRICT") && env.contains("OSI_STRICT_OFFLINE"));
        assert!(
            !env.contains("CARGO_MANIFEST_DIR"),
            "parent environment leaked"
        );
    }
    let left: BTreeSet<_> = fs::read_dir(&project)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        left,
        ["pyproject.toml".into(), "uv.lock".into()].into(),
        "project was modified"
    );

    // A locked package that is not in the cache cannot be fetched offline.
    let wheel = format!(
        "wheels = [{{ url = \"https://files.pythonhosted.org/packages/attrs-26.1.0-py3-none-any.whl\", hash = \"{HASH}\", size = 1 }}]"
    );
    let package = locked("{ registry = \"https://pypi.org/simple\" }", &wheel);
    write_project(&project, &package);
    let lock = fs::read_to_string(project.join("uv.lock")).unwrap();
    fs::write(
        project.join("uv.lock"),
        format!("{lock}dependencies = [{{ name = \"attrs\" }}]\n"),
    )
    .unwrap();
    let err = runner
        .run(
            &UvRunnerSpec::new(UvLock::Project { dir: project }, python),
            None,
            limit,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::SubprocessError);
}

#[test]
fn lab_skills_checkout_is_hash_locked_both_ways() {
    let Some(root) = sibling("OSI_LAB_SKILLS_ROOT", "../lab-skills") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let runner = runner(dir.path(), PrivacyTier::StrictOffline);
    assert!(
        root.join("uv.lock").is_file(),
        "lab-skills must ship uv.lock"
    );
    assert!(root.join("lab_skills/__main__.py").is_file());
    for lock in [
        UvLock::Project { dir: root.clone() },
        UvLock::Requirements {
            file: root.join("requirements.txt"),
        },
    ] {
        let plan = runner
            .plan(&UvRunnerSpec::new(
                lock,
                vec!["-m".into(), "lab_skills".into()],
            ))
            .unwrap();
        assert!(plan.package_count > 8, "{}", plan.package_count);
    }
}

fn manifest(path: &Path) -> AppManifest {
    parse_manifest(fs::read(path).unwrap()).unwrap()
}

#[test]
fn lab_skills_manifest_gives_a_form_per_script() {
    let app = manifest(&repo().join("packs/lab-skills/osi-app.json"));
    assert_eq!(
        (app.id.as_str(), app.runtime.as_str()),
        ("lab-skills", "uv-python")
    );
    let ui = build_auto_ui_descriptor(&app);
    assert_eq!(ui, build_auto_ui_descriptor(&app));
    assert_eq!(ui.forms.len(), app.capabilities.len());
    assert!(!ui.read_only, "lab-skills writes Stats and Figures");

    let gel = ui.forms.iter().find(|f| f.tool == "gel_quant").unwrap();
    let names: Vec<_> = gel
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.widget, f.required))
        .collect();
    assert_eq!(
        names,
        [
            ("config", InputWidget::Text, true),
            ("compare", InputWidget::Text, false),
            ("image", InputWidget::ImageRoiLanes, false),
            ("no_plots", InputWidget::Toggle, false),
            ("outdir", InputWidget::File, false),
        ]
    );
    let viewers: Vec<_> = gel.results.iter().map(|r| (r.viewer, r.blinded)).collect();
    assert_eq!(
        viewers,
        [
            (ResultViewer::Table, false),
            (ResultViewer::ContactSheet, true)
        ]
    );
}

#[test]
fn sequence_pack_gets_a_read_only_form_and_elevates_on_write_or_egress() {
    let mut app: AppManifest = serde_json::from_value(serde_json::json!({
        "schemaVersion": "osi-app.v2",
        "id": "seq-inspector",
        "name": "Sequence Inspector",
        "version": "0.1.0",
        "tier": "C",
        "discipline": "biology",
        "engineOwner": "seq-inspector",
        "runtime": "uv-python",
        "entrypoint": { "command": "seq-inspector", "args": [], "env": {}, "cwdMode": "vault" },
        "consumes": [{ "type": "text/plain" }],
        "produces": ["osi.table/1"],
        "supportedExtensions": [".fa", ".fasta"],
        "privacyFloor": "summary_only",
        "permissions": {
            "vaultRead": ["Raw/**"],
            "vaultWrite": [],
            "networkAllowlist": [],
            "subprocess": false
        },
        "capabilities": [
            {
                "id": "seq.inspect",
                "tool": "inspect",
                "description": "Inspect a FASTA file.",
                "effect": "compute",
                "batchMode": "single",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["bundle_path", "fasta_path"],
                    "properties": {
                        "bundle_path": { "type": "string", "x-osi-widget": "file" },
                        "fasta_path": { "type": "string", "x-osi-widget": "sequence-editor" }
                    }
                },
                "outputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": { "rows": { "type": "array", "items": { "type": "object" } } }
                }
            }
        ]
    }))
    .unwrap();
    let ui = build_auto_ui_descriptor(&app);
    assert!(ui.read_only);
    let form = ui.forms.iter().find(|f| f.capability_id == "seq.inspect").unwrap();
    let fields: Vec<_> = form
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.widget, f.by_path))
        .collect();
    assert_eq!(
        fields,
        [
            ("bundle_path", InputWidget::File, true),
            ("fasta_path", InputWidget::SequenceEditor, true)
        ]
    );
    assert_eq!(form.results[0].viewer, ResultViewer::Table);
    assert!(!form.requires_approval && !form.requires_confirmed_design);

    let mut writes = app.clone();
    writes.permissions["vaultWrite"] = serde_json::json!(["Stats/**"]);
    assert!(!build_auto_ui_descriptor(&writes).read_only);
    app.capabilities[0].effect = "egress".into();
    let sends = build_auto_ui_descriptor(&app);
    assert!(!sends.read_only && sends.forms[0].requires_approval);
}

#[test]
fn every_pack_gets_complete_forms_without_a_default_scale() {
    let mut widgets = BTreeSet::new();
    let mut p_value_tools = BTreeSet::new();
    for entry in fs::read_dir(repo().join("packs")).unwrap() {
        let path = entry.unwrap().path().join("osi-app.json");
        if !path.is_file() {
            continue;
        }
        let mut app = manifest(&path);
        // A manifest that tries to default the scale must not get its way.
        for cap in &mut app.capabilities {
            for name in ["um_per_px", "px_per_um"] {
                if let Some(p) = cap.input_schema["properties"].get_mut(name) {
                    p["default"] = 1.0.into();
                }
            }
        }
        for (form, cap) in build_auto_ui_descriptor(&app)
            .forms
            .iter()
            .zip(&app.capabilities)
        {
            let declared = cap.input_schema["properties"].as_object().unwrap();
            assert_eq!(form.fields.len(), declared.len(), "{}", cap.id);
            for field in &form.fields {
                widgets.insert(field.widget);
                assert!(
                    !field.calibration || field.schema.get("default").is_none(),
                    "{}",
                    cap.id
                );
            }
            if form.requires_confirmed_design {
                p_value_tools.insert(cap.id.clone());
            }
        }
    }
    for widget in [
        InputWidget::PlateMap,
        InputWidget::ImageRoiLanes,
        InputWidget::SequenceEditor,
    ] {
        assert!(widgets.contains(&widget), "{widget:?}");
    }
    for id in [
        "sigcurve.run_anova_reml",
        "sigcurve.run_hypothesis_test",
        "flowcyto.cohort_stats",
    ] {
        assert!(p_value_tools.contains(id), "{id}");
    }
}
