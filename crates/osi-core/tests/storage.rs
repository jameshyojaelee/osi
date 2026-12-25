//! Attempt ledger, vault and handoffs. Everything runs in temporary folders.
use osi_core::{
    ErrorCode::*,
    canonical::{canonical_json, sha256_hex},
    handoff::*,
    ledger::*,
    vault::*,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::{TempDir, tempdir};

// ---- Ledger ----

fn attempt(n: usize, status: AttemptStatus) -> Attempt {
    Attempt::new("flowcyto", "stats", &json!({"n": n}), status).unwrap()
}
fn ledger_with(count: usize) -> (TempDir, Ledger, PathBuf) {
    let dir = tempdir().unwrap();
    let ledger = Ledger::new(dir.path());
    for n in 0..count {
        ledger.append(&attempt(n, AttemptStatus::Ok)).unwrap();
    }
    let file = dir.path().join("Ledger/attempts.jsonl");
    (dir, ledger, file)
}

#[test]
fn ledger_links_entries_and_counts_real_runs_only() {
    let (_dir, ledger, file) = ledger_with(0);
    let empty = ledger.generate_methods_summary().unwrap();
    assert_eq!((empty.attempts, empty.executed_analyses), (0, 0));

    use AttemptStatus::{Error, Flagged, Ok, Refused};
    for (n, status) in [Ok, Flagged, Refused, Error].into_iter().enumerate() {
        ledger.append(&attempt(n, status)).unwrap();
    }
    let entries = ledger.verify_chain().unwrap();
    assert_eq!(entries[0].prev_hash, "0".repeat(64));
    assert_eq!(entries[3].prev_hash, entries[2].entry_hash);
    let summary = ledger.generate_methods_summary().unwrap();
    assert_eq!((summary.attempts, summary.executed_analyses), (4, 2));
    assert_eq!(
        (summary.flagged, summary.refused, summary.errors),
        (1, 1, 1)
    );

    // The hash rule from the contract, recomputed without the library's entry type.
    let text = fs::read_to_string(file).unwrap();
    let mut line: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let hash = line.as_object_mut().unwrap().remove("entryHash").unwrap();
    assert_eq!(hash, sha256_hex(canonical_json(&line).unwrap()));
}

#[test]
fn ledger_detects_edits_deletions_insertions_and_reordering() {
    let (_dir, ledger, file) = ledger_with(4);
    let original = fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = original.lines().collect();
    let check = |name: &str, lines: Vec<&str>| {
        fs::write(&file, lines.join("\n") + "\n").unwrap();
        assert!(ledger.verify_chain().is_err(), "{name} was not detected");
        assert!(
            ledger.append(&attempt(9, AttemptStatus::Ok)).is_err(),
            "{name}: a broken chain must not grow"
        );
    };
    let edited = lines[1].replace("\"status\":\"ok\"", "\"status\":\"error\"");
    assert_ne!(edited, lines[1]);
    check("edit", vec![lines[0], &edited, lines[2], lines[3]]);
    check("delete middle", vec![lines[0], lines[2], lines[3]]);
    check("delete first", lines[1..].to_vec());
    check("delete last", lines[..3].to_vec());
    check("reorder", vec![lines[0], lines[2], lines[1], lines[3]]);
    check(
        "insert",
        vec![lines[0], lines[1], lines[1], lines[2], lines[3]],
    );
    let padded = lines[1].replacen('{', "{ ", 1);
    check("respaced", vec![lines[0], &padded, lines[2], lines[3]]);
    let extra = lines[1].replacen('{', "{\"aNote\":1,", 1);
    check("extra field", vec![lines[0], &extra, lines[2], lines[3]]);

    fs::write(&file, &original).unwrap();
    assert_eq!(ledger.verify_chain().unwrap().len(), 4);
}

#[test]
fn ledger_recovers_a_partial_last_line() {
    let (dir, ledger, file) = ledger_with(2);
    let partial = br#"{"app":"flowcyto","seq":3,"trunc"#;
    let mut f = OpenOptions::new().append(true).open(&file).unwrap();
    f.write_all(partial).unwrap();
    drop(f);
    assert!(ledger.verify_chain().is_err());
    let entry = ledger.append(&attempt(3, AttemptStatus::Ok)).unwrap();
    assert_eq!(entry.seq, 3);
    assert_eq!(ledger.verify_chain().unwrap().len(), 3);
    let log = fs::read(dir.path().join("Ledger/.partial_recovery.log")).unwrap();
    assert!(log.starts_with(partial));
}

#[test]
fn ledger_survives_parallel_writers() {
    let (dir, ledger, _) = ledger_with(0);
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                // A separate handle per thread takes its own file lock, like another process.
                let ledger = Ledger::new(dir.path());
                for n in 0..5 {
                    ledger.append(&attempt(n, AttemptStatus::Ok)).unwrap();
                }
            });
        }
    });
    let entries = ledger.verify_chain().unwrap();
    assert!(entries.iter().map(|e| e.seq).eq(1..=30));
}

// ---- Vault ----

/// Reads the environment, so the test below runs it in child processes.
#[test]
fn child_prints_default_root() {
    if std::env::var_os("OSI_TEST_CHILD").is_some() {
        println!("root={}", default_vault_root().display());
    }
}
#[test]
fn default_root_is_osi_vault_in_home_not_documents() {
    let run = |root: Option<&str>| {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "child_prints_default_root", "--nocapture"])
            .env("OSI_TEST_CHILD", "1")
            .env("HOME", "/home/me")
            .env("USERPROFILE", "/home/me")
            .env_remove("OSI_VAULT_ROOT");
        if let Some(root) = root {
            child.env("OSI_VAULT_ROOT", root);
        }
        let text = String::from_utf8(child.output().unwrap().stdout).unwrap();
        let start = text.find("root=").unwrap() + 5;
        text[start..].lines().next().unwrap().to_owned()
    };
    assert_eq!(Path::new(&run(None)), Path::new("/home/me/OSI-Vault"));
    assert_eq!(run(Some("/tmp/elsewhere")), "/tmp/elsewhere");
    assert_eq!(Path::new(&run(Some(""))), Path::new("/home/me/OSI-Vault"));
}

#[test]
fn vault_blocks_traversal_hidden_files_and_links() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path().join("vault")).unwrap();
    vault.write_atomic("Stats/a.csv", b"1").unwrap();
    assert!(vault.resolve_existing("vault://Stats/a.csv").is_ok());
    assert_eq!(
        vault.resolve_existing("Stats/b.csv").unwrap_err().code,
        NotFound
    );
    let long = "a".repeat(256);
    for bad in [
        "",
        ".",
        "..",
        "../x",
        "Stats/../../x",
        "/etc/passwd",
        "Stats//a",
        "Stats\\a",
        ".osi/x",
        "Stats/.hidden",
        "a\0b",
        "a\nb",
        "a ",
        " a",
        "C:/x",
        long.as_str(),
    ] {
        assert_eq!(
            vault.resolve_existing(bad).unwrap_err().code,
            PathTraversal,
            "{bad:?}"
        );
        assert!(vault.write_atomic(bad, b"x").is_err(), "{bad:?}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), "x").unwrap();
        symlink(&outside, vault.root().join("Imaging")).unwrap();
        symlink(outside.join("secret"), vault.root().join("Stats/link")).unwrap();
        for bad in ["Imaging/secret", "Imaging", "Stats/link"] {
            assert_eq!(vault.resolve_existing(bad).unwrap_err().code, PathTraversal);
        }
        assert!(vault.write_atomic("Imaging/new", b"x").is_err());
        assert!(vault.write_atomic("Stats/link", b"x").is_err());
        assert_eq!(fs::read_to_string(outside.join("secret")).unwrap(), "x");
        assert!(!outside.join("new").exists());
        let root_link = dir.path().join("root-link");
        symlink(&outside, &root_link).unwrap();
        assert!(Vault::new(root_link).is_err());
    }
}

#[test]
fn vault_resolves_flat_and_project_layouts() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();
    let root = vault.root().to_owned();
    assert_eq!(vault.project(Some("study")).unwrap_err().code, NotFound);

    let project = vault.init_project("study").unwrap();
    assert_eq!(project.root(), root.join("study"));
    assert_eq!(vault.project(Some("study")).unwrap().root(), project.root());
    assert_eq!(vault.project(None).unwrap().root(), root);
    for (slug, folder) in [
        ("pstash", "Plasmids"),
        ("flowcyto", "Cytometry"),
        ("pixelogy", "Imaging"),
        ("cytocount", "CellCounts"),
        ("bondsmith", "Chemistry"),
        ("sigcurve", "Stats"),
        ("lab-skills", "Stats"),
        ("figsmith", "Figures"),
        ("handoff", "Handoff"),
    ] {
        assert_eq!(
            project.studio_folder(slug).unwrap(),
            root.join("study").join(folder)
        );
        assert!(root.join("study").join(folder).is_dir());
        assert_eq!(vault.studio_folder(slug).unwrap(), root.join(folder));
    }
    assert!(vault.studio_folder("unknown").is_err());
    project.write_atomic("CellCounts/a.csv", b"1").unwrap();
    assert!(
        vault
            .resolve_existing("vault://study/CellCounts/a.csv")
            .is_ok()
    );

    // A folder with only osi.yaml is a project too. Flat iOS vaults resolve to the root.
    vault.write_atomic("other/osi.yaml", b"osi: 1").unwrap();
    assert_eq!(
        vault.project(Some("other")).unwrap().root(),
        root.join("other")
    );
    fs::create_dir(root.join("Plasmids")).unwrap();
    assert_eq!(vault.project(Some("legacy")).unwrap().root(), root);
}

#[test]
fn runs_are_immutable_and_failed_runs_leave_nothing() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();
    let run = json!({"schema": "osi.run/1"});
    let files = BTreeMap::from([("measurements.csv".to_owned(), b"1".to_vec())]);
    let publish = |name: &str, run: &Value, files| vault.publish_run("cytocount", name, run, files);
    let out = publish("2026-12-23_counts_ab12", &run, &files).unwrap();
    assert!(out.join("osi-run.json").is_file() && out.join("measurements.csv").is_file());
    assert!(publish("2026-12-23_counts_ab12", &run, &files).is_err());
    assert!(publish("has.dot", &run, &files).is_err());
    assert!(publish("wrong", &json!({}), &files).is_err());
    let bad = BTreeMap::from([("../x".to_owned(), vec![])]);
    assert!(publish("escape", &run, &bad).is_err());
    let left: Vec<_> = fs::read_dir(dir.path().join("CellCounts"))
        .unwrap()
        .collect();
    assert_eq!(left.len(), 1);
}

#[test]
fn imports_copy_small_files_and_reference_large_ones() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path().join("vault")).unwrap();
    let share = dir.path().join("share");
    fs::create_dir(&share).unwrap();
    fs::write(share.join("small.fcs"), "abc").unwrap();
    fs::File::create(share.join("edge.fcs"))
        .unwrap()
        .set_len(COPY_LIMIT)
        .unwrap();
    fs::File::create(share.join("large.fcs"))
        .unwrap()
        .set_len(COPY_LIMIT + 1)
        .unwrap();
    let config = dir.path().join("machine.yaml");
    fs::write(&config, format!("roots:\n  labshare: {:?}\n", share)).unwrap();
    let roots = MachineRoots::load(&config).unwrap();
    let source = |root: &str, path: &str| LogicalRef {
        root: root.into(),
        path: path.into(),
    };
    let names = ["small.fcs", "edge.fcs", "large.fcs"].map(|n| source("labshare", n));
    let mut refs = vault.import(&roots, "batch1", &names).unwrap();
    assert_eq!(refs[0].sha256.as_deref(), Some(sha256_hex("abc").as_str()));
    assert_eq!(refs[1].state, DigestState::Verified);
    assert_eq!(
        (&refs[2].local_copy, &refs[2].state),
        (&None, &DigestState::Pending)
    );
    let index =
        fs::read_to_string(vault.resolve_existing("Raw/batch1/osi-refs.json").unwrap()).unwrap();
    assert!(
        !index.contains(dir.path().to_str().unwrap()),
        "no absolute paths"
    );

    let large = &mut refs[2];
    large.check(&vault, &roots).unwrap();
    assert_eq!(large.state, DigestState::Verified);
    let mut f = OpenOptions::new()
        .write(true)
        .open(share.join("large.fcs"))
        .unwrap();
    f.write_all(b"changed").unwrap();
    large.check(&vault, &roots).unwrap();
    assert_eq!(large.state, DigestState::Changed);
    fs::remove_file(share.join("large.fcs")).unwrap();
    large.check(&vault, &roots).unwrap();
    assert_eq!(large.state, DigestState::Missing);

    for bad in [
        source("ungranted", "small.fcs"),
        source("labshare", "../vault"),
    ] {
        assert_eq!(
            vault.import(&roots, "batch2", &[bad]).unwrap_err().code,
            PathTraversal
        );
    }
    assert!(!vault.root().join("Raw/batch2").exists());
}

#[test]
fn reviews_are_separate_files() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();
    let a = vault
        .save_review("art1", &json!({"verdict": "accept"}))
        .unwrap();
    let b = vault
        .save_review("art1", &json!({"verdict": "reject"}))
        .unwrap();
    assert_ne!(a, b);
    assert!(a.starts_with(vault.root().join("Reviews/art1")));
}

// ---- Handoff ----

const SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" onload="x()"><path d="M0 0" style="fill:#E69F00"/></svg>"##;

fn envelope(contract: &str, mime: &str, name: &str, bytes: &[u8]) -> HandoffEnvelope {
    let source = sha256_hex("source");
    let mut e =
        HandoffEnvelope::new("sigcurve", "figsmith", contract, mime, name, &source, bytes).unwrap();
    e.label = "Dose profile: A".into();
    e
}

#[test]
fn handoff_v2_round_trip_and_receipt() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();
    let e = envelope(
        "osi.panel.svg/1",
        "image/svg+xml",
        "panel.svg",
        SVG.as_bytes(),
    );
    publish_handoff(&vault, &e, SVG.as_bytes()).unwrap();
    let folder = vault.root().join("Handoff").join(&e.handoff_id);
    assert_eq!(
        fs::read_to_string(folder.join("payload/panel.svg")).unwrap(),
        SVG
    );

    let got = accept_handoff(&vault, &e.handoff_id, "figsmith").unwrap();
    assert!(!got.legacy);
    let clean = String::from_utf8(got.payload).unwrap();
    assert!(clean.contains("#E69F00") && !clean.contains("onload"));
    assert_eq!(Some(sha256_hex(clean)), e.clean_sha256);
    assert_ne!(Some(&e.raw_sha256), e.clean_sha256.as_ref());

    assert_eq!(
        accept_handoff(&vault, &e.handoff_id, "pstash")
            .unwrap_err()
            .code,
        PrivacyDenied
    );
    assert!(record_receipt(&vault, &e.handoff_id, "pstash").is_err());
    let before = fs::read(folder.join("envelope.json")).unwrap();
    let receipt = record_receipt(&vault, &e.handoff_id, "figsmith").unwrap();
    let first = fs::read_to_string(&receipt).unwrap();
    assert_eq!(receipt, folder.join("receipts/figsmith.json"));
    record_receipt(&vault, &e.handoff_id, "figsmith").unwrap();
    assert_eq!(fs::read_to_string(&receipt).unwrap(), first);
    assert_eq!(fs::read(folder.join("envelope.json")).unwrap(), before);
    assert!(
        publish_handoff(&vault, &e, SVG.as_bytes()).is_err(),
        "immutable"
    );
}

#[test]
fn handoff_rejects_bad_payloads_and_manifests() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();
    let csv = envelope("osi.table/1", "text/csv", "t.csv", b"a,b");
    let refused = |change: &dyn Fn(&mut HandoffEnvelope)| {
        let mut e = csv.clone();
        change(&mut e);
        publish_handoff(&vault, &e, b"a,b").is_err()
    };
    assert!(!refused(&|_| ()));
    assert!(refused(&|e| e.raw_sha256 = sha256_hex("other")));
    assert!(refused(&|e| e.size_bytes = 4));
    assert!(refused(&|e| e.file_name = "../t.csv".into()));
    assert!(refused(&|e| e.file_name = "ENVELOPE.json".into()));
    assert!(refused(&|e| e.label = "see /Users/me/t.csv".into()));
    assert!(refused(&|e| e.label = "file:///t.csv".into()));
    assert!(refused(&|e| e.label = "C:/t.csv".into()));
    assert!(refused(&|e| e.payload_contract = "osi.unknown/1".into()));
    assert!(refused(&|e| e.mime_type = "image/svg+xml".into()));
    assert!(refused(&|e| e.handoff_id = "../../x".into()));
    assert!(refused(
        &|e| e.calibration = Some(json!({"status": "refused", "umPerPx": 1.0}))
    ));

    // Lossy or mislabelled figures are refused, not altered.
    let switch = b"<svg xmlns='http://www.w3.org/2000/svg'><switch><path d='M0 0'/></switch></svg>";
    let new = |contract: &str, bytes: &[u8]| {
        let hash = sha256_hex(bytes);
        HandoffEnvelope::new("a", "b", contract, "image/svg+xml", "p.svg", &hash, bytes)
    };
    let error = new("osi.panel.svg/1", switch).unwrap_err();
    assert!(error.message.ends_with("switch"), "{}", error.message);
    let raster = include_bytes!("fixtures/matplotlib_raster.svg");
    let e = new("osi.panel.svg/1", raster).unwrap();
    assert!(publish_handoff(&vault, &e, raster).is_err());
    let e = new("osi.panel.svg-raster/1", raster).unwrap();
    publish_handoff(&vault, &e, raster).unwrap();
    let got = accept_handoff(&vault, &e.handoff_id, "b").unwrap();
    assert!(
        String::from_utf8(got.payload)
            .unwrap()
            .contains("data:image/png;base64,")
    );
}

#[test]
fn handoff_v1_is_read_only_when_v2_is_absent() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let folder = format!("Handoff/{id}");
    // Whitespace, key order and `1.0` differ from RFC 8785. v1 must not be re-hashed.
    let v1 = format!(
        r#"{{ "schemaVersion": 1, "handoffId": "{id}", "fromStudio": "sigcurve", "toStudio": "figsmith",
        "mimeType": "text/csv", "label": "x", "fileName": "t.csv", "sizeBytes": 3,
        "createdAtIso": "2026-01-01T00:00:00Z", "metadata": {{"scale": 1.0}} }}"#
    );
    vault
        .write_atomic(&format!("{folder}/handoff.json"), v1.as_bytes())
        .unwrap();
    vault
        .write_atomic(&format!("{folder}/t.csv"), b"a,b")
        .unwrap();
    let got = accept_handoff(&vault, &id, "figsmith").unwrap();
    assert!(got.legacy);
    assert_eq!(got.payload, b"a,b");
    assert!(accept_handoff(&vault, &id, "pstash").is_err());

    // A corrupt v2 envelope must not fall back to the readable v1 file.
    vault
        .write_atomic(&format!("{folder}/envelope.json"), b"{")
        .unwrap();
    assert!(accept_handoff(&vault, &id, "figsmith").is_err());
}

#[test]
fn handoff_tampering_on_disk_is_detected() {
    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();
    let e = envelope("osi.table/1", "text/csv", "t.csv", b"a,b");
    publish_handoff(&vault, &e, b"a,b").unwrap();
    let folder = vault.root().join("Handoff").join(&e.handoff_id);
    fs::write(folder.join("payload/t.csv"), b"a,c").unwrap();
    assert_eq!(
        accept_handoff(&vault, &e.handoff_id, "figsmith")
            .unwrap_err()
            .code,
        CountMismatch
    );
    fs::write(folder.join("payload/t.csv"), b"a,b").unwrap();
    accept_handoff(&vault, &e.handoff_id, "figsmith").unwrap();
    let pretty = serde_json::to_string_pretty(&e).unwrap();
    fs::write(folder.join("envelope.json"), pretty).unwrap();
    assert!(accept_handoff(&vault, &e.handoff_id, "figsmith").is_err());
}

#[test]
fn ledger_blocks_head_deletion_truncation_and_rollback_suffix_forgery() {
    let (dir, ledger, file) = ledger_with(3);
    let head = dir.path().join("Ledger/.attempts.head");
    assert!(head.is_file());

    // 1. Deleting `.attempts.head` + truncating last line MUST fail closed on verify, recover, & append
    let orig_lines = fs::read_to_string(&file).unwrap();
    let orig_head = fs::read(&head).unwrap();
    let two_lines: Vec<&str> = orig_lines.lines().take(2).collect();
    fs::write(&file, format!("{}\n", two_lines.join("\n"))).unwrap();
    fs::remove_file(&head).unwrap();

    assert!(ledger.verify_chain().is_err(), "deleted .attempts.head went undetected!");
    assert!(
        ledger.recover_and_verify_chain().is_err(),
        "recover_and_verify_chain must fail closed when .attempts.head is missing"
    );
    assert!(
        ledger.append(&attempt(99, AttemptStatus::Ok)).is_err(),
        "append must refuse to recreate a deleted .attempts.head on non-empty ledger"
    );

    // 2. Rolling `.attempts.head` back to seq=2 while 3 valid lines exist MUST fail closed
    let entry2: LedgerEntry = serde_json::from_str(two_lines[1]).unwrap();
    fs::write(&file, &orig_lines).unwrap();
    fs::write(&head, format!("2 {}\n", entry2.entry_hash)).unwrap();
    assert!(
        ledger.verify_chain().is_err(),
        "rollback of .attempts.head with extra trailing lines must be detected"
    );
    assert!(ledger.recover_and_verify_chain().is_err());

    // Restore valid state -> passes cleanly
    fs::write(&head, &orig_head).unwrap();
    assert_eq!(ledger.verify_chain().unwrap().len(), 3);
    assert_eq!(ledger.recover_and_verify_chain().unwrap().len(), 3);
}

fn build_png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = osi_core::svg_firewall::png_crc32(&out[4..]);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

fn build_valid_png_with_text(width: u32, height: u32, text_payload: Option<&[u8]>) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut buf, width, height);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let pixels = vec![0x42u8; (width * height * 3) as usize];
        writer.write_image_data(&pixels).unwrap();
    }
    let Some(txt) = text_payload else {
        return buf;
    };
    // Splice a valid CRC-checked `tEXt` chunk right before `IEND` (last 12 bytes)
    let split = buf.len() - 12;
    let mut with_meta = Vec::from(&buf[..split]);
    with_meta.extend_from_slice(&build_png_chunk(b"tEXt", txt));
    with_meta.extend_from_slice(&buf[split..]);
    with_meta
}

#[test]
fn handoff_png_firewall_strips_phi_chunks_and_rejects_corrupt_crc_apng_and_polyglots() {
    assert_eq!(osi_core::svg_firewall::png_crc32(b"IEND"), 0xae42_6082);

    let dir = tempdir().unwrap();
    let vault = Vault::new(dir.path()).unwrap();

    // 1. Valid PNG containing PHI `tEXt` chunk: `HandoffEnvelope::new` sets `cleanSha256` to the
    //    stripped digest, and `accept_handoff` returns PHI-stripped PNG bytes!
    let phi_png = build_valid_png_with_text(4, 3, Some(b"Comment\0Patient_JaneDoe_MRN8821"));
    assert!(
        phi_png
            .windows(b"MRN8821".len())
            .any(|w| w == b"MRN8821")
    );
    let mut env = envelope("osi.panel.png/1", "image/png", "panel.png", &phi_png);
    assert!(env.clean_sha256.is_some());
    assert_ne!(env.clean_sha256.as_deref(), Some(env.raw_sha256.as_str()));
    env.calibration = Some(json!({
        "status": "measured",
        "umPerPx": 0.5,
        "renderedWidthPx": 4,
        "renderedHeightPx": 3
    }));

    publish_handoff(&vault, &env, &phi_png).unwrap();
    let accepted = accept_handoff(&vault, &env.handoff_id, "figsmith").unwrap();
    assert!(
        !accepted
            .payload
            .windows(b"MRN8821".len())
            .any(|w| w == b"MRN8821"),
        "PHI tEXt chunk leaked through osi.panel.png/1 handoff!"
    );
    assert_eq!(
        Some(sha256_hex(&accepted.payload)),
        env.clean_sha256
    );

    // Mismatched calibration renderedWidthPx vs PNG IHDR is rejected
    let mut bad_cal = env.clone();
    bad_cal.handoff_id = uuid::Uuid::new_v4().to_string();
    bad_cal.calibration = Some(json!({
        "status": "measured",
        "umPerPx": 0.5,
        "renderedWidthPx": 999,
        "renderedHeightPx": 3
    }));
    assert!(publish_handoff(&vault, &bad_cal, &phi_png).is_err());

    // 2. Forged/omitted `cleanSha256` on a PHI-bearing PNG is refused (cannot smuggle raw PHI)
    let mut no_clean = env.clone();
    no_clean.handoff_id = uuid::Uuid::new_v4().to_string();
    no_clean.clean_sha256 = None;
    assert!(publish_handoff(&vault, &no_clean, &phi_png).is_err());

    // 3. Corrupt CRC-32, non-PNG polyglot, trailing bytes after IEND, and APNG `acTL` all fail closed
    let clean_png = build_valid_png_with_text(2, 2, None);
    let mut bad_crc = clean_png.clone();
    let flip_idx = bad_crc.len() - 1;
    bad_crc[flip_idx] ^= 0x01;
    assert!(
        HandoffEnvelope::new(
            "pixelogy",
            "figsmith",
            "osi.panel.png/1",
            "image/png",
            "bad.png",
            &sha256_hex("s"),
            &bad_crc,
        )
        .is_err()
    );

    let mut trailing = clean_png.clone();
    trailing.extend_from_slice(b"<script>alert(1)</script>");
    assert!(osi_core::svg_firewall::sanitize_png(&trailing, 1024 * 1024).is_err());

    let split = clean_png.len() - 12;
    let mut apng = Vec::from(&clean_png[..split]);
    apng.extend_from_slice(&build_png_chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
    apng.extend_from_slice(&clean_png[split..]);
    assert!(osi_core::svg_firewall::sanitize_png(&apng, 1024 * 1024).is_err());
}
