//! Lane 2 against a real child process that speaks the full protocol over a Unix socket.
#![cfg(unix)]

use osi_core::ErrorCode;
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_supervisor::{SidecarManager, SidecarSpec, is_pid_alive};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::{TempDir, tempdir};

const CHEM: &str = "chem-rdkit-sidecar";
const ANALYZE: &str = "analyze_molecule";

struct Lab {
    tmp: TempDir,
    manager: SidecarManager,
}

fn mock_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mock_sidecar.py")
}

fn lab_with(mode: &str, edit: impl FnOnce(&mut SidecarSpec)) -> Lab {
    let tmp = tempdir().unwrap();
    let mut spec = SidecarSpec::chem_rdkit("python3");
    spec.args = vec!["-u".into(), mock_script().to_string_lossy().into_owned()];
    let state = tmp.path().join("crashed").to_string_lossy().into_owned();
    spec.env = [
        ("MOCK_MODE".into(), mode.into()),
        ("MOCK_STATE".into(), state),
    ]
    .into();
    edit(&mut spec);
    let privacy = PrivacyShield::new(PrivacyTier::StrictOffline);
    let mut manager = SidecarManager::new(tmp.path().join("run"), tmp.path(), privacy);
    manager.register(spec).unwrap();
    Lab { tmp, manager }
}

impl Lab {
    fn smiles(&self, smiles: &str) -> osi_core::Result<Value> {
        self.manager
            .call(CHEM, ANALYZE, &json!({"smiles": smiles}), None)
    }
    fn restarts(&self) -> u32 {
        self.manager.status(CHEM).unwrap().restarts
    }
    fn pid(&self) -> Option<u32> {
        self.manager.status(CHEM).unwrap().pid
    }
}

fn kill(pid: u32) {
    // SAFETY: signals a process this test started.
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
}

fn assert_gone(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    // A killed orphan stays a zombie until init reaps it, so look at its state as well.
    let running = || {
        is_pid_alive(pid)
            && std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .is_ok_and(|o| !o.stdout.is_empty() && !o.stdout.starts_with(b"Z"))
    };
    while running() {
        assert!(Instant::now() < deadline, "process {pid} survived");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_call_reaches_the_sidecar_and_the_process_is_reused() {
    let lab = lab_with("", |spec| {
        spec.env
            .insert("OSI_IPC_SOCKET".into(), "/tmp/elsewhere".into());
    });
    assert_eq!(lab.pid(), None, "nothing starts before the first call");
    let first = lab.smiles("OCC").unwrap();
    assert_eq!(first["hill_formula"], "C2H6O");
    assert_eq!(first["pid"], lab.pid().unwrap());
    // Only the declared environment arrives, and strict offline is part of it.
    assert_eq!(first["env"]["OSI_STRICT_OFFLINE"], "1");
    assert_ne!(first["env"]["OSI_IPC_SOCKET"], "/tmp/elsewhere");

    let coords = lab
        .manager
        .call(CHEM, "coordgen_2d", &json!({"smiles": "OCC"}), None)
        .unwrap();
    assert_eq!(coords["coords"].as_array().unwrap().len(), 3);
    assert_eq!(lab.smiles("OCC").unwrap()["pid"], first["pid"]);
    assert_eq!(lab.restarts(), 0);

    // Socket and key live only as long as the handshake.
    let run = lab.tmp.path().join("run");
    assert_eq!(
        std::fs::metadata(&run).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(std::fs::read_dir(&run).unwrap().count(), 0);
}

#[test]
fn a_missed_deadline_kills_the_call_and_the_next_one_works() {
    let lab = lab_with("", |_| {});
    let stuck = lab.smiles("OCC").unwrap()["pid"].as_u64().unwrap() as u32;
    let started = Instant::now();
    let limit = Some(Duration::from_millis(300));
    let err = lab
        .manager
        .call(CHEM, ANALYZE, &json!({"smiles": "HANG"}), limit)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::JobTimeout);
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(3),
        "{took:?}"
    );
    assert_gone(stuck);
    assert_eq!(lab.smiles("OCC").unwrap()["hill_formula"], "C2H6O");
    assert_eq!(lab.restarts(), 1);
}

#[test]
fn a_waiting_caller_has_a_deadline_too() {
    let lab = lab_with("", |_| {});
    lab.smiles("OCC").unwrap();
    std::thread::scope(|scope| {
        let slow = scope.spawn(|| {
            let limit = Some(Duration::from_millis(1500));
            lab.manager
                .call(CHEM, ANALYZE, &json!({"smiles": "HANG"}), limit)
        });
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        let limit = Some(Duration::from_millis(200));
        let err = lab
            .manager
            .call(CHEM, ANALYZE, &json!({"smiles": "C"}), limit)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::JobTimeout);
        assert!(started.elapsed() < Duration::from_millis(1000));
        assert_eq!(
            slow.join().unwrap().unwrap_err().code,
            ErrorCode::JobTimeout
        );
    });
}

#[test]
fn a_killed_sidecar_restarts_and_serves_the_next_request() {
    let lab = lab_with("", |_| {});
    let first = lab.smiles("OCC").unwrap()["pid"].as_u64().unwrap() as u32;
    kill(first);
    let second = lab.smiles("OCC").unwrap();
    assert_eq!(second["hill_formula"], "C2H6O");
    assert_ne!(second["pid"], first);
    assert_eq!(lab.restarts(), 1);
}

#[test]
fn a_crash_during_a_call_is_retried_once_only_where_that_is_safe() {
    let lab = lab_with("", |_| {});
    assert_eq!(lab.smiles("CRASH-ONCE").unwrap()["hill_formula"], "C2H6O");
    assert_eq!(lab.restarts(), 1);

    let lab = lab_with("", |spec| {
        spec.methods.iter_mut().for_each(|m| m.idempotent = false)
    });
    let err = lab.smiles("CRASH-ONCE").unwrap_err();
    assert_eq!(err.code, ErrorCode::SubprocessError);
    assert!(
        err.executed,
        "the caller must know that the work may have happened"
    );
    assert_eq!(lab.restarts(), 0);
}

#[test]
fn restarts_are_bounded_until_someone_resets_the_sidecar() {
    let lab = lab_with("", |spec| spec.max_restarts = 2);
    // Start, crash, restart, crash; then restart, crash, and the limit.
    assert!(lab.smiles("CRASH").is_err());
    assert_eq!(lab.restarts(), 1);
    assert!(lab.smiles("CRASH").is_err());
    assert_eq!(lab.restarts(), 2);
    let err = lab.smiles("OCC").unwrap_err();
    assert_eq!(err.code, ErrorCode::SubprocessError);
    assert!(err.message.contains("restarts"), "{}", err.message);
    assert_eq!((lab.restarts(), lab.pid()), (2, None));

    lab.manager.reset(CHEM).unwrap();
    assert_eq!(lab.smiles("OCC").unwrap()["hill_formula"], "C2H6O");
}

#[test]
fn a_sidecar_without_the_right_key_is_refused() {
    let lab = lab_with("wrong-key", |_| {});
    let err = lab.smiles("OCC").unwrap_err();
    assert_eq!(err.code, ErrorCode::SignatureVerificationFailed);
    assert_eq!(lab.pid(), None);
}

/// Authentication is mutual: the same script leaves when the host cannot prove itself.
#[test]
fn the_sidecar_refuses_a_host_without_the_right_key() {
    use std::io::{BufRead, BufReader, Write};
    let tmp = tempdir().unwrap();
    let (socket, key) = (tmp.path().join("s"), tmp.path().join("k"));
    std::fs::write(&key, "11".repeat(32)).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let child = std::process::Command::new("python3")
        .arg(mock_script())
        .env("OSI_IPC_SOCKET", &socket)
        .env("OSI_IPC_KEY_FILE", &key)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    writeln!(stream, "{}", json!({"serverNonce": "ab", "serverPid": 1})).unwrap();
    let mut reply = String::new();
    BufReader::new(stream.try_clone().unwrap())
        .read_line(&mut reply)
        .unwrap();
    assert!(reply.contains("clientMac"));
    writeln!(stream, "{}", json!({"serverMac": "00".repeat(32)})).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not hold the key"));
}

#[test]
fn a_sidecar_that_never_connects_does_not_block_the_caller() {
    let lab = lab_with("exit", |_| {});
    let started = Instant::now();
    assert_eq!(
        lab.smiles("OCC").unwrap_err().code,
        ErrorCode::SubprocessError
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    let lab = lab_with("silent", |spec| {
        spec.start_timeout = Duration::from_millis(300)
    });
    let started = Instant::now();
    assert_eq!(lab.smiles("OCC").unwrap_err().code, ErrorCode::JobTimeout);
    assert!(started.elapsed() < Duration::from_secs(3));

    let lab = lab_with("", |spec| spec.command = "/nonexistent/chem".into());
    assert_eq!(lab.smiles("OCC").unwrap_err().code, ErrorCode::NotBuilt);
}

#[test]
fn dropping_the_manager_ends_the_whole_process_group() {
    let lab = lab_with("", |_| {});
    let result = lab.smiles("HELPER").unwrap();
    let pids = ["pid", "helper_pid"].map(|k| result[k].as_u64().unwrap() as u32);
    assert!(pids.iter().all(|p| is_pid_alive(*p)));
    drop(lab.manager);
    pids.into_iter().for_each(assert_gone);
}

#[test]
fn requests_and_results_follow_the_contract() {
    let lab = lab_with("", |_| {});
    let code = |method: &str, params: Value| {
        lab.manager
            .call(CHEM, method, &params, None)
            .unwrap_err()
            .code
    };
    assert_eq!(code("exec", json!({})), ErrorCode::NotFound);
    assert_eq!(
        code(ANALYZE, json!({"smile": "C"})),
        ErrorCode::UnknownArgument
    );
    assert_eq!(
        code("coordgen_2d", json!({})),
        ErrorCode::MissingRequiredArgument
    );
    assert_eq!(code(ANALYZE, json!({})), ErrorCode::InvalidArgument);
    assert_eq!(
        code(ANALYZE, json!({"smiles": "C", "molblock": "x"})),
        ErrorCode::InvalidArgument
    );
    assert_eq!(lab.pid(), None, "an invalid request starts nothing");

    let err = lab.smiles("BAD").unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(!err.message.contains("private.mol"), "{}", err.message);
    let healthy = lab.pid();
    assert!(healthy.is_some(), "a refusal is not a crash");
    assert_eq!(
        lab.smiles("WRONG-SHAPE").unwrap_err().code,
        ErrorCode::SubprocessError
    );
    assert_eq!(lab.pid(), healthy);
    assert_eq!(
        lab.smiles("WRONG-ID").unwrap_err().code,
        ErrorCode::SubprocessError
    );
    assert_eq!(lab.pid(), None);
    let unknown = lab
        .manager
        .call("other", ANALYZE, &json!({}), None)
        .unwrap_err();
    assert_eq!(unknown.code, ErrorCode::NotFound);
}

#[test]
fn every_predefined_sidecar_has_a_closed_contract() {
    let tmp = tempdir().unwrap();
    let mut manager = SidecarManager::new(tmp.path(), tmp.path(), PrivacyShield::default());
    let specs = [
        SidecarSpec::chem_rdkit("/nonexistent"),
        SidecarSpec::pixelogy_hpc("/nonexistent"),
        SidecarSpec::figsmith_cli("/nonexistent"),
        SidecarSpec::flowcyto_native_core("/nonexistent"),
    ];
    let names: Vec<&str> = specs.iter().map(|s| s.name).collect();
    assert_eq!(
        names,
        [CHEM, "pixelogy-hpc", "figsmith-cli", "flowcyto-native-core"]
    );
    for spec in specs {
        manager.register(spec).unwrap();
    }
    assert!(
        manager
            .register(SidecarSpec::chem_rdkit("/nonexistent"))
            .is_err()
    );

    let code = |name: &str, method: &str, params: Value| {
        manager.call(name, method, &params, None).unwrap_err().code
    };
    // The scale is never assumed.
    let quantify = |params| code("pixelogy-hpc", "quantify", params);
    assert_eq!(
        quantify(json!({"path": "Raw/a.tif"})),
        ErrorCode::MissingRequiredArgument
    );
    assert_eq!(
        quantify(json!({"path": "Raw/a.tif", "um_per_px": 0})),
        ErrorCode::InvalidArgument
    );
    // Valid arguments get as far as the missing binary.
    let good = json!({"path": "Raw/a.tif", "um_per_px": 0.325});
    assert_eq!(quantify(good), ErrorCode::NotBuilt);
    for path in ["../x.fcs", "/etc/passwd", "Raw/../../x", ".osi/key"] {
        let got = code(
            "flowcyto-native-core",
            "summarize_fcs",
            json!({"path": path}),
        );
        assert_eq!(got, ErrorCode::PathTraversal, "{path}");
    }
    let unseeded = json!({"path": "Raw/a.fcs", "channels": ["CD3"], "clusters": 10});
    let got = code("flowcyto-native-core", "run_flowsom", unseeded);
    assert_eq!(got, ErrorCode::MissingRequiredArgument);
}
