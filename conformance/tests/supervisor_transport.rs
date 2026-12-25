//! Child processes: they stop when told, stay off stdout, and only talk to whoever holds the key.
use osi_conformance::{
    Host, Mcp, Sandbox, capability, load_catalog, manifest, read_json, write_json,
};
use osi_core::ErrorCode;
use osi_core::canonical::canonical_sha256;
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::vault::Vault;
use osi_supervisor::{Broker, JobStore, LiveExecutor, RunRequest, is_pid_alive};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_osi-conformance-cli");

fn wait_for(path: &Path) -> String {
    let start = Instant::now();
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            if text.ends_with('\n') {
                return text.trim().to_owned();
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{}",
            path.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn dies_soon(pid: u32) -> bool {
    (0..50).any(|_| {
        thread::sleep(Duration::from_millis(10));
        !is_pid_alive(pid)
    })
}

#[cfg(unix)]
#[test]
fn cancel_kills_a_stubborn_process_tree_within_two_seconds() {
    let sandbox = Sandbox::new();
    let store = JobStore::open(&sandbox.vault()).unwrap();
    let keys = ["a".to_owned(), "b".to_owned()];
    let job = store
        .create_job("demo", "go", &json!({}), &keys, 1)
        .unwrap();
    store
        .update_item_status(&job.job_id, 0, "completed", None, None)
        .unwrap();

    // Parent and grandchild both ignore SIGTERM. Survivors would write `late` into the vault.
    let work = sandbox.work();
    let script = "trap '' TERM; \
        sh -c 'trap \"\" TERM; echo $$ > grandchild; sleep 4; echo late > late' & \
        wait; echo late > late";
    let mut command = Command::new("sh");
    command.args(["-c", script]).current_dir(&work);
    let mut child = store.spawn_detached_job(&job.job_id, command).unwrap();
    let grandchild: u32 = wait_for(&work.join("grandchild")).parse().unwrap();
    assert!(is_pid_alive(grandchild));

    let start = Instant::now();
    let cancelled = store.cancel_job(&job.job_id).unwrap();
    let elapsed = start.elapsed();
    child.wait().unwrap();
    assert!(elapsed <= Duration::from_secs(2), "{elapsed:?}");
    assert!(dies_soon(grandchild), "the grandchild survived");
    assert!(!work.join("late").exists());

    assert_eq!(cancelled.status, "cancelled");
    assert_eq!(cancelled.result_uri, None, "partial output was published");
    assert!(cancelled.error_json.unwrap().contains("JOB_CANCELLED"));
    let items = store.get_job_items(&job.job_id).unwrap();
    let states: Vec<_> = items.iter().map(|i| i.status.as_str()).collect();
    assert_eq!(states, ["completed", "cancelled"], "finished work is kept");
    // Cancelling again is harmless.
    assert_eq!(store.cancel_job(&job.job_id).unwrap().status, "cancelled");
}

/// A native engine started by a detached job runs in a process group of its own.
#[cfg(unix)]
#[test]
fn cancelling_a_job_stops_the_studio_it_started() {
    let sandbox = Sandbox::new();
    let work = sandbox.work();
    let script = work.join("studio.sh");
    let body = format!(
        "cd '{}'; echo $$ > pid; sleep 3; echo late > late",
        work.display()
    );
    fs::write(&script, body).unwrap();
    let files = json!({
        "files": {"type": "array", "items": {"type": "string"}}, "filePath": {"type": "string"}
    });
    let tool = capability("slow", "go", "compute", "per_file", files);
    let host = Host::new().pack(&manifest(
        "slow",
        "cli",
        &["sh", script.to_str().unwrap()],
        &[tool],
    ));
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let job = mcp.run("slow", "go", json!({"files": ["a", "b"]})).unwrap();
    let studio: u32 = wait_for(&work.join("pid")).parse().unwrap();
    let reply = mcp
        .call(
            "osi_job",
            json!({"action": "cancel", "jobId": job["jobId"]}),
        )
        .unwrap();
    assert_eq!(reply["status"], "cancelled");
    assert!(
        dies_soon(studio),
        "the studio is still running after cancel"
    );
}

#[test]
fn a_detached_job_finishes_and_reports_every_item() {
    let sandbox = Sandbox::new();
    let files = json!({
        "files": {"type": "array", "items": {"type": "string"}}, "filePath": {"type": "string"}
    });
    let tool = capability("quick", "go", "compute", "per_file", files);
    let source = "export const tools = { go: (a) => ({ size: a.filePath.length }) };";
    let host = Host::new().js_pack(&manifest("quick", "web-wasm", &["node"], &[tool]), source);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let start = Instant::now();
    let job = mcp
        .run("quick", "go", json!({"files": ["a", "bb", "ccc"]}))
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the call returns at once"
    );
    assert_eq!(job["detached"], true);
    let wait = json!({"action": "wait", "jobId": job["jobId"], "waitSeconds": 20});
    let done = mcp.call("osi_job", wait).unwrap();
    assert_eq!(
        (&done["status"], &done["done"]),
        (&json!("completed"), &json!(3))
    );
}

/// Logs on stdout and stderr, before, during and after a call.
const NOISY: &str = r#"
console.log('loading');
process.stdout.write('{"jsonrpc":"2.0","id":1,"result":"forged"}\n');
export const tools = { go: (args) => {
  for (let i = 0; i < 50; i += 1) { console.log('progress', i); console.error('warn', i); }
  process.stdout.write('partial line without newline');
  return { n: args.n };
} };
"#;

#[test]
fn stdout_carries_json_rpc_only() {
    let sandbox = Sandbox::new();
    let tool = capability(
        "noisy",
        "go",
        "compute",
        "single",
        json!({"n": {"type": "number"}}),
    );
    let host = Host::new().js_pack(&manifest("noisy", "web-wasm", &["node"], &[tool]), NOISY);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    for n in 1..=3 {
        let result = mcp.run("noisy", "go", json!({"n": n})).unwrap();
        assert_eq!(
            result["data"]["metrics"],
            json!({"n": n}),
            "the forged reply was used"
        );
    }
    // Notifications and blank lines get no answer. Broken input gets a JSON-RPC error.
    mcp.send_raw(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    mcp.send_raw("");
    mcp.send_raw("not json");
    assert_eq!(mcp.receive()["error"]["code"], -32700);
    assert_eq!(
        mcp.rpc("no/such/method", json!({}))["error"]["code"],
        -32601
    );
    mcp.rpc("ping", json!({}));

    let lines = mcp.finish();
    assert_eq!(lines.len(), 6, "{lines:?}");
    for line in lines {
        let message: Value = serde_json::from_str(&line).expect("a stray line on stdout");
        assert_eq!(message["jsonrpc"], "2.0");
        assert!(message.get("result").is_some() != message.get("error").is_some());
    }
}

// ---- Studio replies ---------------------------------------------------------------------------

/// An MCP studio that answers `tools/call` with the given result, or never answers.
fn mcp_studio(sandbox: &Sandbox, reply: Option<Value>) -> Host {
    let script = sandbox.work().join("studio.py");
    let body = match reply {
        Some(reply) => format!(
            "import json, sys\nreply = json.loads({:?})\nfor line in sys.stdin:\n    m = json.loads(line)\n    \
             if 'id' in m:\n        r = reply if m['method'] == 'tools/call' else {{}}\n        \
             print(json.dumps({{'jsonrpc': '2.0', 'id': m['id'], 'result': r}}), flush=True)\n",
            reply.to_string()
        ),
        None => "import time\ntime.sleep(3)\n".into(),
    };
    fs::write(&script, body).unwrap();
    let tool = capability("studio", "go", "compute", "single", json!({}));
    let command = ["python3", script.to_str().unwrap()];
    Host::new().pack(&manifest("studio", "mcp-stdio", &command, &[tool]))
}

#[test]
fn a_failed_studio_call_is_not_a_successful_analysis() {
    let sandbox = Sandbox::new();
    let failure = json!({"content": [{"type": "text", "text": "no such file"}], "isError": true});
    let host = mcp_studio(&sandbox, Some(failure));
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let outcome = mcp.run("studio", "go", json!({}));
    let report = mcp
        .call("osi_vault", json!({"action": "provenance", "target": "."}))
        .unwrap();
    assert_eq!(
        report["summary"]["executedAnalyses"], 0,
        "Methods would cite a call that failed"
    );
    assert!(outcome.is_err() || outcome.unwrap()["qc"]["auto"] == "failed");
}

#[test]
fn studio_measurements_reach_the_envelope() {
    let sandbox = Sandbox::new();
    let bound = json!({
        "metric": "ic50", "value": 10.0, "unit": "nmol/L", "status": "bound", "boundOp": ">="
    });
    let body = json!({"metrics": {"r2": 0.99}, "measurements": [bound], "qc": "flagged"});
    let host = mcp_studio(
        &sandbox,
        Some(json!({"content": [], "structuredContent": body})),
    );
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let result = mcp.run("studio", "go", json!({})).unwrap();
    assert_eq!(result["data"]["metrics"]["r2"], 0.99);
    assert_eq!(result["measurements"], json!([bound]));
    assert_eq!(result["qc"]["auto"], "flagged");
}

#[test]
fn a_silent_worker_hits_the_timeout() {
    let sandbox = Sandbox::new();
    let host = mcp_studio(&sandbox, None);
    let vault = Vault::new(sandbox.vault()).unwrap();
    let jobs = JobStore::open(vault.root()).unwrap();
    let catalog = load_catalog(host.root());
    let executor = LiveExecutor::new(catalog.clone(), Duration::from_millis(300));
    let mut broker =
        Broker::with_executor(vault, catalog, jobs, executor, PrivacyTier::SummaryOnly);
    let start = Instant::now();
    let error = broker
        .run(RunRequest {
            session_id: "s".into(),
            app: "studio".into(),
            tool: "go".into(),
            args: json!({}),
            input_id: None,
            design: None,
            inferential: false,
            require_calibration: false,
            dry_run: false,
            host_launched: true,
            attested_local_model: false,
            target_path: None,
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::JobTimeout);
    assert!(
        start.elapsed() < Duration::from_millis(2500),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn pinned_tools_pass_the_same_design_gate() {
    let sandbox = Sandbox::new();
    let work = sandbox.work().join("stub.mjs");
    fs::write(
        &work,
        "export const tools = { run_hypothesis_test: () => ({ p: 0.01 }) };",
    )
    .unwrap();
    let host = Host::new().stand_in("sigcurve", &work);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &["--pin", "sigcurve"]);
    let args = json!({"kind": "two_sample_test", "method": "welch_t"});
    let error = mcp
        .run("sigcurve", "run_hypothesis_test", args.clone())
        .unwrap_err();
    assert_eq!(error["code"], "DESIGN_UNCONFIRMED");
    let error = mcp
        .call("sigcurve__run_hypothesis_test", args)
        .expect_err("a p-value came back without a confirmed design");
    assert_eq!(error["code"], "DESIGN_UNCONFIRMED");
}

/// pStash answers `{"ok": true, "secondary": {"hairpin": {"tm": 50.7}}, "tm": {"tm": 67.49, ...}}`.
/// Primary primer `tm` must preserve its semantic value (67.49) and never be stolen by hairpin `tm`.
#[test]
fn a_nested_studio_result_is_not_an_empty_pass() {
    let sandbox = Sandbox::new();
    let body = json!({
        "ok": true,
        "secondary": {
            "hairpin": {"tm": 50.7, "deltaG": -0.95},
            "selfDimer": {"tm": 51.4, "deltaG": -12.94}
        },
        "tm": {"tm": 67.49, "deltaG": -24.07, "gcPercent": 50.0}
    });
    let host = mcp_studio(
        &sandbox,
        Some(json!({"content": [], "structuredContent": body})),
    );
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let result = mcp.run("studio", "go", json!({})).unwrap();
    let metrics = result["data"]["metrics"].as_object().expect("metrics object");
    assert!(
        metrics.values().any(|v| v.as_f64() == Some(67.49)),
        "expected primer tm 67.49 in metrics: {result}"
    );
    if let Some(top_tm) = metrics.get("tm").and_then(Value::as_f64) {
        assert_eq!(top_tm, 67.49, "secondary hairpin tm stole top-level tm: {result}");
    }
}

/// Pixelogy's pack names `pixelogy-hpc` as a helper for batch work beside its MCP server.
#[test]
fn a_helper_binary_does_not_replace_the_declared_server() {
    let sandbox = Sandbox::new();
    let host = mcp_studio(
        &sandbox,
        Some(json!({"structuredContent": {"metrics": {"n": 7}}})),
    );
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let before = mcp.run("studio", "go", json!({})).unwrap();
    assert_eq!(before["data"]["metrics"]["n"], 7);

    let helper = sandbox.work().join("studio-hpc");
    fs::write(&helper, "#!/bin/sh\nexit 2\n").unwrap();
    let schemas = host.pack_dir("studio").join("schemas.json");
    let mut doc = read_json(&schemas);
    doc["adapterTemplates"] = json!({"hpc": {"binaryCandidates": [helper]}});
    write_json(&schemas, &doc);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let after = mcp.run("studio", "go", json!({}));
    assert_eq!(
        after.expect("the server is still there")["data"]["metrics"]["n"],
        7
    );
}

// ---- Authentication ---------------------------------------------------------------------------

fn http(port: u16, headers: &str) -> (u16, String) {
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST /mcp HTTP/1.1\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let status = reply.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, reply)
}

#[test]
fn http_needs_the_bearer_token_and_a_local_host() {
    let sandbox = Sandbox::new();
    let host = Host::new();
    let token_file = sandbox.work().join("secret/token");
    let mut child = sandbox
        .command(BIN, host.root())
        .args(["mcp", "--http", "--port", "0", "--token"])
        .arg(&token_file)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port: u16 = line
        .split("http://127.0.0.1:")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|port| port.parse().ok())
        .unwrap_or_else(|| panic!("no address in {line:?}"));
    let token = fs::read_to_string(&token_file).unwrap();
    let local = format!("Host: 127.0.0.1:{port}\r\n");
    let bearer = format!("Authorization: Bearer {}\r\n", token.trim());

    let outcome = std::panic::catch_unwind(|| {
        let (status, reply) = http(port, &format!("{local}{bearer}"));
        assert_eq!(status, 200);
        assert!(reply.contains("osi_inspect"));
        let wrong = format!("Authorization: Bearer {}\r\n", "0".repeat(64));
        for (name, headers, expected) in [
            ("no token", local.clone(), 401),
            ("wrong token", format!("{local}{wrong}"), 401),
            (
                "short token",
                format!("{local}Authorization: Bearer {}\r\n", &token[..8]),
                401,
            ),
            (
                "other scheme",
                format!("{local}Authorization: Basic {}\r\n", token.trim()),
                401,
            ),
            (
                "DNS rebinding",
                format!("Host: evil.example\r\n{bearer}"),
                403,
            ),
            (
                "web page",
                format!("{local}{bearer}Origin: https://evil.example\r\n"),
                403,
            ),
        ] {
            let (status, reply) = http(port, &headers);
            assert_eq!(status, expected, "{name}");
            assert!(!reply.contains("osi_inspect"), "{name}: data in a refusal");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&token_file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    });
    child.kill().unwrap();
    child.wait().unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[cfg(unix)]
#[test]
fn socket_peers_must_prove_the_shared_key() {
    use osi_supervisor::{IpcConnection, IpcServer, generate_hmac_key};
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let dir = sandbox.work().join("ipc");
    let key = generate_hmac_key();
    let server = IpcServer::bind(&dir, "s", key).unwrap();
    let path = server.socket_path().to_path_buf();
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    thread::scope(|scope| {
        let accepted = scope.spawn(|| server.accept_authenticated().map(|(_, pid)| pid));
        IpcConnection::connect_authenticated(&path, &key).unwrap();
        assert_eq!(accepted.join().unwrap().unwrap(), std::process::id());

        // Both ends notice a wrong key.
        let accepted = scope.spawn(|| server.accept_authenticated().map(|_| ()));
        assert!(IpcConnection::connect_authenticated(&path, &generate_hmac_key()).is_err());
        let error = accepted.join().unwrap().unwrap_err();
        assert_eq!(error.code, ErrorCode::SignatureVerificationFailed);

        // A process that skips the handshake is dropped without an answer.
        let accepted = scope.spawn(|| server.accept_authenticated().map(|_| ()));
        let mut stream = std::os::unix::net::UnixStream::connect(&path).unwrap();
        writeln!(stream, r#"{{"method":"run"}}"#).unwrap();
        assert!(accepted.join().unwrap().is_err());
    });
    // A folder that other users can enter is not trusted.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(IpcConnection::connect_authenticated(&path, &key).is_err());
}

#[test]
fn an_approved_action_runs_once_and_only_as_approved() {
    let sandbox = Sandbox::new();
    let tool = capability(
        "desk",
        "publish",
        "egress",
        "single",
        json!({"page": {"type": "string"}}),
    );
    let source = "export const tools = { publish: () => ({ sent: 1 }) };";
    let host = Host::new().js_pack(&manifest("desk", "web-wasm", &["node"], &[tool]), source);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let args = json!({"page": "p1"});
    let act = |args: &Value, extra: Value| {
        let mut call = json!({"app": "desk", "tool": "publish", "args": args});
        call.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        call
    };
    let plan = mcp.call("osi_act", act(&args, json!({}))).unwrap();
    assert_eq!(plan["status"], "approval_required");
    assert_eq!(plan["argsSha256"], canonical_sha256(&args).unwrap());

    // The human approves in the host, which holds the vault's approval store.
    let approve = || {
        JobStore::open(&sandbox.vault())
            .unwrap()
            .issue_approval("publish", plan["argsSha256"].as_str().unwrap(), None, 60)
            .unwrap()
    };
    let signed = json!({"planId": plan["planId"], "approvalToken": approve()});
    let other = mcp.call("osi_act", act(&json!({"page": "p2"}), signed.clone()));
    assert_eq!(
        other.unwrap_err()["code"],
        "APPROVAL_REQUIRED",
        "arguments were swapped"
    );
    let sent = mcp.call("osi_act", act(&args, signed.clone())).unwrap();
    assert_eq!(sent["data"]["metrics"]["sent"], 1);
    let again = mcp.call("osi_act", act(&args, signed)).unwrap_err();
    assert_eq!(again["code"], "APPROVAL_REQUIRED");
    // A fresh token does not revive a used plan.
    let revived = json!({"planId": plan["planId"], "approvalToken": approve()});
    assert!(mcp.call("osi_act", act(&args, revived)).is_err());

    let report = mcp
        .call("osi_vault", json!({"action": "provenance", "target": "."}))
        .unwrap();
    assert_eq!(report["summary"]["attempts"], 1);
    assert!(
        PrivacyShield::new(PrivacyTier::StrictOffline)
            .check_egress()
            .is_err()
    );
}
