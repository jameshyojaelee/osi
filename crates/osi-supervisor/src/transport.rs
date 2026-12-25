use crate::ipc::{generate_hmac_key, write_key_file_0600};
use crate::jobs::kill_process_group;
use osi_core::privacy::PrivacyShield;
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const MAX_STDERR_LINES: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitOutcome {
    Ok,
    QcFlagged,
    Failed,
}

pub fn map_exit_code(code: i32, exit_map: Option<&BTreeMap<String, String>>) -> ExitOutcome {
    if let Some(map) = exit_map {
        if let Some(mapped) = map.get(&code.to_string()) {
            return match mapped.as_str() {
                "ok" => ExitOutcome::Ok,
                "qc_flagged" => ExitOutcome::QcFlagged,
                _ => ExitOutcome::Failed,
            };
        }
    }
    match code {
        0 => ExitOutcome::Ok,
        4 => ExitOutcome::QcFlagged,
        _ => ExitOutcome::Failed,
    }
}

#[derive(Debug, Clone)]
pub struct ChildSpawnSpec {
    pub command: String,
    pub args: Vec<String>,
    /// Untrusted / manifest-supplied environment variables (strictly filtered by `is_protected_env_key`).
    pub env: BTreeMap<String, String>,
    /// Supervisor-owned environment overrides (e.g. `UV_PROJECT_ENVIRONMENT`, `LABSTYLE_STRICT`,
    /// `PYTHONNOUSERSITE`). Never populated from untrusted pack manifests.
    pub supervisor_env: BTreeMap<String, String>,
    pub cwd: PathBuf,
    pub privacy: PrivacyShield,
}

/// True when an environment variable name is reserved by the OSI supervisor, dynamic linker,
/// language runtime loader, TLS trust store, or network/proxy stack and MUST NOT be overridden
/// by a pack manifest.
pub fn is_protected_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return true;
    }
    upper.starts_with("OSI_")
        || upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("PYTHON")
        || upper.starts_with("UV_")
        || upper.starts_with("PIP_")
        || upper.starts_with("SSL_CERT_")
        || upper.starts_with("GIT_CONFIG")
        || upper.starts_with("NPM_CONFIG_")
        || upper.starts_with("YARN_")
        || upper.starts_with("DENO_")
        || matches!(
            upper.as_str(),
            "NODE_OPTIONS"
                | "NODE_PATH"
                | "NODE_EXTRA_CA_CERTS"
                | "NODE_TLS_REJECT_UNAUTHORIZED"
                | "REQUESTS_CA_BUNDLE"
                | "CURL_CA_BUNDLE"
                | "SSLKEYLOGFILE"
                | "JAVA_TOOL_OPTIONS"
                | "JVM_OPTS"
                | "_JAVA_OPTIONS"
                | "RUBYOPT"
                | "PERL5OPT"
                | "R_PROFILE_USER"
                | "R_ENVIRON_USER"
                | "RUSTC_WRAPPER"
                | "CARGO_HOME"
                | "BUN_OPTIONS"
                | "PATH"
                | "HOME"
                | "USERPROFILE"
                | "TMPDIR"
                | "TEMP"
                | "TMP"
                | "IFS"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "CDPATH"
                | "LABSTYLE_STRICT"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "RES_OPTIONS"
                | "VIRTUAL_ENV"
                | "CONDA_PREFIX"
        )
}

pub(crate) fn build_isolated_command(spec: &ChildSpawnSpec) -> (Command, bool) {
    let mut cmd = Command::new(&spec.command);
    cmd.args(&spec.args);
    cmd.current_dir(&spec.cwd);
    cmd.env_clear();

    for key in ["PATH", "HOME", "USERPROFILE", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    // Untrusted/manifest env: strictly filtered, never permitted to set protected keys.
    for (k, v) in &spec.env {
        if !is_protected_env_key(k) {
            cmd.env(k, v);
        }
    }
    // Supervisor-owned env overrides (only specific runtime isolation keys).
    for (k, v) in &spec.supervisor_env {
        let allowed_supervisor = (k.eq_ignore_ascii_case("LABSTYLE_STRICT") && v == "1")
            || (k == "PYTHONNOUSERSITE" && v == "1")
            || (k == "PYTHONDONTWRITEBYTECODE" && v == "1")
            || (k == "PYTHONSAFEPATH" && v == "1")
            || (k == "UV_PROJECT_ENVIRONMENT" && !v.trim().is_empty());
        if allowed_supervisor {
            cmd.env(k, v);
        }
    }
    // Apply canonical Vault roots and privacy isolation AFTER manifest and supervisor env so
    // nothing can ever override them.
    let vault_root = spec
        .cwd
        .canonicalize()
        .unwrap_or_else(|_| spec.cwd.clone());
    cmd.env("OSI_VAULT_ROOT", &vault_root);
    cmd.env("OSI_VAULT", &vault_root);
    for (k, v) in spec.privacy.child_env() {
        cmd.env(k, v);
    }
    // When already running inside a detached `job-run` process group, keep child processes
    // in the same process group so `osi_job cancel` (-job_pgid) terminates the entire tree.
    let own_pgid = std::env::var_os("OSI_INSIDE_DETACHED_JOB").is_none();
    #[cfg(unix)]
    if own_pgid {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    (cmd, own_pgid)
}

pub(crate) fn sanitize_worker_error(mut err: OsiError) -> OsiError {
    err.message = match err.code {
        ErrorCode::UnknownArgument => "Unrecognized argument".into(),
        ErrorCode::MissingRequiredArgument => "Required argument missing".into(),
        ErrorCode::InvalidArgument => "Argument failed validation".into(),
        ErrorCode::StopAndAsk => "Stop retrying and ask the user for clarification".into(),
        ErrorCode::CalibrationRefused => "Missing, invalid or conflicting spatial calibration".into(),
        ErrorCode::DesignUnconfirmed => "Confirm the experimental design before inference".into(),
        ErrorCode::DesignCrossedConflict => "Nested unit appears in multiple conditions".into(),
        ErrorCode::PrivacyDenied => "Privacy policy denied release".into(),
        ErrorCode::StrictOfflineBlocked => "Strict offline policy blocks this operation".into(),
        ErrorCode::PathTraversal => "Invalid or unconfined path".into(),
        ErrorCode::ApprovalRequired => "Explicit approval required".into(),
        ErrorCode::ReplayUnsupported => "Replay unsupported".into(),
        ErrorCode::CountMismatch => "Processed count mismatch".into(),
        ErrorCode::NoActiveFallback => "Explicit input reference required".into(),
        ErrorCode::JobTimeout => "Child JSON-RPC request timed out".into(),
        ErrorCode::JobCancelled => "Job cancelled by operator".into(),
        ErrorCode::SignatureVerificationFailed => "Signature verification failed".into(),
        ErrorCode::NotBuilt => "Studio binary is not built yet".into(),
        ErrorCode::NotFound => "Resource or tool not found".into(),
        ErrorCode::SubprocessError => "Worker tool execution failed".into(),
    };
    err
}

fn unwrap_mcp_tool_result(val: Value) -> Result<Value> {
    if val.get("isError").and_then(Value::as_bool) == Some(true) {
        let mut err = OsiError::new(ErrorCode::SubprocessError, "Worker tool execution failed");
        err.executed = true;
        return Err(err);
    }
    if let Some(sc) = val.get("structuredContent") {
        if !sc.is_null() {
            return Ok(sc.clone());
        }
    }
    if let Some(items) = val.get("content").and_then(Value::as_array) {
        for item in items {
            if item.get("type").and_then(Value::as_str) == Some("text") {
                if let Some(txt) = item.get("text").and_then(Value::as_str) {
                    if let Ok(parsed) = serde_json::from_str::<Value>(txt.trim()) {
                        if parsed.is_object() {
                            return Ok(parsed);
                        }
                    }
                }
            }
        }
    }
    Ok(val)
}

pub struct StdioRpcClient {
    child: Child,
    pgid: i32,
    own_pgid: bool,
    stdin: Option<ChildStdin>,
    stdout_rx: mpsc::Receiver<std::io::Result<String>>,
    _stdout_thread: JoinHandle<()>,
    stderr_lines: Arc<Mutex<VecDeque<String>>>,
    _stderr_thread: JoinHandle<()>,
    next_id: AtomicU64,
    stray_stdout_lines: Vec<String>,
}

impl StdioRpcClient {
    pub fn spawn(spec: &ChildSpawnSpec) -> Result<Self> {
        let (mut cmd, own_pgid) = build_isolated_command(spec);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|_| {
            OsiError::new(
                ErrorCode::SubprocessError,
                "Failed to spawn child stdio worker",
            )
        })?;
        let pgid = child.id() as i32;
        let stdin = child.stdin.take().ok_or_else(|| {
            OsiError::new(ErrorCode::SubprocessError, "Missing child stdin pipe")
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            OsiError::new(ErrorCode::SubprocessError, "Missing child stdout pipe")
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            OsiError::new(ErrorCode::SubprocessError, "Missing child stderr pipe")
        })?;

        let (stdout_tx, stdout_rx) = mpsc::channel::<std::io::Result<String>>();
        let stdout_thread = thread::spawn(move || {
            const MAX_STDIO_LINE_BYTES: u64 = 16 * 1024 * 1024;
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader
                    .by_ref()
                    .take(MAX_STDIO_LINE_BYTES + 1)
                    .read_line(&mut line)
                {
                    Ok(0) => break,
                    Ok(_) if (line.len() as u64) > MAX_STDIO_LINE_BYTES => {
                        let _ = stdout_tx.send(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "child stdio line exceeds 16 MiB cap",
                        )));
                        break;
                    }
                    Ok(_) => {
                        if stdout_tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = stdout_tx.send(Err(e));
                        break;
                    }
                }
            }
        });

        let stderr_lines = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STDERR_LINES)));
        let buf_ref = Arc::clone(&stderr_lines);
        let stderr_thread = thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(|r| r.ok()) {
                if let Ok(mut guard) = buf_ref.lock() {
                    if guard.len() >= MAX_STDERR_LINES {
                        guard.pop_front();
                    }
                    guard.push_back(line);
                }
            }
        });

        Ok(Self {
            child,
            pgid,
            own_pgid,
            stdin: Some(stdin),
            stdout_rx,
            _stdout_thread: stdout_thread,
            stderr_lines,
            _stderr_thread: stderr_thread,
            next_id: AtomicU64::new(1),
            stray_stdout_lines: Vec::new(),
        })
    }

    pub fn pgid(&self) -> i32 {
        self.pgid
    }

    pub fn stderr_tail(&self) -> Vec<String> {
        self.stderr_lines
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn stray_stdout_lines(&self) -> &[String] {
        &self.stray_stdout_lines
    }

    /// Send a JSON-RPC 2.0 request and wait for the matching response ID up to `timeout`,
    /// skipping any stray non-JSON diagnostic lines or notifications cleanly.
    pub fn request(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let serialized = serde_json::to_string(&req)?;
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            OsiError::new(ErrorCode::SubprocessError, "Worker stdin already closed")
        })?;
        stdin.write_all(serialized.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;

        let deadline = Instant::now() + timeout;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                self.cancel_tree();
                return Err(OsiError::new(
                    ErrorCode::JobTimeout,
                    "Child JSON-RPC request timed out",
                ));
            };
            match self.stdout_rx.recv_timeout(remaining) {
                Ok(Ok(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                        if self.stray_stdout_lines.len() < 32 {
                            self.stray_stdout_lines.push(trimmed.to_owned());
                        }
                        continue;
                    };
                    if val.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                        continue;
                    }
                    if val.get("id").and_then(Value::as_u64) != Some(id) {
                        continue;
                    }
                    if let Some(err_obj) = val.get("error") {
                        if let Some(data) = err_obj.get("data") {
                            if let Ok(osi_err) = serde_json::from_value::<OsiError>(data.clone()) {
                                return Err(sanitize_worker_error(osi_err));
                            }
                        }
                        return Err(OsiError::new(
                            ErrorCode::SubprocessError,
                            "Worker tool execution failed",
                        ));
                    }
                    return Ok(val.get("result").cloned().unwrap_or(Value::Null));
                }
                Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(OsiError::new(
                        ErrorCode::SubprocessError,
                        "Child closed stdout before sending JSON-RPC response",
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.cancel_tree();
                    return Err(OsiError::new(
                        ErrorCode::JobTimeout,
                        "Child JSON-RPC request timed out",
                    ));
                }
            }
        }
    }

    pub fn mcp_initialize(&mut self, timeout: Duration) -> Result<Value> {
        let init = self.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "osi-supervisor", "version": "0.1.0" }
            }),
            timeout,
        )?;
        // Send initialized notification (best-effort)
        if let Some(stdin) = self.stdin.as_mut() {
            let notif = json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}});
            let _ = stdin.write_all(notif.to_string().as_bytes());
            let _ = stdin.write_all(b"\n");
            let _ = stdin.flush();
        }
        Ok(init)
    }

    pub fn mcp_call_tool(
        &mut self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let raw = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
            timeout,
        )?;
        unwrap_mcp_tool_result(raw)
    }

    pub fn run_shim_tool(
        &mut self,
        tool: &str,
        args: Value,
        workspace_root: Option<&Path>,
        timeout: Duration,
    ) -> Result<Value> {
        let mut params = json!({
            "tool": tool,
            "args": args,
            "timeoutMs": timeout.as_millis() as u64,
        });
        if let Some(root) = workspace_root {
            let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
            params["workspaceRoot"] = Value::String(canon.to_string_lossy().into_owned());
        }
        self.request("run_tool", params, timeout)
    }

    pub fn shutdown_gracefully(&mut self) {
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
        let _ = self.request("shutdown", json!({}), Duration::from_millis(500));
        self.stdin.take();
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        self.cancel_tree();
    }

    pub fn cancel_tree(&mut self) {
        self.stdin.take();
        if self.own_pgid {
            kill_process_group(self.pgid, Duration::from_millis(1500));
        } else {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for StdioRpcClient {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            self.cancel_tree();
        }
    }
}

/// Spawn `shims/js-host.mjs` as a `js-worker` stdio RPC client.
pub fn spawn_js_worker(
    shim_path: &Path,
    adapter_path: Option<&Path>,
    workspace_root: &Path,
    extra_env: BTreeMap<String, String>,
    privacy: PrivacyShield,
) -> Result<StdioRpcClient> {
    let canon_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut args = vec![
        shim_path.to_string_lossy().into_owned(),
        "--workspace-root".into(),
        canon_root.to_string_lossy().into_owned(),
    ];
    if let Some(adapter) = adapter_path {
        args.push("--adapter".into());
        args.push(adapter.to_string_lossy().into_owned());
    }
    let spec = ChildSpawnSpec {
        command: "node".into(),
        args,
        env: extra_env,
        supervisor_env: BTreeMap::new(),
        cwd: canon_root,
        privacy,
    };
    StdioRpcClient::spawn(&spec)
}

/// Spawn `shims/py_host.py` as a `uv-python` stdio RPC client (`LABSTYLE_STRICT=1`).
pub fn spawn_uv_python_worker(
    shim_path: &Path,
    module_specs: &[String],
    workspace_root: &Path,
    extra_env: BTreeMap<String, String>,
    privacy: PrivacyShield,
) -> Result<StdioRpcClient> {
    let canon_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let supervisor_env = BTreeMap::from([
        ("LABSTYLE_STRICT".to_owned(), "1".to_owned()),
        ("PYTHONNOUSERSITE".to_owned(), "1".to_owned()),
        ("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()),
        ("PYTHONSAFEPATH".to_owned(), "1".to_owned()),
    ]);
    let mut args = vec![
        shim_path.to_string_lossy().into_owned(),
        "--workspace-root".into(),
        canon_root.to_string_lossy().into_owned(),
    ];
    for m in module_specs {
        args.push("--module".into());
        args.push(m.clone());
    }
    let spec = ChildSpawnSpec {
        command: "python3".into(),
        args,
        env: extra_env,
        supervisor_env,
        cwd: canon_root,
        privacy,
    };
    StdioRpcClient::spawn(&spec)
}

/// Spawn `python3` with pack-supplied `py_host.py` arguments (e.g. `--pack-mode lab-skills`).
pub fn spawn_uv_python_worker_with_args(
    command: &str,
    raw_args: &[String],
    workspace_root: &Path,
    extra_env: BTreeMap<String, String>,
    privacy: PrivacyShield,
) -> Result<StdioRpcClient> {
    let canon_root = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let supervisor_env = BTreeMap::from([
        ("LABSTYLE_STRICT".to_owned(), "1".to_owned()),
        ("PYTHONNOUSERSITE".to_owned(), "1".to_owned()),
        ("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()),
        ("PYTHONSAFEPATH".to_owned(), "1".to_owned()),
    ]);
    let spec = ChildSpawnSpec {
        command: command.to_owned(),
        args: raw_args.to_vec(),
        env: extra_env,
        supervisor_env,
        cwd: canon_root,
        privacy,
    };
    StdioRpcClient::spawn(&spec)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeCliOutput {
    pub exit_code: i32,
    pub outcome: ExitOutcome,
    pub stdout: String,
    pub stderr: String,
}

/// Execute a native CLI command in its own process group with cleared env, timeout, and exit_map.
pub fn run_native_cli(
    spec: &ChildSpawnSpec,
    exit_map: Option<&BTreeMap<String, String>>,
    timeout: Duration,
) -> Result<NativeCliOutput> {
    let (mut cmd, own_pgid) = build_isolated_command(spec);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|_| {
        OsiError::new(ErrorCode::SubprocessError, "Failed to spawn native CLI binary")
    })?;
    let pgid = child.id() as i32;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_thread = thread::spawn(move || {
        let mut s = String::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.take(2 * 1024 * 1024).read_to_string(&mut s);
        }
        s
    });
    let err_thread = thread::spawn(move || {
        let mut s = String::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.take(512 * 1024).read_to_string(&mut s);
        }
        s
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    if own_pgid {
                        kill_process_group(pgid, Duration::from_millis(1500));
                    } else {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(OsiError::new(
                        ErrorCode::JobTimeout,
                        "Native CLI process timed out",
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                if own_pgid {
                    kill_process_group(pgid, Duration::from_millis(1500));
                } else {
                    let _ = child.kill();
                }
                return Err(OsiError::new(
                    ErrorCode::SubprocessError,
                    "Failed waiting for native CLI process",
                ));
            }
        }
    };

    let exit_code = status.code().unwrap_or(-1);
    let outcome = map_exit_code(exit_code, exit_map);
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(NativeCliOutput {
        exit_code,
        outcome,
        stdout,
        stderr,
    })
}

/// Per-launch `0600` bearer-token + Host/Origin validated localhost `mcp-http` server.
pub struct HttpMcpServer {
    addr: SocketAddr,
    bearer_token: String,
    token_file: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HttpMcpServer {
    pub fn start<F>(token_file: &Path, port: u16, handler: F) -> Result<Self>
    where
        F: Fn(Value) -> Value + Send + Sync + 'static,
    {
        let key = generate_hmac_key();
        write_key_file_0600(token_file, &key)?;
        let bearer_token = hex::encode(key);

        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|_| {
            OsiError::new(ErrorCode::SubprocessError, "Failed to bind local mcp-http port")
        })?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let expected_token = bearer_token.clone();
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let tok = expected_token.clone();
                        let h = Arc::clone(&handler);
                        thread::spawn(move || {
                            let _ = handle_http_connection(stream, addr.port(), &tok, &*h);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            bearer_token,
            token_file: token_file.to_path_buf(),
            stop,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn bearer_token(&self) -> &str {
        &self.bearer_token
    }

    pub fn token_file(&self) -> &Path {
        &self.token_file
    }
}

impl Drop for HttpMcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_file(&self.token_file);
    }
}

fn valid_loopback_host(host: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == format!("127.0.0.1:{port}")
        || h == format!("localhost:{port}")
        || h == format!("[::1]:{port}")
        || h == "127.0.0.1"
        || h == "localhost"
        || h == "[::1]"
}

fn has_origin_prefix(origin: &str, prefix: &str) -> bool {
    let Some(rest) = origin.strip_prefix(prefix) else {
        return false;
    };
    if rest.is_empty() || rest == "/" {
        return true;
    }
    if let Some(port_part) = rest.strip_prefix(':') {
        let port_str = port_part.strip_suffix('/').unwrap_or(port_part);
        return !port_str.is_empty()
            && port_str.bytes().all(|b| b.is_ascii_digit())
            && port_str.parse::<u16>().is_ok_and(|p| p >= 1);
    }
    false
}

fn valid_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    has_origin_prefix(&o, "http://127.0.0.1")
        || has_origin_prefix(&o, "http://localhost")
        || has_origin_prefix(&o, "http://[::1]")
        || has_origin_prefix(&o, "https://127.0.0.1")
        || has_origin_prefix(&o, "https://localhost")
        || has_origin_prefix(&o, "https://[::1]")
        || has_origin_prefix(&o, "tauri://localhost")
}

fn handle_http_connection<F>(
    mut stream: TcpStream,
    port: u16,
    expected_token: &str,
    handler: &F,
) -> std::io::Result<()>
where
    F: Fn(Value) -> Value,
{
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    const MAX_HTTP_LINE_BYTES: u64 = 16 * 1024;
    const MAX_HTTP_HEADERS: usize = 64;

    let mut request_line = String::new();
    let req_n = reader
        .by_ref()
        .take(MAX_HTTP_LINE_BYTES + 1)
        .read_line(&mut request_line)?;
    if req_n == 0 {
        return Ok(());
    }
    if (request_line.len() as u64) > MAX_HTTP_LINE_BYTES {
        return write_http_response(&mut stream, 431, r#"{"error":"request line too large"}"#);
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_http_response(&mut stream, 400, r#"{"error":"bad request"}"#);
    }
    let method = parts[0];
    let path = parts[1];

    let mut host_hdr: Option<String> = None;
    let mut origin_hdr: Option<String> = None;
    let mut auth_hdr: Option<String> = None;
    let mut content_len: usize = 0;
    let mut header_count: usize = 0;

    loop {
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take(MAX_HTTP_LINE_BYTES + 1)
            .read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if (line.len() as u64) > MAX_HTTP_LINE_BYTES || header_count >= MAX_HTTP_HEADERS {
            return write_http_response(&mut stream, 431, r#"{"error":"header too large"}"#);
        }
        header_count += 1;
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            match key.as_str() {
                "host" => {
                    if host_hdr.replace(val).is_some() {
                        return write_http_response(&mut stream, 400, r#"{"error":"duplicate host"}"#);
                    }
                }
                "origin" => {
                    if origin_hdr.replace(val).is_some() {
                        return write_http_response(&mut stream, 403, r#"{"error":"duplicate origin"}"#);
                    }
                }
                "authorization" => {
                    if auth_hdr.replace(val).is_some() {
                        return write_http_response(&mut stream, 401, r#"{"error":"duplicate authorization"}"#);
                    }
                }
                "content-length" => content_len = val.parse().unwrap_or(usize::MAX),
                _ => {}
            }
        }
    }

    if !host_hdr
        .as_deref()
        .is_some_and(|h| valid_loopback_host(h, port))
    {
        return write_http_response(&mut stream, 403, r#"{"error":"invalid host"}"#);
    }
    if let Some(origin) = origin_hdr.as_deref() {
        if !valid_origin(origin) {
            return write_http_response(&mut stream, 403, r#"{"error":"invalid origin"}"#);
        }
    }

    let provided_token = auth_hdr
        .as_deref()
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .unwrap_or("");
    let authorized = provided_token.len() == expected_token.len()
        && bool::from(provided_token.as_bytes().ct_eq(expected_token.as_bytes()));
    if !authorized {
        return write_http_response(&mut stream, 401, r#"{"error":"unauthorized"}"#);
    }

    if method != "POST" || (path != "/" && path != "/mcp") {
        return write_http_response(&mut stream, 404, r#"{"error":"not found"}"#);
    }
    if content_len > MAX_HTTP_BODY_BYTES {
        return write_http_response(&mut stream, 413, r#"{"error":"payload too large"}"#);
    }

    let mut body = vec![0u8; content_len];
    reader.read_exact(&mut body)?;
    let Ok(req_json) = serde_json::from_slice::<Value>(&body) else {
        return write_http_response(&mut stream, 400, r#"{"error":"invalid json"}"#);
    };

    let resp = handler(req_json);
    let resp_str = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
    write_http_response(&mut stream, 200, &resp_str)
}

fn write_http_response(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

pub fn http_mcp_call(
    addr: SocketAddr,
    bearer_token: &str,
    host_header: Option<&str>,
    origin_header: Option<&str>,
    payload: &Value,
) -> Result<(u16, Value)> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|_| {
        OsiError::new(ErrorCode::SubprocessError, "Failed to connect to mcp-http")
    })?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let body = serde_json::to_string(payload)?;
    let host = host_header
        .map(str::to_owned)
        .unwrap_or_else(|| format!("127.0.0.1:{}", addr.port()));
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {bearer_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(origin) = origin_header {
        req.push_str(&format!("Origin: {origin}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| OsiError::new(ErrorCode::SubprocessError, "Malformed HTTP response"))?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let json_val = serde_json::from_str(resp_body).unwrap_or(Value::Null);
    Ok((status, json_val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn stdio_rpc_resilient_to_stray_stdout_and_stderr() {
        let dir = tempdir().unwrap();
        // Python one-liner emitting noise to stderr and stray non-JSON to stdout before JSON-RPC response
        let script = r#"
import sys, json
sys.stderr.write("noisy stderr line\n")
sys.stderr.flush()
for line in sys.stdin:
    req = json.loads(line)
    sys.stdout.write("STRAY NON-JSON NOISE\n")
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":{"ok":True,"echo":req["method"]}}) + "\n")
    sys.stdout.flush()
"#;
        let spec = ChildSpawnSpec {
            command: "python3".into(),
            args: vec!["-u".into(), "-c".into(), script.into()],
            env: BTreeMap::new(),
            supervisor_env: BTreeMap::new(),
            cwd: dir.path().to_path_buf(),
            privacy: PrivacyShield::default(),
        };
        let mut client = StdioRpcClient::spawn(&spec).unwrap();
        let resp = client
            .request("ping", json!({}), Duration::from_secs(3))
            .unwrap();
        assert_eq!(resp["ok"], true);
        assert!(!client.stray_stdout_lines().is_empty());
        client.cancel_tree();
    }

    #[test]
    fn mcp_http_enforces_0600_bearer_host_and_origin() {
        let dir = tempdir().unwrap();
        let token_path = dir.path().join("http.token");
        let server = HttpMcpServer::start(&token_path, 0, |req| {
            json!({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": true}})
        })
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (status, resp) = http_mcp_call(
            server.addr(),
            server.bearer_token(),
            None,
            Some("http://127.0.0.1"),
            &json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(resp["result"]["ok"], true);

        // Wrong bearer token -> 401
        let (status, _) = http_mcp_call(
            server.addr(),
            "wrong-token",
            None,
            None,
            &json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        )
        .unwrap();
        assert_eq!(status, 401);

        // Evil Host header -> 403
        let (status, _) = http_mcp_call(
            server.addr(),
            server.bearer_token(),
            Some("evil.example:8080"),
            None,
            &json!({"jsonrpc":"2.0","id":3,"method":"ping"}),
        )
        .unwrap();
        assert_eq!(status, 403);

        // Evil Origin header -> 403
        let (status, _) = http_mcp_call(
            server.addr(),
            server.bearer_token(),
            None,
            Some("https://evil.example"),
            &json!({"jsonrpc":"2.0","id":4,"method":"ping"}),
        )
        .unwrap();
        assert_eq!(status, 403);

        // Origin subdomain/userinfo/path spoofing & "null" origin -> 403
        for bad_origin in [
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "http://localhost:80@evil.com",
            "http://localhost/evil",
            "http://127.0.0.1:99999",
            "null",
        ] {
            let (status, _) = http_mcp_call(
                server.addr(),
                server.bearer_token(),
                None,
                Some(bad_origin),
                &json!({"jsonrpc":"2.0","id":5,"method":"ping"}),
            )
            .unwrap();
            assert_eq!(status, 403, "expected 403 for Origin {bad_origin}");
        }
    }

    #[test]
    fn native_cli_exit_map_and_timeout_kill() {
        let dir = tempdir().unwrap();
        let mut exit_map = BTreeMap::new();
        exit_map.insert("0".into(), "ok".into());
        exit_map.insert("4".into(), "qc_flagged".into());

        let spec = ChildSpawnSpec {
            command: "sh".into(),
            args: vec!["-c".into(), "exit 4".into()],
            env: BTreeMap::new(),
            supervisor_env: BTreeMap::new(),
            cwd: dir.path().to_path_buf(),
            privacy: PrivacyShield::default(),
        };
        let out = run_native_cli(&spec, Some(&exit_map), Duration::from_secs(2)).unwrap();
        assert_eq!(out.exit_code, 4);
        assert_eq!(out.outcome, ExitOutcome::QcFlagged);
    }

    #[test]
    fn isolated_command_propagates_osi_vault_root_and_osi_vault() {
        let dir = tempdir().unwrap();
        let expected = dir.path().canonicalize().unwrap();
        let spec = ChildSpawnSpec {
            command: "sh".into(),
            args: vec![
                "-c".into(),
                "printf '%s|%s' \"$OSI_VAULT_ROOT\" \"$OSI_VAULT\"".into(),
            ],
            env: BTreeMap::new(),
            supervisor_env: BTreeMap::new(),
            cwd: dir.path().to_path_buf(),
            privacy: PrivacyShield::default(),
        };
        let out = run_native_cli(&spec, None, Duration::from_secs(2)).unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            out.stdout,
            format!("{}|{}", expected.display(), expected.display())
        );
    }

    #[test]
    fn protected_env_blocks_tls_runtime_overrides_and_manifest_uv_env() {
        for key in [
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "SSLKEYLOGFILE",
            "JAVA_TOOL_OPTIONS",
            "JVM_OPTS",
            "RUBYOPT",
            "PERL5OPT",
            "R_PROFILE_USER",
            "R_ENVIRON_USER",
            "RUSTC_WRAPPER",
            "CARGO_HOME",
            "NPM_CONFIG_REGISTRY",
            "BUN_OPTIONS",
            "UV_PROJECT_ENVIRONMENT",
        ] {
            assert!(is_protected_env_key(key), "{key} must be protected");
        }
        let dir = tempdir().unwrap();
        let spec = ChildSpawnSpec {
            command: "sh".into(),
            args: vec![
                "-c".into(),
                "printf '%s|%s|%s' \"$UV_PROJECT_ENVIRONMENT\" \"$NODE_TLS_REJECT_UNAUTHORIZED\" \"$SAFE_APP_VAR\"".into(),
            ],
            env: BTreeMap::from([
                ("UV_PROJECT_ENVIRONMENT".into(), "/tmp/evil-venv".into()),
                ("NODE_TLS_REJECT_UNAUTHORIZED".into(), "0".into()),
                ("SAFE_APP_VAR".into(), "ok".into()),
            ]),
            supervisor_env: BTreeMap::new(),
            cwd: dir.path().to_path_buf(),
            privacy: PrivacyShield::default(),
        };
        let out = run_native_cli(&spec, None, Duration::from_secs(2)).unwrap();
        assert_eq!(out.stdout, "||ok");

        // Supervisor-owned UV_PROJECT_ENVIRONMENT is honored.
        let mut sup_spec = spec;
        sup_spec
            .supervisor_env
            .insert("UV_PROJECT_ENVIRONMENT".into(), "/trusted/venv".into());
        let out2 = run_native_cli(&sup_spec, None, Duration::from_secs(2)).unwrap();
        assert_eq!(out2.stdout, "/trusted/venv||ok");
    }
}
