//! Execution lane 2 (Tier 1): native engines in their own process, over a Unix domain socket.
//!
//! The host binds a socket in a private directory, starts the sidecar with a one-launch HMAC key,
//! and both sides prove that they hold it. After that every message is a 4-byte length followed
//! by one JSON-RPC 2.0 object. Calls to one sidecar run one after another.
//!
//! A sidecar that crashes or misses a deadline is killed with its process group. The next call
//! starts it again, up to `max_restarts` times until a person calls [`SidecarManager::reset`].

use crate::ipc::{
    FramedIpcConnection, IpcServer, ensure_private_dir_0700, generate_hmac_key, write_key_file_0600,
};
use crate::transport::{ChildSpawnSpec, build_isolated_command, sanitize_worker_error};
use crate::uv_runner::VAULT_PATH;
use osi_core::canonical::uuid_v7;
use osi_core::privacy::PrivacyShield;
use osi_core::schema_gate::{closed_schema, compile, validate_args};
use osi_core::vault::validate_relative_name;
use osi_core::{ErrorCode, OsiError, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

pub const ENV_SOCKET: &str = "OSI_IPC_SOCKET";
pub const ENV_KEY_FILE: &str = "OSI_IPC_KEY_FILE";
/// `sun_path` holds 104 bytes on macOS and 108 on Linux, including the final NUL.
const MAX_SOCKET_PATH_BYTES: usize = 103;
const EXIT_GRACE: Duration = Duration::from_millis(300);

/// One RPC method: its closed parameter schema and the shape of its result.
#[derive(Debug, Clone)]
pub struct SidecarMethod {
    pub name: &'static str,
    /// Running it twice is harmless, so a call lost to a crash is repeated once.
    pub idempotent: bool,
    pub params: Value,
    pub result: Value,
}

#[derive(Debug, Clone)]
pub struct SidecarSpec {
    pub name: &'static str,
    pub command: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub methods: Vec<SidecarMethod>,
    pub start_timeout: Duration,
    pub call_timeout: Duration,
    pub max_restarts: u32,
}

/// A path inside the vault; absolute and escaping paths are refused.
fn vault_path() -> Value {
    json!({"type": "string", "minLength": 1, VAULT_PATH: true})
}

fn method(name: &'static str, params: Value, required: &[&str], result: Value) -> SidecarMethod {
    SidecarMethod {
        name,
        idempotent: true,
        params: json!({
            "type": "object",
            "additionalProperties": false,
            "properties": params,
            "required": required,
        }),
        result,
    }
}

impl SidecarSpec {
    pub fn new(
        name: &'static str,
        command: impl Into<PathBuf>,
        methods: Vec<SidecarMethod>,
    ) -> Self {
        Self {
            name,
            command: command.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            methods,
            start_timeout: Duration::from_secs(10),
            call_timeout: Duration::from_secs(60),
            max_restarts: 3,
        }
    }

    /// BondSmith's RDKit, CoordGen and InChI engine.
    pub fn chem_rdkit(command: impl Into<PathBuf>) -> Self {
        let smiles = json!({"type": "string", "minLength": 1, "maxLength": 100_000});
        let mut analyze = method(
            "analyze_molecule",
            json!({"smiles": smiles, "molblock": {"type": "string", "minLength": 1}}),
            &[],
            json!({
                "type": "object",
                "properties": {
                    "canonical_smiles": {"type": "string"},
                    "hill_formula": {"type": "string"},
                    "monoisotopic_mass": {"type": "number", "exclusiveMinimum": 0},
                    "inchikey": {"type": ["string", "null"]},
                },
                "required": ["canonical_smiles", "hill_formula", "monoisotopic_mass"],
            }),
        );
        analyze.params["oneOf"] = json!([{"required": ["smiles"]}, {"required": ["molblock"]}]);
        Self::new(
            "chem-rdkit-sidecar",
            command,
            vec![
                analyze,
                method(
                    "canonicalize_smiles",
                    json!({"smiles": smiles}),
                    &["smiles"],
                    json!({
                        "type": "object",
                        "properties": {"canonical_smiles": {"type": "string", "minLength": 1}},
                        "required": ["canonical_smiles"],
                    }),
                ),
                method(
                    "coordgen_2d",
                    json!({"smiles": smiles}),
                    &["smiles"],
                    json!({
                        "type": "object",
                        "properties": {"coords": {
                            "type": "array",
                            "items": {
                                "type": "array",
                                "items": {"type": "number"},
                                "minItems": 2,
                                "maxItems": 2,
                            },
                        }},
                        "required": ["coords"],
                    }),
                ),
            ],
        )
    }

    pub fn pixelogy_hpc(command: impl Into<PathBuf>) -> Self {
        let object = || json!({"type": "object"});
        Self::new(
            "pixelogy-hpc",
            command,
            vec![
                method("sniff", json!({"path": vault_path()}), &["path"], object()),
                method(
                    "quantify",
                    // The scale is required. A missing one is never assumed to be 1.0.
                    json!({
                        "path": vault_path(),
                        "um_per_px": {"type": "number", "exclusiveMinimum": 0},
                        "channel_index": {"type": "integer", "minimum": 0},
                    }),
                    &["path", "um_per_px"],
                    object(),
                ),
                method("audit", json!({"path": vault_path()}), &["path"], object()),
                method(
                    "scan_manuscript",
                    json!({"directory": vault_path()}),
                    &["directory"],
                    object(),
                ),
            ],
        )
    }

    pub fn figsmith_cli(command: impl Into<PathBuf>) -> Self {
        let object = || json!({"type": "object"});
        let mut export = method(
            "export_figure",
            json!({
                "file": vault_path(),
                "output": vault_path(),
                "target": {"type": "string", "enum": ["pdf", "svg", "png"]},
                "allow_warnings": {"type": "boolean"},
            }),
            &["file", "output", "target"],
            object(),
        );
        export.idempotent = false;
        Self::new(
            "figsmith-cli",
            command,
            vec![
                method(
                    "search_icons",
                    json!({
                        "query": {"type": "string", "minLength": 1},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    }),
                    &["query"],
                    object(),
                ),
                method("audit", json!({"file": vault_path()}), &["file"], object()),
                export,
            ],
        )
    }

    pub fn flowcyto_native_core(command: impl Into<PathBuf>) -> Self {
        let object = || json!({"type": "object"});
        let channel = json!({"type": "string", "minLength": 1});
        let channels = json!({"type": "array", "items": channel, "minItems": 1});
        let count = |max: u32| json!({"type": "integer", "minimum": 1, "maximum": max});
        // Clustering is stochastic, so the seed is part of the request.
        let seed = json!({"type": "integer", "minimum": 0});
        Self::new(
            "flowcyto-native-core",
            command,
            vec![
                method(
                    "summarize_fcs",
                    json!({"path": vault_path()}),
                    &["path"],
                    object(),
                ),
                method(
                    "bin_2d",
                    json!({"path": vault_path(), "x": channel, "y": channel, "bins": count(4096)}),
                    &["path", "x", "y", "bins"],
                    object(),
                ),
                method(
                    "run_flowsom",
                    json!({
                        "path": vault_path(), "channels": channels, "seed": seed,
                        "grid_x": count(100), "grid_y": count(100), "clusters": count(200),
                    }),
                    &["path", "channels", "clusters", "seed"],
                    object(),
                ),
                method(
                    "build_knn",
                    json!({"path": vault_path(), "channels": channels, "k": count(1000), "seed": seed}),
                    &["path", "channels", "k", "seed"],
                    object(),
                ),
            ],
        )
    }

    fn method(&self, name: &str) -> Result<&SidecarMethod> {
        self.methods.iter().find(|m| m.name == name).ok_or_else(|| {
            let mut err = OsiError::new(ErrorCode::NotFound, "Sidecar has no such method");
            err.did_you_mean =
                osi_core::schema_gate::did_you_mean(name, self.methods.iter().map(|m| m.name));
            err
        })
    }
}

fn check_params(method: &SidecarMethod, params: &Value) -> Result<()> {
    validate_args(&method.params, params)?;
    for (name, schema) in method.params["properties"]
        .as_object()
        .into_iter()
        .flatten()
    {
        if schema[VAULT_PATH] == true {
            if let Some(path) = params.get(name).and_then(Value::as_str) {
                validate_relative_name(path)?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SidecarStatus {
    pub name: String,
    pub pid: Option<u32>,
    pub restarts: u32,
    pub max_restarts: u32,
}

enum CallError {
    /// The process is gone or unusable. The request may or may not have been carried out.
    Lost(OsiError),
    /// The sidecar answered with an error and is still healthy.
    Refused(OsiError),
}

struct Process {
    child: Child,
    /// False inside a detached job, whose group must outlive this sidecar.
    own_group: bool,
    connection: Option<FramedIpcConnection>,
    next_id: u64,
}

impl Process {
    fn start(
        spec: &SidecarSpec,
        runtime_dir: &Path,
        cwd: &Path,
        privacy: PrivacyShield,
        deadline: Instant,
    ) -> Result<Self> {
        let dir = LaunchDir::new(runtime_dir)?;
        let key = generate_hmac_key();
        let key_file = dir.0.join("key");
        write_key_file_0600(&key_file, &key)?;
        let server = IpcServer::bind(&dir.0, "s", key)?;

        let (mut command, own_group) = build_isolated_command(&ChildSpawnSpec {
            command: spec.command.to_string_lossy().into_owned(),
            args: spec.args.clone(),
            env: spec.env.clone(),
            supervisor_env: BTreeMap::new(),
            cwd: cwd.to_path_buf(),
            privacy,
        });
        // Set last, so a spec cannot point the sidecar at another socket.
        command
            .env(ENV_SOCKET, server.socket_path())
            .env(ENV_KEY_FILE, &key_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command
            .spawn()
            .map_err(|_| OsiError::new(ErrorCode::NotBuilt, "Sidecar could not be started"))?;
        // From here on, dropping `process` also ends the child.
        let mut process = Self {
            child,
            own_group,
            connection: None,
            next_id: 0,
        };
        let wait = spec
            .start_timeout
            .min(deadline.saturating_duration_since(Instant::now()));
        let (connection, peer) = server.accept_authenticated_within(wait, || {
            if process.has_exited() {
                return Err(OsiError::new(
                    ErrorCode::SubprocessError,
                    "Sidecar exited before it connected",
                ));
            }
            Ok(())
        })?;
        // SAFETY: plain system calls on process ids.
        let same_group = unsafe {
            let group = libc::getpgid(peer as libc::pid_t);
            group > 0 && group == libc::getpgid(process.child.id() as libc::pid_t)
        };
        if !same_group {
            return Err(OsiError::new(
                ErrorCode::SignatureVerificationFailed,
                "IPC peer is not the sidecar that was started",
            ));
        }
        process.connection = Some(connection.into_framed());
        Ok(process)
    }

    fn has_exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    fn call(
        &mut self,
        method: &str,
        params: &Value,
        deadline: Instant,
    ) -> std::result::Result<Value, CallError> {
        let connection = self
            .connection
            .as_mut()
            .ok_or_else(|| CallError::Lost(crashed()))?;
        self.next_id += 1;
        let request =
            json!({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params});
        connection
            .send_by(&request, deadline)
            .map_err(CallError::Lost)?;
        let response = connection.recv_by(deadline).map_err(CallError::Lost)?;
        if response["jsonrpc"] != "2.0" || response["id"] != self.next_id {
            return Err(CallError::Lost(OsiError::new(
                ErrorCode::SubprocessError,
                "Sidecar broke the JSON-RPC protocol",
            )));
        }
        if let Some(error) = response.get("error") {
            let known = serde_json::from_value::<OsiError>(error["data"].clone());
            return Err(CallError::Refused(known.map_or_else(
                |_| OsiError::new(ErrorCode::SubprocessError, "Sidecar call failed"),
                sanitize_worker_error,
            )));
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }

    fn signal(&mut self, signal: libc::c_int) {
        if self.own_group {
            // SAFETY: the child is not reaped yet, so its group id cannot have been reused.
            unsafe { libc::kill(-(self.child.id() as i32), signal) };
        } else if signal == libc::SIGKILL {
            let _ = self.child.kill();
        }
    }

    /// Wait for the exit without reaping, which keeps the process group id reserved.
    fn exited_within(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            // SAFETY: `info` is a valid, zeroed siginfo_t for waitid to fill in.
            let exited = unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                let rc = libc::waitid(
                    libc::P_PID,
                    self.child.id() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                );
                rc != 0 || info.si_signo != 0
            };
            if exited || Instant::now() >= deadline {
                return exited;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Process {
    /// Closing the socket asks the sidecar to leave; then SIGTERM, then SIGKILL. The final signal
    /// goes to the whole group even after a clean exit, for helpers the sidecar left behind.
    fn drop(&mut self) {
        self.connection.take();
        if !self.exited_within(EXIT_GRACE) {
            self.signal(libc::SIGTERM);
            self.exited_within(EXIT_GRACE);
        }
        self.signal(libc::SIGKILL);
        let _ = self.child.wait();
    }
}

/// Private directory for one launch. Socket and key are gone once the handshake is over.
struct LaunchDir(PathBuf);

impl LaunchDir {
    fn new(runtime_dir: &Path) -> Result<Self> {
        ensure_private_dir_0700(runtime_dir)?;
        let id = uuid_v7().replace('-', "");
        let dir = runtime_dir.join(&id[id.len() - 12..]);
        if dir.join("s").as_os_str().len() > MAX_SOCKET_PATH_BYTES {
            return Err(OsiError::invalid(
                "Sidecar runtime directory is too long for a Unix socket path",
            ));
        }
        fs::create_dir(&dir)?;
        let dir = Self(dir);
        ensure_private_dir_0700(&dir.0)?;
        Ok(dir)
    }
}

impl Drop for LaunchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn crashed() -> OsiError {
    let mut err = OsiError::new(
        ErrorCode::SubprocessError,
        "Sidecar stopped during the call",
    );
    err.executed = true;
    err
}

struct Sidecar {
    spec: SidecarSpec,
    process: Option<Process>,
    started_before: bool,
    restarts: u32,
}

impl Sidecar {
    fn running(&mut self, manager: &SidecarManager, deadline: Instant) -> Result<&mut Process> {
        if self.process.as_mut().is_some_and(Process::has_exited) {
            self.process = None;
        }
        if self.process.is_none() {
            if self.started_before {
                if self.restarts >= self.spec.max_restarts {
                    return Err(OsiError::new(
                        ErrorCode::SubprocessError,
                        "Sidecar used up its restarts; reset it to try again",
                    ));
                }
                self.restarts += 1;
            }
            self.started_before = true;
            self.process = Some(Process::start(
                &self.spec,
                &manager.runtime_dir,
                &manager.cwd,
                manager.privacy,
                deadline,
            )?);
        }
        self.process.as_mut().ok_or_else(crashed)
    }
}

struct Entry {
    call_timeout: Duration,
    sidecar: Mutex<Sidecar>,
}

impl Entry {
    /// Waiting for another caller counts against this caller's deadline.
    fn lock(&self, deadline: Option<Instant>) -> Result<MutexGuard<'_, Sidecar>> {
        loop {
            match self.sidecar.try_lock() {
                Ok(guard) => return Ok(guard),
                // A panic elsewhere leaves the process handle itself intact.
                Err(TryLockError::Poisoned(e)) => return Ok(e.into_inner()),
                Err(TryLockError::WouldBlock) => {}
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(timed_out());
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Owns every running sidecar. Dropping it stops them all.
pub struct SidecarManager {
    runtime_dir: PathBuf,
    cwd: PathBuf,
    privacy: PrivacyShield,
    sidecars: BTreeMap<&'static str, Entry>,
}

impl SidecarManager {
    /// `runtime_dir` holds sockets, so it must be short; it is created with mode 0700.
    pub fn new(
        runtime_dir: impl Into<PathBuf>,
        cwd: impl Into<PathBuf>,
        privacy: PrivacyShield,
    ) -> Self {
        Self {
            runtime_dir: runtime_dir.into(),
            cwd: cwd.into(),
            privacy,
            sidecars: BTreeMap::new(),
        }
    }

    /// Add a sidecar. It starts with its first call.
    pub fn register(&mut self, spec: SidecarSpec) -> Result<()> {
        for method in &spec.methods {
            closed_schema(&method.params)?;
            compile(&method.result)?;
        }
        if self.sidecars.contains_key(spec.name) {
            return Err(OsiError::invalid("Sidecar is already registered"));
        }
        let entry = Entry {
            call_timeout: spec.call_timeout,
            sidecar: Mutex::new(Sidecar {
                spec: spec.clone(),
                process: None,
                started_before: false,
                restarts: 0,
            }),
        };
        self.sidecars.insert(spec.name, entry);
        Ok(())
    }

    fn entry(&self, name: &str) -> Result<&Entry> {
        self.sidecars
            .get(name)
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Unknown sidecar"))
    }

    /// Call `method`. `timeout` (default: the spec's) covers waiting, starting and answering.
    pub fn call(
        &self,
        name: &str,
        method: &str,
        params: &Value,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        let entry = self.entry(name)?;
        let deadline = Instant::now() + timeout.unwrap_or(entry.call_timeout);
        let mut sidecar = entry.lock(Some(deadline))?;
        let method = sidecar.spec.method(method)?.clone();
        check_params(&method, params)?;

        let mut attempts = if method.idempotent { 2 } else { 1 };
        loop {
            attempts -= 1;
            let outcome = sidecar
                .running(self, deadline)?
                .call(method.name, params, deadline);
            match outcome {
                Ok(result) => {
                    if !compile(&method.result)?.is_valid(&result) {
                        return Err(OsiError::new(
                            ErrorCode::SubprocessError,
                            "Sidecar returned a result of the wrong shape",
                        ));
                    }
                    return Ok(result);
                }
                Err(CallError::Refused(err)) => return Err(err),
                Err(CallError::Lost(err)) => {
                    // It may still be working, or answer later, so it cannot be used again.
                    sidecar.process = None;
                    if err.code == ErrorCode::JobTimeout {
                        return Err(timed_out());
                    }
                    if attempts == 0 {
                        return Err(crashed());
                    }
                }
            }
        }
    }

    pub fn status(&self, name: &str) -> Result<SidecarStatus> {
        let mut sidecar = self.entry(name)?.lock(None)?;
        let pid = sidecar
            .process
            .as_mut()
            .and_then(|p| (!p.has_exited()).then(|| p.child.id()));
        Ok(SidecarStatus {
            name: sidecar.spec.name.to_owned(),
            pid,
            restarts: sidecar.restarts,
            max_restarts: sidecar.spec.max_restarts,
        })
    }

    /// Stop the sidecar and allow the full number of restarts again.
    pub fn reset(&self, name: &str) -> Result<()> {
        let mut sidecar = self.entry(name)?.lock(None)?;
        sidecar.process = None;
        sidecar.started_before = false;
        sidecar.restarts = 0;
        Ok(())
    }
}

fn timed_out() -> OsiError {
    OsiError::new(ErrorCode::JobTimeout, "Sidecar call timed out")
}
