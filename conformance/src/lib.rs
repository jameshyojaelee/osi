//! Hermetic harness shared by the conformance and eval suites.
//!
//! * [`Sandbox`] owns a temporary vault, home and `~/.osi`. Every child process gets them through
//!   `OSI_VAULT_ROOT`, `HOME` and `OSI_HOME`, and dropping it checks that nothing fell back to
//!   `$HOME/OSI-Vault`.
//! * [`Host`] is a temporary install: a copy of `shims/` plus the packs a test asks for. A studio
//!   that is not available offline is replaced by a stand-in adapter that keeps the real pack's
//!   tool list and schemas.
//! * [`Mcp`] speaks JSON-RPC to the real binary over stdio.
use ed25519_dalek::{Signer, SigningKey};
use osi_core::canonical::{canonical_json, sha256_hex};
use osi_core::manifest::TrustedKeys;
use osi_supervisor::PackCatalog;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{Receiver, channel},
    thread,
    time::Duration,
};
use tempfile::TempDir;

const REPLY_LIMIT: Duration = Duration::from_secs(30);

/// Sources and packs of the workspace under test. Read only.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// The packs under `root` and nothing else. `PackCatalog::load` would add the apps this computer's
/// user has installed in `~/.osi`.
pub fn load_catalog(root: impl AsRef<Path>) -> PackCatalog {
    PackCatalog::load_with_osi_home(root, None).unwrap()
}

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

pub fn read_json(path: impl AsRef<Path>) -> Value {
    let path = path.as_ref();
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn write_json(path: impl AsRef<Path>, value: &Value) {
    let path = path.as_ref();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap_or_else(|e| panic!("{}: {e}", from.display())) {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

// ---- Sandbox ----------------------------------------------------------------------------------

pub struct Sandbox {
    dir: TempDir,
}

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Sandbox {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["vault", "home", "osi-home", "work"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        Self { dir }
    }
    pub fn vault(&self) -> PathBuf {
        self.dir.path().join("vault")
    }
    pub fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }
    pub fn osi_home(&self) -> PathBuf {
        self.dir.path().join("osi-home")
    }
    /// Scratch space outside the vault.
    pub fn work(&self) -> PathBuf {
        self.dir.path().join("work")
    }
    /// Write a file inside the vault and return its vault-relative name.
    pub fn put<'a>(&self, name: &'a str, bytes: impl AsRef<[u8]>) -> &'a str {
        let path = self.vault().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        name
    }
    /// The vault comes from `OSI_VAULT_ROOT` only, so the override itself is under test.
    pub fn command(&self, bin: &str, host: &Path) -> Command {
        let mut cmd = Command::new(bin);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("OSI_") {
                cmd.env_remove(key);
            }
        }
        cmd.env("OSI_VAULT_ROOT", self.vault())
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("OSI_HOME", self.osi_home())
            .current_dir(self.work())
            .arg("--repo")
            .arg(host);
        cmd
    }
    /// Run one command. `Ok` is its JSON output, `Err` is the `error.v1` document.
    pub fn cli(&self, bin: &str, host: &Path, args: &[&str]) -> Result<Value, Value> {
        let out = self.command(bin, host).args(args).output().unwrap();
        let text = if out.status.success() {
            &out.stdout
        } else {
            &out.stderr
        };
        let value = serde_json::from_slice(text).unwrap_or_else(|_| {
            panic!(
                "{args:?} did not print JSON\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        if out.status.success() {
            Ok(value)
        } else {
            Err(value)
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if !thread::panicking() {
            assert!(
                !self.home().join("OSI-Vault").exists(),
                "a process ignored OSI_VAULT_ROOT and wrote to $HOME/OSI-Vault"
            );
        }
    }
}

// ---- Host -------------------------------------------------------------------------------------

pub struct Host {
    dir: TempDir,
}

impl Default for Host {
    fn default() -> Self {
        Self::new()
    }
}

impl Host {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shims = dir.path().join("shims");
        fs::create_dir_all(&shims).unwrap();
        fs::create_dir(dir.path().join("packs")).unwrap();
        for name in ["js-host.mjs", "py_host.py", "package.json"] {
            fs::copy(repo_root().join("shims").join(name), shims.join(name)).unwrap();
        }
        Self { dir }
    }
    pub fn root(&self) -> &Path {
        self.dir.path()
    }
    pub fn pack_dir(&self, slug: &str) -> PathBuf {
        self.root().join("packs").join(slug)
    }
    /// Install an unmodified copy of a shipped pack.
    pub fn real(self, slug: &str) -> Self {
        copy_dir(&repo_root().join("packs").join(slug), &self.pack_dir(slug));
        self
    }
    /// Install a shipped pack whose tools are served by `adapter` instead of the studio. Only the
    /// launch details change, so the allowlist, schemas, effects and privacy floor stay real.
    pub fn stand_in(self, slug: &str, adapter: &Path) -> Self {
        let this = self.real(slug);
        let dir = this.pack_dir(slug);
        fs::copy(adapter, dir.join("adapter.mjs")).unwrap();
        let mut manifest = read_json(dir.join("osi-app.json"));
        manifest["runtime"] = json!("web-wasm");
        manifest["entrypoint"] = js_entrypoint(slug);
        write_json(dir.join("osi-app.json"), &manifest);
        let mut schemas = read_json(dir.join("schemas.json"));
        schemas.as_object_mut().unwrap().remove("adapterTemplates");
        write_json(dir.join("schemas.json"), &schemas);
        this
    }
    /// Install a synthetic pack described by [`manifest`].
    pub fn pack(self, manifest: &Value) -> Self {
        let dir = self.pack_dir(manifest["id"].as_str().unwrap());
        write_json(dir.join("osi-app.json"), manifest);
        write_json(dir.join("schemas.json"), &tool_manifest(manifest));
        self
    }
    /// Install a synthetic pack served by JavaScript source.
    pub fn js_pack(self, manifest: &Value, source: &str) -> Self {
        let slug = manifest["id"].as_str().unwrap().to_owned();
        let mut manifest = manifest.clone();
        manifest["runtime"] = json!("web-wasm");
        manifest["entrypoint"] = js_entrypoint(&slug);
        let this = self.pack(&manifest);
        fs::write(this.pack_dir(&slug).join("adapter.mjs"), source).unwrap();
        this
    }
}

pub fn js_entrypoint(slug: &str) -> Value {
    json!({
        "command": "node",
        "args": [
            "shims/js-host.mjs", "--adapter", format!("packs/{slug}/adapter.mjs"),
            "--workspace-root", "{workspace_root}"
        ],
        "env": {},
        "cwdMode": "vault"
    })
}

pub fn capability(app: &str, tool: &str, effect: &str, batch: &str, properties: Value) -> Value {
    json!({
        "id": format!("{app}.{tool}"),
        "tool": tool,
        "description": format!("Synthetic {tool}"),
        "effect": effect,
        "batchMode": batch,
        "inputSchema": {
            "type": "object", "additionalProperties": false, "properties": properties
        }
    })
}

/// A minimal valid `osi-app.v2` manifest that starts `command args...`.
pub fn manifest(slug: &str, runtime: &str, command: &[&str], capabilities: &[Value]) -> Value {
    json!({
        "schemaVersion": "osi-app.v2",
        "id": slug,
        "name": slug,
        "version": "1.0.0",
        "tier": "B",
        "discipline": "analysis",
        "engineOwner": slug,
        "runtime": runtime,
        "entrypoint": {"command": command[0], "args": &command[1..]},
        "consumes": [{"type": "text/csv"}],
        "produces": ["osi.table/1"],
        "capabilities": capabilities,
        "permissions": {
            "vaultRead": ["Stats/**"], "vaultWrite": ["Stats/**"],
            "networkAllowlist": [], "subprocess": false
        },
        "privacyFloor": "summary_only",
        "supportedExtensions": ["csv"]
    })
}

/// The matching allowlist, `schemas.json`.
pub fn tool_manifest(manifest: &Value) -> Value {
    let tools: serde_json::Map<String, Value> = manifest["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["tool"].as_str().unwrap().to_owned(), c.clone()))
        .collect();
    json!({
        "schemaVersion": "osi-schemas.v1",
        "appId": manifest["id"],
        "allowlistOnly": true,
        "capabilities": tools
    })
}

// ---- Signed registry --------------------------------------------------------------------------

pub struct Bundle {
    pub manifest: Vec<u8>,
    pub tools: Vec<u8>,
    pub bytes: Vec<u8>,
}

impl Bundle {
    /// Package the pack folder's regular files into a deterministic `.tar.gz` archive.
    pub fn of(pack: &Path) -> Self {
        let mut names: Vec<_> = fs::read_dir(pack)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .collect();
        names.sort();
        let mut tar_gz = Vec::new();
        {
            let encoder =
                flate2::write::GzEncoder::new(&mut tar_gz, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);
            for path in names {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let data = fs::read(&path).unwrap();
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_mtime(0);
                header.set_uid(0);
                header.set_gid(0);
                header.set_cksum();
                builder
                    .append_data(&mut header, name, data.as_slice())
                    .unwrap();
            }
            let encoder = builder.into_inner().unwrap();
            encoder.finish().unwrap();
        }
        Self {
            manifest: fs::read(pack.join("osi-app.json")).unwrap(),
            tools: fs::read(pack.join("schemas.json")).unwrap(),
            bytes: tar_gz,
        }
    }
    /// Place the bundle where `osi_install` looks for a downloaded one.
    pub fn stage(&self, osi_home: &Path, app: &str, version: &str) {
        let dir = osi_home.join("cache").join(app).join(version);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("osi-app.json"), &self.manifest).unwrap();
        fs::write(dir.join("schemas.json"), &self.tools).unwrap();
        fs::write(dir.join("bundle.bin"), &self.bytes).unwrap();
    }
}

/// Sign a one-app `registry.v2` catalog and write it with its trusted key into `osi_home`.
pub fn publish_registry(osi_home: &Path, key: &SigningKey, version: u64, bundle: &Bundle) {
    let app: Value = serde_json::from_slice(&bundle.manifest).unwrap();
    let apps = json!([{
        "id": app["id"], "version": app["version"], "tier": app["tier"],
        "discipline": app["discipline"], "engineOwner": app["engineOwner"],
        "runtime": app["runtime"], "description": app["name"], "tags": ["synthetic"],
        "minHostVersion": "0.1.0",
        "platforms": {osi_supervisor::current_platform_key(): {
            "url": "https://example.invalid/bundle", "sizeBytes": bundle.bytes.len(),
            "sha256": sha256_hex(&bundle.bytes)
        }},
        "manifestSha256": sha256_hex(&bundle.manifest),
        "toolManifestSha256": sha256_hex(&bundle.tools)
    }]);
    let expires = "2099-01-01T00:00:00Z";
    let signed =
        canonical_json(&json!({"targetsVersion": version, "expiresIso": expires, "apps": apps}))
            .unwrap();
    write_json(
        osi_home.join("registry.v2.json"),
        &json!({
            "schemaVersion": "registry.v2",
            "generatedAtIso": "2026-01-01T00:00:00Z",
            "signing": {
                "targetsVersion": version, "expiresIso": expires,
                "signatures": [{
                    "keyId": "test", "sigHex": hex::encode(key.sign(signed.as_bytes()).to_bytes())
                }]
            },
            "apps": apps
        }),
    );
    let keys = TrustedKeys::from([("test".to_owned(), key.verifying_key().to_bytes())]);
    write_json(
        osi_home.join("trusted_keys.json"),
        &serde_json::to_value(keys).unwrap(),
    );
}

// ---- MCP client -------------------------------------------------------------------------------

pub struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
    /// Everything the server has written to stdout, one entry per line.
    pub transcript: Vec<String>,
}

impl Mcp {
    /// Start `openscienceinfra <global> mcp --stdio <args>` in the sandbox.
    pub fn start(
        sandbox: &Sandbox,
        bin: &str,
        host: &Path,
        global: &[&str],
        args: &[&str],
    ) -> Self {
        let mut child = sandbox
            .command(bin, host)
            .args(global)
            .args(["mcp", "--stdio"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin: child.stdin.take(),
            child,
            lines,
            next_id: 0,
            transcript: Vec::new(),
        }
    }
    pub fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }
    /// The next stdout line, which must be JSON.
    pub fn receive(&mut self) -> Value {
        let line = self.lines.recv_timeout(REPLY_LIMIT).expect("no reply");
        self.transcript.push(line.clone());
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("stdout is not JSON: {line}"))
    }
    pub fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send_raw(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        );
        let reply = self.receive();
        assert_eq!(reply["id"], id, "reply to another request: {reply}");
        reply
    }
    /// Call a tool. `Err` is the `error.v1` document.
    pub fn call(&mut self, tool: &str, arguments: Value) -> Result<Value, Value> {
        let reply = self.rpc("tools/call", json!({"name": tool, "arguments": arguments}));
        let Some(result) = reply.get("result") else {
            return Err(reply["error"]["data"].clone());
        };
        let body = result["structuredContent"].clone();
        if result["isError"] == true {
            Err(body)
        } else {
            Ok(body)
        }
    }
    pub fn run(&mut self, app: &str, tool: &str, args: Value) -> Result<Value, Value> {
        self.call("osi_run", json!({"app": app, "tool": tool, "args": args}))
    }
    /// Close stdin and return any lines that were still unread.
    pub fn finish(mut self) -> Vec<String> {
        self.stdin.take();
        self.child.wait().unwrap();
        let mut all = std::mem::take(&mut self.transcript);
        all.extend(self.lines.iter());
        all
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
