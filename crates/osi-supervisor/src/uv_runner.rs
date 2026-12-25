//! Execution lane 3 (Tier 2): Python tools in an environment that `uv` builds from a hashed lock,
//! and the form shown for an app that ships no interface of its own.
//!
//! [`UvRunner::plan`] reads the lock and refuses it unless every package is pinned and hashed.
//! [`UvRunner::run`] copies the bytes that were checked into a private directory, lets `uv` build
//! the environment from that copy, and starts the tool with the environment's own Python. The
//! project directory is never written to, and nothing is built from source.

use crate::installer::reject_link;
use crate::ipc::ensure_private_dir_0700;
use crate::transport::{ChildSpawnSpec, NativeCliOutput, run_native_cli};
use fs2::FileExt;
use osi_core::canonical::{canonical_sha256, sha256_hex};
use osi_core::manifest::AppManifest;
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::{ErrorCode, OsiError, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use toml_edit::{DocumentMut, Item, TableLike};

const MAX_LOCK_BYTES: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------------------------
// Hash-locked runner

#[derive(Debug, Clone)]
pub enum UvLock {
    /// A `requirements.txt` in which every entry is pinned with `==` and carries `--hash`.
    Requirements { file: PathBuf },
    /// A directory holding `pyproject.toml` and `uv.lock`.
    Project { dir: PathBuf },
}

#[derive(Debug, Clone)]
pub struct UvRunnerSpec {
    pub lock: UvLock,
    /// What the environment's Python runs, for example a script path and its arguments.
    pub python_args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Digest of the lock file that the signed manifest names, when it names one.
    pub expected_lock_sha256: Option<String>,
    /// `3.12` or `3.12.4`. `uv` picks an installed Python when absent.
    pub python_version: Option<String>,
}

impl UvRunnerSpec {
    pub fn new(lock: UvLock, python_args: Vec<String>) -> Self {
        Self {
            lock,
            python_args,
            env: BTreeMap::new(),
            expected_lock_sha256: None,
            python_version: None,
        }
    }
}

/// One process of a plan. The parent environment is cleared; `env` is added to what remains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UvCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct UvPlan {
    pub lock_sha256: String,
    pub package_count: usize,
    pub environment_dir: PathBuf,
    /// `uv` commands that build the environment, in order.
    pub build: Vec<UvCommand>,
    pub entry: UvCommand,
    /// The checked bytes `uv` will read, by file name.
    snapshot: Vec<(&'static str, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct UvRunner {
    pub uv: PathBuf,
    /// Private directory for environments, one per lock.
    pub envs_dir: PathBuf,
    /// Working directory of the tool.
    pub cwd: PathBuf,
    pub privacy: PrivacyShield,
    /// `uv`'s own default when absent.
    pub cache_dir: Option<PathBuf>,
}

impl UvRunner {
    /// Check the lock and return the exact commands. Starts no process and writes nothing.
    pub fn plan(&self, spec: &UvRunnerSpec) -> Result<UvPlan> {
        if spec.python_args.is_empty() || spec.python_args.iter().any(|a| a.contains('\0')) {
            return Err(OsiError::invalid("A Python script or module is required"));
        }
        if spec.env.keys().any(|k| changes_resolution(k)) {
            return Err(OsiError::invalid(
                "Environment variable would change what Python or uv loads",
            ));
        }
        if spec
            .python_version
            .as_deref()
            .is_some_and(|v| !is_python_version(v))
        {
            return Err(OsiError::invalid(
                "Python version must look like 3.12 or 3.12.4",
            ));
        }

        let snapshot = match &spec.lock {
            UvLock::Requirements { file } => vec![("requirements.txt", read_lock_file(file)?)],
            UvLock::Project { dir } => {
                let uv_lock = read_lock_file(&dir.join("uv.lock"))?;
                let pyproject = read_lock_file(&dir.join("pyproject.toml"))?;
                check_pyproject_toml(&pyproject)?;
                vec![("uv.lock", uv_lock), ("pyproject.toml", pyproject)]
            }
        };
        let lock_sha256 = sha256_hex(&snapshot[0].1);
        if spec
            .expected_lock_sha256
            .as_deref()
            .is_some_and(|expected| !expected.eq_ignore_ascii_case(&lock_sha256))
        {
            return Err(unverified(
                "Lock file does not match the digest in the manifest",
            ));
        }
        let text = std::str::from_utf8(&snapshot[0].1)
            .map_err(|_| OsiError::invalid("Lock file is not UTF-8 text"))?;
        let package_count = match spec.lock {
            UvLock::Requirements { .. } => check_requirements(text)?,
            UvLock::Project { .. } => check_uv_lock(text)?,
        };

        let key = canonical_sha256(&json!({
            "files": snapshot.iter().map(|(name, bytes)| json!([name, sha256_hex(bytes)])).collect::<Vec<_>>(),
            "python": spec.python_version,
        }))?;
        let environment_dir = self.envs_dir.join(key);
        let build = self.build_commands(spec, &environment_dir);
        let mut env = spec.env.clone();
        env.insert("PYTHONNOUSERSITE".into(), "1".into());
        env.insert("PYTHONDONTWRITEBYTECODE".into(), "1".into());
        env.insert("PYTHONSAFEPATH".into(), "1".into());
        Ok(UvPlan {
            lock_sha256,
            package_count,
            entry: UvCommand {
                program: venv_python(&environment_dir),
                args: spec.python_args.clone(),
                env,
            },
            environment_dir,
            build,
            snapshot,
        })
    }

    /// Build the environment if needed, then run the tool. `timeout` covers both.
    pub fn run(
        &self,
        spec: &UvRunnerSpec,
        exit_map: Option<&BTreeMap<String, String>>,
        timeout: Duration,
    ) -> Result<NativeCliOutput> {
        let deadline = Instant::now() + timeout;
        let plan = self.plan(spec)?;
        ensure_private_dir_0700(&self.envs_dir)?;
        ensure_private_dir_0700(&plan.environment_dir)?;
        {
            let _lock = lock_environment(&plan.environment_dir)?;
            for (name, bytes) in &plan.snapshot {
                let path = plan.environment_dir.join(name);
                reject_link(&path)?;
                fs::write(path, bytes)?;
            }
            for command in &plan.build {
                let out = self.execute(command, &plan.environment_dir, None, deadline)?;
                if out.exit_code != 0 {
                    return Err(OsiError::new(
                        ErrorCode::SubprocessError,
                        "uv could not build the locked environment. Offline, every wheel must already be in the uv cache",
                    ));
                }
            }
        }
        self.execute(&plan.entry, &self.cwd, exit_map, deadline)
    }

    fn execute(
        &self,
        command: &UvCommand,
        cwd: &Path,
        exit_map: Option<&BTreeMap<String, String>>,
        deadline: Instant,
    ) -> Result<NativeCliOutput> {
        let spec = ChildSpawnSpec {
            command: command.program.to_string_lossy().into_owned(),
            args: command.args.clone(),
            env: BTreeMap::new(),
            supervisor_env: command.env.clone(),
            cwd: cwd.to_path_buf(),
            privacy: self.privacy,
        };
        run_native_cli(
            &spec,
            exit_map,
            deadline.saturating_duration_since(Instant::now()),
        )
    }

    fn build_commands(&self, spec: &UvRunnerSpec, dir: &Path) -> Vec<UvCommand> {
        let venv = path_arg(&dir.join("venv"));
        // Settings come from these arguments only, never from a uv.toml found on the machine.
        let mut common = vec!["--no-config".to_owned(), "--no-python-downloads".to_owned()];
        if let Some(cache) = &self.cache_dir {
            common.extend(["--cache-dir".to_owned(), path_arg(cache)]);
        }
        let python = spec
            .python_version
            .iter()
            .flat_map(|v| ["--python".to_owned(), v.clone()]);
        let command = |head: &[&str], tail: Vec<String>, env: BTreeMap<String, String>| UvCommand {
            program: self.uv.clone(),
            args: head
                .iter()
                .map(|s| (*s).to_owned())
                .chain(common.clone())
                .chain(tail)
                .collect(),
            env,
        };

        match spec.lock {
            UvLock::Requirements { .. } => {
                let mut sync = vec![
                    "--python".to_owned(),
                    path_arg(&venv_python(dir)),
                    path_arg(&dir.join("requirements.txt")),
                ];
                if self.privacy.tier == PrivacyTier::StrictOffline {
                    sync.insert(0, "--offline".into());
                }
                vec![
                    command(
                        &["venv", "--no-project", "--allow-existing"],
                        python.chain([venv]).collect(),
                        BTreeMap::new(),
                    ),
                    command(
                        &["pip", "sync", "--require-hashes", "--only-binary", ":all:"],
                        sync,
                        BTreeMap::new(),
                    ),
                ]
            }
            // The project itself is not installed: building it would run an unhashed build backend.
            UvLock::Project { .. } => vec![command(
                &[
                    "sync",
                    "--frozen",
                    "--offline",
                    "--no-build",
                    "--no-install-project",
                    "--no-default-groups",
                ],
                python
                    .chain(["--project".to_owned(), path_arg(dir)])
                    .collect(),
                BTreeMap::from([("UV_PROJECT_ENVIRONMENT".to_owned(), venv)]),
            )],
        }
    }
}

fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn venv_python(environment_dir: &Path) -> PathBuf {
    let venv = environment_dir.join("venv");
    if cfg!(windows) {
        venv.join("Scripts").join("python.exe")
    } else {
        venv.join("bin").join("python")
    }
}

#[cfg(unix)]
fn apply_nofollow_nonblock(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64"
        )
    ))]
    {
        opts.custom_flags(0x20000 | 0x0800); // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        opts.custom_flags(0x8000 | 0x0800); // O_NOFOLLOW | O_NONBLOCK
    }
}

fn lock_environment(dir: &Path) -> Result<File> {
    let path = dir.join("build.lock");
    reject_link(&path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        apply_nofollow_nonblock(&mut opts);
    }
    let file = opts.open(path).map_err(|e| {
        if matches!(e.raw_os_error(), Some(62 | 40)) {
            OsiError::new(
            ErrorCode::PathTraversal,
            "Refusing symlink or non-regular lock file",
        )
        } else {
            e.into()
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(OsiError::new(ErrorCode::PathTraversal, "Refusing symlink or non-regular lock file"));
    }
    FileExt::lock_exclusive(&file)?;
    Ok(file)
}

fn unverified(message: &'static str) -> OsiError {
    OsiError::new(ErrorCode::SignatureVerificationFailed, message)
}

fn changes_resolution(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    ["UV_", "PIP_", "PYTHON", "LD_", "DYLD_"]
        .iter()
        .any(|p| key.starts_with(p))
        || matches!(key.as_str(), "PATH" | "HOME" | "VIRTUAL_ENV")
}

fn is_python_version(version: &str) -> bool {
    let parts: Vec<_> = version.split('.').collect();
    (2..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn read_lock_file(path: &Path) -> Result<Vec<u8>> {
    reject_link(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        apply_nofollow_nonblock(&mut opts);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if matches!(e.raw_os_error(), Some(62 | 40)) => return Err(OsiError::new(ErrorCode::PathTraversal, "Refusing symlink or non-regular lock file")),
        Err(_) => {
            return Err(OsiError::new(
                ErrorCode::NotFound,
                "A hash-locked requirements.txt or uv.lock project is required",
            ));
        }
    };
    if !file.metadata()?.is_file() {
        return Err(OsiError::new(ErrorCode::PathTraversal, "Refusing symlink or non-regular lock file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_LOCK_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_LOCK_BYTES {
        return Err(OsiError::invalid("Lock file is too large"));
    }
    Ok(bytes)
}

fn check_pyproject_toml(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| OsiError::invalid("pyproject.toml is not UTF-8 text"))?;
    let doc = text
        .parse::<DocumentMut>()
        .map_err(|_| OsiError::invalid("pyproject.toml is not valid TOML"))?;
    if let Some(uv_tbl) = doc
        .get("tool")
        .and_then(Item::as_table_like)
        .and_then(|t| t.get("uv"))
        .and_then(Item::as_table_like)
    {
        for forbidden in [
            "index",
            "index-url",
            "extra-index-url",
            "find-links",
            "sources",
            "allow-insecure-host",
            "no-binary",
            "no-build-isolation",
        ] {
            if uv_tbl.get(forbidden).is_some() {
                return Err(OsiError::invalid(
                    "pyproject.toml [tool.uv] index, source or binary overrides are not allowed in a locked project",
                ));
            }
        }
    }
    Ok(())
}

fn is_strong_hash(hash: &str) -> bool {
    let Some((algorithm, digest)) = hash.split_once(':') else {
        return false;
    };
    let length = match algorithm {
        "sha256" => 64,
        "sha384" => 96,
        "sha512" => 128,
        _ => return false,
    };
    digest.len() == length && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Accepts only `name[extras]==version ; marker --hash=...` entries. Returns how many there are.
fn check_requirements(text: &str) -> Result<usize> {
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r')
    {
        return Err(OsiError::invalid(
            "Control characters and tabs are not allowed in a locked requirements file",
        ));
    }
    let mut entries = 0;
    let mut entry = String::new();
    for raw_line in text.lines().chain([""]) {
        let trimmed = raw_line.trim();
        let line = if trimmed.starts_with('#') {
            ""
        } else {
            strip_inline_comment(trimmed)
        };
        if let Some(part) = line.strip_suffix('\\') {
            entry.push_str(part);
            entry.push(' ');
            continue;
        }
        entry.push_str(line);
        if !entry.trim().is_empty() {
            check_requirement(entry.trim())?;
            entries += 1;
        }
        entry.clear();
    }
    if entries == 0 {
        return Err(OsiError::invalid("Requirements file lists no packages"));
    }
    Ok(entries)
}

/// Strip `# ...` comments only when `#` occurs outside quotes and is preceded by ASCII whitespace.
fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'\'' || b == b'"' => quote = Some(b),
            None if b == b'#' && idx > 0 && bytes[idx - 1].is_ascii_whitespace() => {
                return line[..idx].trim_end();
            }
            None => {}
        }
    }
    line.trim_end()
}

/// Split an unquoted requirement line into `(requirement_and_marker, cli_option_tokens)` where
/// any `-` outside quotes preceded by ASCII whitespace or `;` begins CLI options.
fn split_requirement_and_options(entry: &str) -> Result<(&str, Vec<&str>)> {
    let bytes = entry.as_bytes();
    let mut quote: Option<u8> = None;
    let mut option_starts = Vec::new();

    for (idx, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'\'' || b == b'"' => quote = Some(b),
            None if b == b'-'
                && idx > 0
                && (bytes[idx - 1].is_ascii_whitespace() || bytes[idx - 1] == b';') =>
            {
                option_starts.push(idx);
            }
            None => {}
        }
    }

    if quote.is_some() {
        return Err(OsiError::invalid(
            "Unclosed quote in locked requirements entry",
        ));
    }

    if option_starts.is_empty() {
        return Ok((entry, Vec::new()));
    }

    let first = option_starts[0];
    let req_part = entry[..first].trim_end();
    let mut opts = Vec::with_capacity(option_starts.len());
    for (pos, &start) in option_starts.iter().enumerate() {
        let end = option_starts
            .get(pos + 1)
            .copied()
            .unwrap_or(entry.len());
        opts.push(entry[start..end].trim());
    }
    Ok((req_part, opts))
}

fn is_valid_pep508_marker(marker: &str) -> bool {
    let bytes = marker.as_bytes();
    let mut i = 0usize;
    let mut paren_depth = 0i32;
    let mut saw_token = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            paren_depth -= 1;
            if paren_depth < 0 {
                return false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != q {
                if bytes[i].is_ascii_control() || bytes[i] == b'\\' {
                    return false;
                }
                i += 1;
            }
            if i >= bytes.len() {
                return false;
            }
            let _literal = &marker[start..i];
            i += 1;
            saw_token = true;
            continue;
        }
        if let Some(op_len) = ["===", "==", "!=", "<=", ">=", "~=", "<", ">"]
            .iter()
            .find(|op| marker[i..].starts_with(*op))
            .map(|op| op.len())
        {
            i += op_len;
            saw_token = true;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &marker[start..i];
            let valid_ident = matches!(
                ident,
                "python_version"
                    | "python_full_version"
                    | "os_name"
                    | "sys_platform"
                    | "platform_release"
                    | "platform_system"
                    | "platform_version"
                    | "platform_machine"
                    | "platform_python_implementation"
                    | "implementation_name"
                    | "implementation_version"
                    | "extra"
                    | "and"
                    | "or"
                    | "not"
                    | "in"
            );
            if !valid_ident {
                return false;
            }
            saw_token = true;
            continue;
        }
        return false;
    }

    saw_token && paren_depth == 0
}

fn check_requirement(entry: &str) -> Result<()> {
    if entry.starts_with('-') {
        return Err(OsiError::invalid(
            "Options, includes and editable installs are not allowed in a locked requirements file",
        ));
    }
    let (requirement, options) = split_requirement_and_options(entry)?;
    let mut hashes = 0;
    for option in options {
        let Some(hash) = option.strip_prefix("--hash=") else {
            return Err(OsiError::invalid(
                "Only --hash may follow a locked requirement",
            ));
        };
        if hash.bytes().any(|b| b.is_ascii_whitespace() || b == b';') {
            return Err(OsiError::invalid(
                "Only --hash may follow a locked requirement",
            ));
        }
        if is_strong_hash(hash) {
            hashes += 1;
        } else {
            return Err(unverified("Package hash must be sha256, sha384 or sha512"));
        }
    }

    let (pinned, marker_opt) = match requirement.split_once(';') {
        Some((p, m)) => {
            if m.contains(';') {
                return Err(OsiError::invalid(
                    "Malformed environment marker in locked requirement",
                ));
            }
            (p, Some(m.trim()))
        }
        None => (requirement, None),
    };

    if let Some(marker) = marker_opt
        && (marker.is_empty() || !is_valid_pep508_marker(marker))
    {
        return Err(OsiError::invalid(
            "Invalid or unsafe PEP 508 environment marker in locked requirement",
        ));
    }

    let is_pinned = pinned
        .trim()
        .split_once("==")
        .is_some_and(|(name, version)| {
            let (name, extras) = match name.split_once('[') {
                Some((name, rest)) => (name, rest.strip_suffix(']')),
                None => (name, Some("")),
            };
            is_package_name(name)
                && extras.is_some_and(|e| {
                    e.is_empty() || e.split(',').all(|x| is_package_name(x.trim()))
                })
                && !version.is_empty()
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".!+_-".contains(&b))
        });
    if !is_pinned {
        return Err(OsiError::invalid(
            "Every requirement must be pinned as name==version",
        ));
    }
    if hashes == 0 {
        return Err(unverified("Every requirement must carry a hash"));
    }
    Ok(())
}

fn is_package_name(name: &str) -> bool {
    let edge = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_alphanumeric());
    edge(name.bytes().next())
        && edge(name.bytes().last())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Every package must come from an HTTPS index with a hash on each file; the only exception is
/// the project itself. Returns the number of index packages.
fn check_uv_lock(text: &str) -> Result<usize> {
    let doc = text
        .parse::<DocumentMut>()
        .map_err(|_| OsiError::invalid("uv.lock is not valid TOML"))?;
    if doc.get("version").and_then(Item::as_integer) != Some(1) {
        return Err(OsiError::invalid("Unsupported uv.lock version"));
    }
    let packages = doc
        .get("package")
        .and_then(Item::as_array_of_tables)
        .ok_or_else(|| OsiError::invalid("uv.lock lists no packages"))?;
    let mut count = 0;
    for package in packages {
        let source = package
            .get("source")
            .and_then(Item::as_table_like)
            .ok_or_else(|| OsiError::invalid("uv.lock package has no source"))?;
        let text_of = |key| source.get(key).and_then(Item::as_str);
        if let Some(index) = text_of("registry") {
            if !index.starts_with("https://") {
                return Err(OsiError::invalid(
                    "uv.lock packages must come from an HTTPS index",
                ));
            }
            check_locked_files(package)?;
            count += 1;
        } else if text_of("editable").or_else(|| text_of("virtual")) != Some(".") {
            return Err(unverified(
                "uv.lock has a git, URL or local path package that no index hash covers",
            ));
        }
    }
    Ok(count)
}

fn verify_locked_dist_table(tbl: &dyn TableLike) -> Result<()> {
    if tbl.get("path").is_some() || tbl.get("git").is_some() || tbl.get("editable").is_some() {
        return Err(unverified(
            "uv.lock has a local path, editable or git distribution that no index hash covers",
        ));
    }
    if let Some(url_item) = tbl.get("url") {
        let Some(url) = url_item.as_str() else {
            return Err(OsiError::invalid("uv.lock distribution url must be a string"));
        };
        if !url.starts_with("https://") {
            return Err(OsiError::invalid(
                "uv.lock package file URL must use HTTPS",
            ));
        }
    }
    let hash_ok = tbl
        .get("hash")
        .and_then(Item::as_str)
        .is_some_and(is_strong_hash);
    if !hash_ok {
        return Err(unverified("uv.lock has a package file without a hash"));
    }
    Ok(())
}

fn check_locked_files(package: &dyn TableLike) -> Result<()> {
    let mut files = 0;
    if let Some(sdist_item) = package.get("sdist") {
        let Some(sdist_tbl) = sdist_item.as_table_like() else {
            return Err(unverified("uv.lock has a malformed sdist entry"));
        };
        files += 1;
        verify_locked_dist_table(sdist_tbl)?;
    }
    if let Some(wheels_item) = package.get("wheels") {
        if let Some(arr) = wheels_item.as_array() {
            for wheel in arr {
                let Some(wheel_tbl) = wheel.as_inline_table() else {
                    return Err(unverified("uv.lock has a malformed wheel entry"));
                };
                files += 1;
                verify_locked_dist_table(wheel_tbl)?;
            }
        } else if let Some(tables) = wheels_item.as_array_of_tables() {
            for wheel_tbl in tables {
                files += 1;
                verify_locked_dist_table(wheel_tbl)?;
            }
        } else {
            return Err(unverified("uv.lock has a malformed wheels entry"));
        }
    }
    if files == 0 {
        return Err(unverified("uv.lock has a package without any hashed file"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Auto-UI

/// Schema keyword with which a manifest picks an input widget by name.
const WIDGET_HINT: &str = "x-osi-widget";
/// Schema keyword marking a string as a path inside the vault.
pub(crate) const VAULT_PATH: &str = "x-osi-vault-path";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InputWidget {
    PlateMap,
    ImageRoiLanes,
    SequenceEditor,
    File,
    Text,
    Number,
    Toggle,
    Select,
    List,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResultViewer {
    Table,
    Figure,
    ContactSheet,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoUiField {
    pub name: String,
    pub label: String,
    pub widget: InputWidget,
    pub required: bool,
    /// The tool receives a vault path, not the content.
    pub by_path: bool,
    /// A pixel scale. It has no default: the person enters it or it comes from the image.
    pub calibration: bool,
    /// The property's own schema, for limits, options and validation.
    pub schema: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoUiResult {
    pub viewer: ResultViewer,
    /// Output fields shown in this viewer. Empty when it shows files the run produced.
    pub fields: Vec<String>,
    /// Contact sheets hide sample names until the person unblinds them.
    pub blinded: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoUiForm {
    pub capability_id: String,
    pub tool: String,
    pub description: String,
    pub effect: String,
    pub batch_mode: String,
    /// The run changes files or sends data out, so the person approves it first.
    pub requires_approval: bool,
    /// The result has p-values, so a confirmed `design.v1` comes first.
    pub requires_confirmed_design: bool,
    pub fields: Vec<AutoUiField>,
    pub results: Vec<AutoUiResult>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoUiDescriptor {
    pub schema_version: &'static str,
    pub app_id: String,
    pub app_name: String,
    pub app_version: String,
    pub palette: &'static str,
    /// No form can change the vault, reach the network or start other programs.
    pub read_only: bool,
    pub forms: Vec<AutoUiForm>,
}

/// Describe a form and result viewers for each capability. The same manifest always gives the
/// same descriptor.
pub fn build_auto_ui_descriptor(manifest: &AppManifest) -> AutoUiDescriptor {
    let grants = |key: &str| {
        manifest.permissions[key]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    };
    let makes_figures = manifest
        .produces
        .iter()
        .any(|t| t.starts_with("osi.panel.") || t.starts_with("image/") || t == "application/pdf");
    let forms: Vec<_> = manifest
        .capabilities
        .iter()
        .map(|cap| {
            let output = cap.output_schema.as_ref();
            AutoUiForm {
                capability_id: cap.id.clone(),
                tool: cap.tool.clone(),
                description: cap.description.clone(),
                effect: cap.effect.clone(),
                batch_mode: cap.batch_mode.clone(),
                requires_approval: !matches!(cap.effect.as_str(), "read" | "compute"),
                requires_confirmed_design: output.is_some_and(reports_p_values),
                fields: input_fields(&cap.input_schema),
                results: result_viewers(
                    output,
                    makes_figures && cap.effect == "compute",
                    cap.batch_mode == "per_file",
                ),
            }
        })
        .collect();
    AutoUiDescriptor {
        schema_version: "osi.auto-ui/1",
        app_id: manifest.id.clone(),
        app_name: manifest.name.clone(),
        app_version: manifest.version.clone(),
        palette: "okabe-ito",
        read_only: forms.iter().all(|f| !f.requires_approval)
            && !grants("vaultWrite")
            && !grants("networkAllowlist")
            && manifest.permissions["subprocess"] != true,
        forms,
    }
}

/// Properties of an object schema, including those that only a combined branch declares.
fn properties(schema: &Value) -> BTreeMap<&str, &Value> {
    let mut found = BTreeMap::new();
    for key in ["allOf", "anyOf", "oneOf"] {
        for branch in schema[key].as_array().into_iter().flatten() {
            found.extend(properties(branch));
        }
    }
    if let Some(own) = schema["properties"].as_object() {
        found.extend(own.iter().map(|(name, s)| (name.as_str(), s)));
    }
    found
}

fn input_fields(schema: &Value) -> Vec<AutoUiField> {
    let required: Vec<&str> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut fields: Vec<_> = properties(schema)
        .into_iter()
        .map(|(name, property)| {
            let calibration = is_scale(name);
            let mut schema = property.clone();
            if let (true, Some(map)) = (calibration, schema.as_object_mut()) {
                map.remove("default");
            }
            AutoUiField {
                name: name.to_owned(),
                label: property["title"]
                    .as_str()
                    .map_or_else(|| label(name), str::to_owned),
                widget: input_widget(name, property),
                required: required.contains(&name),
                by_path: takes_path(name, property),
                calibration,
                schema,
            }
        })
        .collect();
    // Required fields first, in the manifest's order; the rest stay sorted by name.
    fields.sort_by_key(|f| {
        required
            .iter()
            .position(|r| *r == f.name)
            .unwrap_or(usize::MAX)
    });
    fields
}

/// `umPerPx`, `um_per_px` and `UM-per-px` are the same name.
fn plain(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_scale(name: &str) -> bool {
    matches!(
        plain(name).as_str(),
        "umperpx" | "pxperum" | "umperpixel" | "pixelsperum" | "pixelsizeum"
    )
}

/// `imagePath` becomes `Image path`.
fn label(name: &str) -> String {
    let mut out = String::new();
    let mut previous_lower = false;
    for c in name.chars() {
        if c == '_' || c == '-' {
            out.push(' ');
        } else if c.is_ascii_uppercase() && previous_lower {
            out.push(' ');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
        previous_lower = c.is_ascii_lowercase();
    }
    match out.get(..1) {
        Some(first) => first.to_ascii_uppercase() + &out[1..],
        None => out,
    }
}

/// The one non-null type a schema allows, if there is exactly one.
fn single_type(schema: &Value) -> Option<&str> {
    match &schema["type"] {
        Value::String(t) => Some(t),
        Value::Array(types) => {
            let mut types = types
                .iter()
                .filter_map(Value::as_str)
                .filter(|t| *t != "null");
            types.next().filter(|_| types.next().is_none())
        }
        _ => None,
    }
}

fn takes_path(name: &str, schema: &Value) -> bool {
    if schema[VAULT_PATH] == true || schema["items"][VAULT_PATH] == true {
        return true;
    }
    let name = plain(name);
    let text =
        single_type(schema) == Some("string") || single_type(&schema["items"]) == Some("string");
    text && !name.ends_with("nameorpath")
        && ["path", "paths", "file", "files", "outdir"]
            .iter()
            .any(|end| name.ends_with(end))
}

fn input_widget(name: &str, schema: &Value) -> InputWidget {
    use InputWidget::*;
    match schema[WIDGET_HINT].as_str() {
        Some("plate-map") => return PlateMap,
        Some("image-roi-lanes") => return ImageRoiLanes,
        Some("sequence-editor") => return SequenceEditor,
        Some("file") => return File,
        _ => {}
    }
    if schema.get("enum").is_some() {
        return Select;
    }
    let kind = single_type(schema);
    let is_text = kind == Some("string");
    let plain_name = plain(name);
    match plain_name.as_str() {
        "plate" | "platemap" | "platetext" | "platelayout" | "wells" => return PlateMap,
        "image" | "imagepath" | "imagefile" | "gelimage" => return ImageRoiLanes,
        _ if is_text && plain_name.ends_with("sequence") => return SequenceEditor,
        _ => {}
    }
    if takes_path(name, schema) {
        return File;
    }
    match kind {
        Some("string") => Text,
        Some("number" | "integer") => Number,
        Some("boolean") => Toggle,
        Some("array")
            if matches!(
                single_type(&schema["items"]),
                Some("string" | "number" | "integer")
            ) =>
        {
            List
        }
        _ => Json,
    }
}

fn result_viewers(
    output: Option<&Value>,
    makes_figures: bool,
    per_file: bool,
) -> Vec<AutoUiResult> {
    let mut by_viewer: BTreeMap<ResultViewer, Vec<String>> = BTreeMap::new();
    for (name, schema) in output.map(properties).unwrap_or_default() {
        let viewer = match plain(name).as_str() {
            "svg" | "png" | "figure" | "panel" | "plot" | "figurepath" | "svgpath" | "pngpath" => {
                ResultViewer::Figure
            }
            "figures" | "panels" | "images" | "thumbnails" | "contactsheet"
                if single_type(schema) == Some("array") =>
            {
                ResultViewer::ContactSheet
            }
            _ => ResultViewer::Table,
        };
        by_viewer.entry(viewer).or_default().push(name.to_owned());
    }
    if makes_figures {
        // One figure per input file is easier to compare side by side.
        let viewer = if per_file {
            ResultViewer::ContactSheet
        } else {
            ResultViewer::Figure
        };
        by_viewer.entry(viewer).or_default();
    }
    by_viewer
        .into_iter()
        .map(|(viewer, fields)| AutoUiResult {
            viewer,
            fields,
            blinded: viewer == ResultViewer::ContactSheet,
        })
        .collect()
}

fn reports_p_values(schema: &Value) -> bool {
    properties(schema).into_iter().any(|(name, property)| {
        let name = plain(name);
        name.ends_with("pvalue")
            || name.ends_with("qvalue")
            || matches!(name.as_str(), "p" | "q" | "pval" | "qval" | "padj" | "fdr")
            || reports_p_values(property)
            || reports_p_values(&property["items"])
    })
}
