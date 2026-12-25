use crate::{
    ErrorCode, OsiError, Result,
    canonical::{canonical_json, sha256_hex, uuid_v7},
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub const STUDIO_FOLDERS: &[(&str, &str)] = &[
    ("pstash", "Plasmids"),
    ("flowcyto", "Cytometry"),
    ("pixelogy", "Imaging"),
    ("cytocount", "CellCounts"),
    ("bondsmith", "Chemistry"),
    ("sigcurve", "Stats"),
    ("figsmith", "Figures"),
    ("lab-skills", "Stats"),
    ("handoff", "Handoff"),
];
pub const COPY_LIMIT: u64 = 25 * 1024 * 1024;

pub fn default_vault_root() -> PathBuf {
    if let Some(root) = env::var_os("OSI_VAULT_ROOT").filter(|x| !x.is_empty()) {
        return root.into();
    }
    let home = env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|x| !x.is_empty())
        .expect("Set OSI_VAULT_ROOT when the home directory is unavailable");
    let base = PathBuf::from(home);
    #[cfg(target_os = "ios")]
    let base = base.join("Documents");
    base.join("OSI-Vault")
}

pub(crate) fn component(s: &str) -> Result<()> {
    if s.is_empty()
        || s.starts_with('.')
        || s.ends_with('.')
        || s.trim() != s
        || s.len() > 255
        || s.contains(['/', '\\', ':'])
        || s.chars().any(char::is_control)
    {
        return Err(OsiError::path());
    }
    Ok(())
}
pub fn validate_relative_name(path: &str) -> Result<()> {
    path.split('/').try_for_each(component)
}
pub(crate) fn reject_link(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_symlink() => Err(OsiError::path()),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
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

fn map_nofollow_open_err(err: std::io::Error) -> OsiError {
    // ELOOP is 62 on macOS/iOS and 40 on Linux when O_NOFOLLOW intercepts a symlink swap.
    if matches!(err.raw_os_error(), Some(62 | 40)) {
        return OsiError::path();
    }
    err.into()
}

/// Open or create a lock file without following symlinks (`O_NOFOLLOW | O_NONBLOCK`) and verify
/// the opened descriptor is a regular file (rejecting FIFOs/devices/directories).
pub fn open_lock_nofollow(path: &Path) -> Result<File> {
    reject_link(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        apply_nofollow_nonblock(&mut opts);
    }
    let file = opts.open(path).map_err(map_nofollow_open_err)?;
    if !file.metadata()?.is_file() {
        return Err(OsiError::path());
    }
    Ok(file)
}

/// Read an optional regular state file without following symlinks (`O_NOFOLLOW | O_NONBLOCK`)
/// and with an explicit upper bound `max_bytes`.
pub fn read_regular_nofollow(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    reject_link(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        apply_nofollow_nonblock(&mut opts);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(map_nofollow_open_err(e)),
    };
    if !file.metadata()?.is_file() {
        return Err(OsiError::path());
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(OsiError::invalid("State file exceeds size limit"));
    }
    Ok(Some(buf))
}

/// Open or create an append-only regular file without following symlinks (`O_NOFOLLOW | O_NONBLOCK`).
pub(crate) fn open_append_nofollow(path: &Path) -> Result<File> {
    reject_link(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        apply_nofollow_nonblock(&mut opts);
    }
    let file = opts.open(path).map_err(map_nofollow_open_err)?;
    if !file.metadata()?.is_file() {
        return Err(OsiError::path());
    }
    Ok(file)
}

/// Open an existing regular file for writing/truncation without following symlinks (`O_NOFOLLOW | O_NONBLOCK`).
pub(crate) fn open_write_nofollow(path: &Path) -> Result<File> {
    reject_link(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        apply_nofollow_nonblock(&mut opts);
    }
    let file = opts.open(path).map_err(map_nofollow_open_err)?;
    if !file.metadata()?.is_file() {
        return Err(OsiError::path());
    }
    Ok(file)
}
/// Open an existing regular file for reading without following symlinks (`O_NOFOLLOW | O_NONBLOCK`).
pub(crate) fn open_read_nofollow(path: &Path) -> Result<File> {
    reject_link(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        apply_nofollow_nonblock(&mut opts);
    }
    let file = opts.open(path).map_err(map_nofollow_open_err)?;
    if !file.metadata()?.is_file() {
        return Err(OsiError::invalid("Expected a regular file"));
    }
    Ok(file)
}

pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        reject_link(path)?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        apply_nofollow_nonblock(&mut opts);
        opts.open(path).map_err(map_nofollow_open_err)?.sync_all()?;
    }
    Ok(())
}
/// Low-level write for trusted, already confined parent directories.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(OsiError::path)?;
    reject_link(path)?;
    let tmp = parent.join(format!(".{}.tmp", uuid_v7()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(&tmp)?;
    let result = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_dir(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[derive(Clone, Debug)]
pub struct Vault {
    root: PathBuf,
}

impl Vault {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        reject_link(root)?;
        fs::create_dir_all(root)?;
        Ok(Self {
            root: root.canonicalize()?,
        })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    fn confined(&self, relative: &str, existing: bool) -> Result<PathBuf> {
        validate_relative_name(relative)?;
        let mut p = self.root.clone();
        reject_link(&p)?;
        for part in relative.split('/') {
            p.push(part);
            reject_link(&p)?;
            if p.try_exists()? {
                if !p.canonicalize()?.starts_with(&self.root) {
                    return Err(OsiError::path());
                }
            } else if existing {
                return Err(OsiError::new(
                    ErrorCode::NotFound,
                    "Vault resource not found",
                ));
            }
        }
        Ok(p)
    }
    pub fn resolve_existing(&self, name: &str) -> Result<PathBuf> {
        self.confined(name.strip_prefix("vault://").unwrap_or(name), true)
    }
    pub fn resolve_for_write(&self, name: &str) -> Result<PathBuf> {
        self.confined(name, false)
    }
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let p = self.resolve_for_write(name)?;
        fs::create_dir_all(p.parent().ok_or_else(OsiError::path)?)?;
        atomic_write(&self.resolve_for_write(name)?, bytes)?;
        Ok(p)
    }
    pub fn init_project(&self, name: &str) -> Result<Self> {
        component(name)?;
        let project = Self::new(self.resolve_for_write(name)?)?;
        for folder in STUDIO_FOLDERS
            .iter()
            .map(|(_, f)| *f)
            .chain(["Raw", "Ledger", "Reviews"])
        {
            fs::create_dir_all(project.resolve_for_write(folder)?)?;
        }
        reject_link(&project.root.join(".osi"))?;
        fs::create_dir_all(project.root.join(".osi"))?;
        if !project.resolve_for_write("osi-refs.json")?.try_exists()? {
            project.write_atomic("osi-refs.json", br#"{"schema":"osi.refs/1","refs":[]}"#)?;
        }
        Ok(project)
    }
    pub fn project(&self, name: Option<&str>) -> Result<Self> {
        let Some(name) = name else {
            return Ok(self.clone());
        };
        component(name)?;
        for marker in ["osi.yaml", "osi-refs.json"] {
            if self
                .resolve_for_write(&format!("{name}/{marker}"))?
                .is_file()
            {
                return Self::new(self.resolve_existing(name)?);
            }
        }
        for (_, folder) in STUDIO_FOLDERS {
            if self.resolve_for_write(folder)?.is_dir() {
                return Ok(self.clone());
            }
        }
        Err(OsiError::new(
            ErrorCode::NotFound,
            "Project not initialized",
        ))
    }
    pub fn studio_folder(&self, app: &str) -> Result<PathBuf> {
        let (_, dir) = STUDIO_FOLDERS
            .iter()
            .find(|(s, _)| *s == app)
            .ok_or_else(|| OsiError::invalid("Unknown studio"))?;
        self.resolve_for_write(dir)
    }
    pub fn save_review(&self, artifact: &str, review: &Value) -> Result<PathBuf> {
        component(artifact)?;
        self.write_atomic(
            &format!("Reviews/{artifact}/{}.json", uuid_v7()),
            canonical_json(review)?.as_bytes(),
        )
    }
    pub fn publish_run(
        &self,
        app: &str,
        name: &str,
        run: &Value,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<PathBuf> {
        component(name)?;
        if name.contains('.') || run["schema"] != "osi.run/1" {
            return Err(OsiError::invalid("Invalid run"));
        }
        let folder = self.studio_folder(app)?;
        fs::create_dir_all(&folder)?;
        let lock_dir = self.root().join(".osi");
        publish_directory(&lock_dir, &folder, name, |staging| {
            atomic_write(
                &staging.join("osi-run.json"),
                canonical_json(run)?.as_bytes(),
            )?;
            for (file, data) in files {
                component(file)?;
                if file.eq_ignore_ascii_case("osi-run.json") {
                    return Err(OsiError::path());
                }
                atomic_write(&staging.join(file), data)?;
            }
            Ok(())
        })
    }
}

pub(crate) fn publish_directory(
    lock_dir: &Path,
    parent: &Path,
    name: &str,
    write: impl FnOnce(&Path) -> Result<()>,
) -> Result<PathBuf> {
    component(name)?;
    fs::create_dir_all(lock_dir)?;
    let lock_file = open_lock_nofollow(&lock_dir.join("publish.lock"))?;
    FileExt::lock_exclusive(&lock_file)?;
    let dest = parent.join(name);
    reject_link(&dest)?;
    if dest.try_exists()? {
        return Err(OsiError::invalid("Immutable destination already exists"));
    }
    let stage = parent.join(format!(".{}.partial", uuid_v7()));
    fs::create_dir(&stage)?;
    let result = (|| {
        write(&stage)?;
        sync_dir(&stage)?;
        fs::rename(&stage, &dest)?;
        sync_dir(parent)?;
        Ok(dest)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(stage);
    }
    let _ = FileExt::unlock(&lock_file);
    result
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalRef {
    pub root: String,
    pub path: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineRoots {
    pub roots: BTreeMap<String, PathBuf>,
}

impl MachineRoots {
    pub fn load(file: &Path) -> Result<Self> {
        let bytes = read_regular_nofollow(file, 1024 * 1024)?
            .ok_or_else(|| OsiError::new(ErrorCode::NotFound, "Machine roots file not found"))?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| OsiError::invalid("Invalid machine roots"))?;
        serde_yaml_ng::from_str(text).map_err(|_| OsiError::invalid("Invalid machine roots"))
    }
    pub fn resolve(&self, r: &LogicalRef) -> Result<PathBuf> {
        component(&r.root)?;
        let path = self
            .roots
            .get(&r.root)
            .filter(|p| p.is_absolute())
            .ok_or_else(OsiError::path)?;
        reject_link(path)?;
        Vault {
            root: path.canonicalize()?,
        }
        .confined(&r.path, true)
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DigestState {
    Pending,
    Verified,
    Changed,
    Missing,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssetRef {
    pub source: LogicalRef,
    pub size_bytes: u64,
    pub local_copy: Option<String>,
    pub sha256: Option<String>,
    pub state: DigestState,
}
impl AssetRef {
    pub fn check(&mut self, vault: &Vault, roots: &MachineRoots) -> Result<()> {
        let resolved = match &self.local_copy {
            Some(p) => vault.resolve_existing(p),
            None => roots.resolve(&self.source),
        };
        let path = match resolved {
            Err(e) if e.code == ErrorCode::NotFound => {
                self.state = DigestState::Missing;
                return Ok(());
            }
            other => other?,
        };
        let mut f = open_read_nofollow(&path)?;
        let mut digest = Sha256::new();
        let len = std::io::copy(&mut f, &mut digest)?;
        let hash = hex::encode(digest.finalize());
        if len != self.size_bytes || self.sha256.as_ref().is_some_and(|x| x != &hash) {
            self.state = DigestState::Changed
        } else {
            self.sha256 = Some(hash);
            self.state = DigestState::Verified
        }
        Ok(())
    }
}
impl Vault {
    /// Each import publishes a new immutable batch. Large files remain pending until checked.
    pub fn import(
        &self,
        roots: &MachineRoots,
        batch: &str,
        sources: &[LogicalRef],
    ) -> Result<Vec<AssetRef>> {
        component(batch)?;
        let raw = self.resolve_for_write("Raw")?;
        fs::create_dir_all(&raw)?;
        let mut refs = Vec::new();
        let lock_dir = self.root().join(".osi");
        publish_directory(&lock_dir, &raw, batch, |stage| {
            for source in sources {
                let path = roots.resolve(source)?;
                let f = open_read_nofollow(&path)?;
                let meta = f.metadata()?;
                let mut asset = AssetRef {
                    source: source.clone(),
                    size_bytes: meta.len(),
                    local_copy: None,
                    sha256: None,
                    state: DigestState::Pending,
                };
                if meta.len() <= COPY_LIMIT {
                    let mut data = Vec::new();
                    f.take(COPY_LIMIT + 1).read_to_end(&mut data)?;
                    if data.len() as u64 != meta.len() {
                        return Err(OsiError::invalid("Input changed during import"));
                    }
                    let name = uuid_v7();
                    atomic_write(&stage.join(&name), &data)?;
                    asset.local_copy = Some(format!("Raw/{batch}/{name}"));
                    asset.sha256 = Some(sha256_hex(&data));
                    asset.state = DigestState::Verified;
                }
                refs.push(asset)
            }
            let index = serde_json::json!({"schema":"osi.refs/1","refs":refs});
            atomic_write(
                &stage.join("osi-refs.json"),
                canonical_json(&index)?.as_bytes(),
            )
        })?;
        Ok(refs)
    }
}
