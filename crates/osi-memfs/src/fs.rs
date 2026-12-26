//! In-memory virtual filesystem subset of `std::fs`, held in one process-wide tree.
//!
//! Semantics follow Unix where scientific engines depend on them: parents must exist,
//! `create_new` is exclusive, `rename` replaces files and moves directories, and an open
//! [`File`] keeps its contents after the path is renamed or removed. There are no symlinks or
//! OS permissions.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Cursor, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

type Contents = Arc<Mutex<Vec<u8>>>;

#[derive(Clone, Debug)]
enum Node {
    Dir,
    File(Contents),
}

/// Absolute, normalized path -> node. The root `/` and [`crate::env::temp_dir`] always exist.
static TREE: Mutex<BTreeMap<PathBuf, Node>> = Mutex::new(BTreeMap::new());

/// Every critical section leaves the data consistent, so a panic elsewhere cannot corrupt it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn tree() -> MutexGuard<'static, BTreeMap<PathBuf, Node>> {
    let mut tree = lock(&TREE);
    if tree.is_empty() {
        tree.insert(PathBuf::from("/"), Node::Dir);
        tree.insert(crate::env::temp_dir(), Node::Dir);
    }
    tree
}

/// Relative paths resolve against `/`; `.` and `..` are folded and clamped at `/`.
/// (`Path::is_absolute` is always false on `wasm32-unknown-unknown`, so it must not be used here.)
fn absolute(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    out
}

/// Resolves `candidate` strictly beneath `root`, rejecting any path-traversal attempt (`..`,
/// absolute paths escaping `root`, or prefix components).
///
/// # Errors
/// Returns [`ErrorKind::InvalidInput`] if `candidate` contains a root/prefix component or
/// traverses above `root`.
pub fn resolve_under<P: AsRef<Path>, Q: AsRef<Path>>(root: P, candidate: Q) -> io::Result<PathBuf> {
    let root_abs = absolute(root.as_ref());
    let cand = candidate.as_ref();
    let mut depth: usize = 0;
    let mut out = root_abs.clone();

    for component in cand.components() {
        match component {
            Component::Normal(seg) => {
                out.push(seg);
                depth += 1;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(error(
                        ErrorKind::InvalidInput,
                        "path traversal escapes root directory",
                        cand,
                    ));
                }
                out.pop();
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(error(
                    ErrorKind::InvalidInput,
                    "absolute or prefixed path is not allowed under sandbox root",
                    cand,
                ));
            }
        }
    }

    if !out.starts_with(&root_abs) {
        return Err(error(
            ErrorKind::InvalidInput,
            "resolved path escapes root directory",
            cand,
        ));
    }
    Ok(out)
}

fn not_found(path: &Path) -> io::Error {
    io::Error::new(
        ErrorKind::NotFound,
        format!("no such file or directory: {}", path.display()),
    )
}

fn error(kind: ErrorKind, what: &str, path: &Path) -> io::Error {
    io::Error::new(kind, format!("{what}: {}", path.display()))
}

fn require_parent(tree: &BTreeMap<PathBuf, Node>, path: &Path) -> io::Result<()> {
    match path.parent().map(|parent| (parent, tree.get(parent))) {
        None | Some((_, Some(Node::Dir))) => Ok(()),
        Some((parent, Some(Node::File(_)))) => {
            Err(error(ErrorKind::NotADirectory, "not a directory", parent))
        }
        Some((parent, None)) => Err(not_found(parent)),
    }
}

/// File type classification for a virtual filesystem entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileType {
    dir: bool,
}

impl FileType {
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        self.dir
    }

    #[must_use]
    pub const fn is_file(&self) -> bool {
        !self.dir
    }

    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        false
    }
}

/// Metadata snapshot for a file or directory in the virtual filesystem.
#[derive(Clone, Debug)]
pub struct Metadata {
    file_type: FileType,
    len: u64,
}

impl Metadata {
    fn of(node: &Node) -> Self {
        Self {
            file_type: FileType {
                dir: matches!(node, Node::Dir),
            },
            len: match node {
                Node::Dir => 0,
                Node::File(contents) => lock(contents).len() as u64,
            },
        }
    }

    #[must_use]
    pub const fn file_type(&self) -> FileType {
        self.file_type
    }

    #[must_use]
    pub const fn is_dir(&self) -> bool {
        self.file_type.dir
    }

    #[must_use]
    pub const fn is_file(&self) -> bool {
        !self.file_type.dir
    }

    #[must_use]
    #[allow(clippy::len_without_is_empty)] // matches std::fs::Metadata
    pub const fn len(&self) -> u64 {
        self.len
    }
}

pub fn metadata<P: AsRef<Path>>(path: P) -> io::Result<Metadata> {
    let path = path.as_ref();
    tree()
        .get(&absolute(path))
        .map(Metadata::of)
        .ok_or_else(|| not_found(path))
}

pub fn symlink_metadata<P: AsRef<Path>>(path: P) -> io::Result<Metadata> {
    metadata(path)
}

pub fn exists<P: AsRef<Path>>(path: P) -> io::Result<bool> {
    Ok(tree().contains_key(&absolute(path.as_ref())))
}

pub fn canonicalize<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
    metadata(path.as_ref()).map(|_| absolute(path.as_ref()))
}

pub fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let contents = lock(&file.contents);
    Ok(contents.clone())
}

pub fn read_to_string<P: AsRef<Path>>(path: P) -> io::Result<String> {
    String::from_utf8(read(path)?).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

pub fn write<P: AsRef<Path>, C: AsRef<[u8]>>(path: P, contents: C) -> io::Result<()> {
    File::create(path)?.write_all(contents.as_ref())
}

pub fn copy<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<u64> {
    let bytes = read(from)?;
    let len = bytes.len() as u64;
    write(to, &bytes)?;
    Ok(len)
}

pub fn create_dir<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = absolute(path.as_ref());
    let mut tree = tree();
    if tree.contains_key(&path) {
        return Err(error(ErrorKind::AlreadyExists, "already exists", &path));
    }
    require_parent(&tree, &path)?;
    tree.insert(path, Node::Dir);
    Ok(())
}

pub fn create_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = absolute(path.as_ref());
    let mut tree = tree();
    if let Some(file) = path
        .ancestors()
        .find(|p| matches!(tree.get(*p), Some(Node::File(_))))
    {
        return Err(error(ErrorKind::NotADirectory, "not a directory", file));
    }
    for dir in path.ancestors() {
        tree.entry(dir.to_path_buf()).or_insert(Node::Dir);
    }
    Ok(())
}

/// Minimal `std::fs::DirBuilder` stand-in for `wasm32-unknown-unknown`.
#[derive(Clone, Debug, Default)]
pub struct DirBuilder {
    recursive: bool,
}

impl DirBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self { recursive: false }
    }

    pub fn recursive(&mut self, recursive: bool) -> &mut Self {
        self.recursive = recursive;
        self
    }

    pub fn create<P: AsRef<Path>>(&self, path: P) -> io::Result<()> {
        if self.recursive {
            create_dir_all(path)
        } else {
            create_dir(path)
        }
    }
}

pub fn remove_file<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = absolute(path.as_ref());
    let mut tree = tree();
    match tree.get(&path) {
        Some(Node::File(_)) => {
            tree.remove(&path);
            Ok(())
        }
        Some(Node::Dir) => Err(error(ErrorKind::IsADirectory, "is a directory", &path)),
        None => Err(not_found(&path)),
    }
}

pub fn remove_dir<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = absolute(path.as_ref());
    if path == Path::new("/") {
        return Err(error(
            ErrorKind::PermissionDenied,
            "cannot remove root directory",
            &path,
        ));
    }
    let mut tree = tree();
    match tree.get(&path) {
        Some(Node::Dir) => {
            if tree.keys().any(|p| p != &path && p.starts_with(&path)) {
                return Err(error(ErrorKind::DirectoryNotEmpty, "not empty", &path));
            }
            tree.remove(&path);
            Ok(())
        }
        Some(Node::File(_)) => Err(error(ErrorKind::NotADirectory, "not a directory", &path)),
        None => Err(not_found(&path)),
    }
}

pub fn remove_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = absolute(path.as_ref());
    let mut tree = tree();
    match tree.get(&path) {
        Some(Node::Dir) => {
            tree.retain(|p, _| !p.starts_with(&path));
            Ok(())
        }
        Some(Node::File(_)) => Err(error(ErrorKind::NotADirectory, "not a directory", &path)),
        None => Err(not_found(&path)),
    }
}

pub fn rename<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<()> {
    let (from, to) = (absolute(from.as_ref()), absolute(to.as_ref()));
    let mut tree = tree();
    let source = tree.get(&from).cloned().ok_or_else(|| not_found(&from))?;
    require_parent(&tree, &to)?;
    if from == to {
        return Ok(());
    }
    match (&source, tree.get(&to)) {
        (_, None) | (Node::File(_), Some(Node::File(_))) => {}
        (Node::File(_), Some(Node::Dir)) => {
            return Err(error(ErrorKind::IsADirectory, "is a directory", &to));
        }
        (Node::Dir, Some(Node::File(_))) => {
            return Err(error(ErrorKind::NotADirectory, "not a directory", &to));
        }
        (Node::Dir, Some(Node::Dir)) => {
            if tree.keys().any(|p| p != &to && p.starts_with(&to)) {
                return Err(error(ErrorKind::DirectoryNotEmpty, "not empty", &to));
            }
        }
    }
    if to.starts_with(&from) {
        return Err(error(ErrorKind::InvalidInput, "cannot move into itself", &to));
    }
    let moved: Vec<PathBuf> = tree
        .keys()
        .filter(|p| p.starts_with(&from))
        .cloned()
        .collect();
    for old in moved {
        let node = tree.remove(&old).expect("listed above");
        let new = match old.strip_prefix(&from) {
            Ok(rest) if !rest.as_os_str().is_empty() => to.join(rest),
            _ => to.clone(),
        };
        tree.insert(new, node);
    }
    Ok(())
}

/// Directory entry yielded by [`ReadDir`].
#[derive(Debug)]
pub struct DirEntry {
    path: PathBuf,
    metadata: Metadata,
}

impl DirEntry {
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    #[must_use]
    pub fn file_name(&self) -> OsString {
        self.path.file_name().unwrap_or_default().to_owned()
    }

    pub fn file_type(&self) -> io::Result<FileType> {
        Ok(self.metadata.file_type())
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        Ok(self.metadata.clone())
    }
}

/// Snapshot of a directory, in lexicographic path order.
#[derive(Debug)]
pub struct ReadDir(std::vec::IntoIter<DirEntry>);

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(Ok)
    }
}

pub fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<ReadDir> {
    let given = path.as_ref();
    let dir = absolute(given);
    let tree = tree();
    match tree.get(&dir) {
        Some(Node::Dir) => {}
        Some(Node::File(_)) => {
            return Err(error(ErrorKind::NotADirectory, "not a directory", given));
        }
        None => return Err(not_found(given)),
    }
    let entries: Vec<DirEntry> = tree
        .iter()
        .filter(|(p, _)| p.parent() == Some(&dir))
        .map(|(p, node)| DirEntry {
            // Like std, entries keep the prefix the caller used.
            path: given.join(p.file_name().unwrap_or_default()),
            metadata: Metadata::of(node),
        })
        .collect();
    Ok(ReadDir(entries.into_iter()))
}

/// Options and flags which can be used to configure how a virtual [`File`] is opened.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
}

impl OpenOptions {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn read(&mut self, on: bool) -> &mut Self {
        self.read = on;
        self
    }

    pub fn write(&mut self, on: bool) -> &mut Self {
        self.write = on;
        self
    }

    pub fn append(&mut self, on: bool) -> &mut Self {
        self.append = on;
        self
    }

    pub fn truncate(&mut self, on: bool) -> &mut Self {
        self.truncate = on;
        self
    }

    pub fn create(&mut self, on: bool) -> &mut Self {
        self.create = on;
        self
    }

    pub fn create_new(&mut self, on: bool) -> &mut Self {
        self.create_new = on;
        self
    }

    pub fn open<P: AsRef<Path>>(&self, path: P) -> io::Result<File> {
        let given = path.as_ref();
        let path = absolute(given);
        let mut tree = tree();
        let writable = self.write || self.append;
        let contents = match tree.get(&path) {
            Some(_) if self.create_new => {
                return Err(error(ErrorKind::AlreadyExists, "already exists", given));
            }
            Some(Node::Dir) => return Err(error(ErrorKind::IsADirectory, "is a directory", given)),
            Some(Node::File(contents)) => {
                if self.truncate && self.write {
                    lock(contents).clear();
                }
                contents.clone()
            }
            None if self.create || self.create_new => {
                require_parent(&tree, &path)?;
                let contents = Contents::default();
                tree.insert(path, Node::File(contents.clone()));
                contents
            }
            None => return Err(not_found(given)),
        };
        let position = if self.append {
            lock(&contents).len() as u64
        } else {
            0
        };
        Ok(File {
            contents,
            position,
            readable: self.read,
            writable,
            append: self.append,
        })
    }
}

/// Handle to an open in-memory file supporting `Read`, `Write`, and `Seek`.
#[derive(Debug)]
pub struct File {
    contents: Contents,
    position: u64,
    readable: bool,
    writable: bool,
    append: bool,
}

impl File {
    pub fn open<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        OpenOptions::new().read(true).open(path)
    }

    pub fn create<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        Ok(Metadata::of(&Node::File(self.contents.clone())))
    }

    pub fn sync_all(&self) -> io::Result<()> {
        Ok(())
    }

    /// Runs one cursor operation at the current position and stores the new position.
    fn with_cursor<T>(
        &mut self,
        op: impl FnOnce(&mut Cursor<&mut Vec<u8>>) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut contents = lock(&self.contents);
        let mut cursor = Cursor::new(&mut *contents);
        cursor.set_position(self.position);
        let result = op(&mut cursor);
        self.position = cursor.position();
        result
    }
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.readable {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "file not opened for reading",
            ));
        }
        self.with_cursor(|cursor| cursor.read(buf))
    }
}

impl Write for File {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.writable {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "file not opened for writing",
            ));
        }
        if self.append {
            let mut contents = lock(&self.contents);
            contents.extend_from_slice(buf);
            self.position = contents.len() as u64;
            return Ok(buf.len());
        }
        self.with_cursor(|cursor| cursor.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for File {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.with_cursor(|cursor| cursor.seek(pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The map is shared by all tests, so each test works in its own isolated directory.
    fn dir(name: &str) -> PathBuf {
        let dir = crate::env::temp_dir().join(name);
        create_dir(&dir).unwrap();
        dir
    }

    fn kind<T: std::fmt::Debug>(result: io::Result<T>) -> ErrorKind {
        result.unwrap_err().kind()
    }

    #[test]
    fn files_need_a_parent_and_create_new_is_exclusive() {
        let dir = dir("create");
        assert_eq!(kind(write(dir.join("a/b"), "x")), ErrorKind::NotFound);
        write(dir.join("f"), "one").unwrap();
        write(dir.join("f"), "2").unwrap();
        assert_eq!(read_to_string(dir.join("f")).unwrap(), "2");
        assert!(exists(dir.join("f")).unwrap());
        assert!(!exists(dir.join("missing")).unwrap());
        assert_eq!(kind(write(dir.join("f/x"), "")), ErrorKind::NotADirectory);
        assert_eq!(
            kind(create_dir_all(dir.join("f/x"))),
            ErrorKind::NotADirectory
        );
        let exclusive = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("f"));
        assert_eq!(kind(exclusive), ErrorKind::AlreadyExists);
        assert_eq!(kind(read(&dir)), ErrorKind::IsADirectory);
    }

    #[test]
    fn read_dir_lists_direct_children_with_the_callers_prefix() {
        let dir = dir("list");
        create_dir_all(dir.join("sub/deep")).unwrap();
        write(dir.join("a"), [0; 3]).unwrap();
        // A sibling sharing the name prefix must not leak in.
        create_dir(crate::env::temp_dir().join("list-other")).unwrap();
        let found: Vec<(PathBuf, bool, u64)> = read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.path(), e.file_type().unwrap().is_dir(), e.metadata.len()))
            .collect();
        assert_eq!(
            found,
            [(dir.join("a"), false, 3), (dir.join("sub"), true, 0)]
        );
    }

    #[test]
    fn nested_dirs_and_remove_dir_enforce_emptiness() {
        let root = dir("nested");
        create_dir_all(root.join("l1/l2/l3")).unwrap();
        write(root.join("l1/l2/l3/file.bin"), b"payload").unwrap();
        assert_eq!(
            kind(remove_dir(root.join("l1/l2/l3"))),
            ErrorKind::DirectoryNotEmpty
        );
        remove_file(root.join("l1/l2/l3/file.bin")).unwrap();
        remove_dir(root.join("l1/l2/l3")).unwrap();
        assert!(!exists(root.join("l1/l2/l3")).unwrap());
        assert_eq!(kind(remove_dir("/")), ErrorKind::PermissionDenied);
    }

    #[test]
    fn rename_moves_trees_and_replaces_files() {
        let dir = dir("rename");
        create_dir_all(dir.join("from/x")).unwrap();
        write(dir.join("from/x/f"), "deep").unwrap();
        rename(dir.join("from"), dir.join("to")).unwrap();
        assert_eq!(read(dir.join("to/x/f")).unwrap(), b"deep");
        assert_eq!(kind(metadata(dir.join("from/x"))), ErrorKind::NotFound);

        write(dir.join("new"), "new").unwrap();
        write(dir.join("old"), "old").unwrap();
        rename(dir.join("new"), dir.join("old")).unwrap();
        assert_eq!(read(dir.join("old")).unwrap(), b"new");
        assert_eq!(
            kind(rename(dir.join("old"), dir.join("to"))),
            ErrorKind::IsADirectory
        );
        assert_eq!(
            kind(rename(dir.join("to"), dir.join("to/x/in"))),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn remove_dir_all_spares_siblings_and_open_files() {
        let dir = dir("remove");
        create_dir(dir.join("a")).unwrap();
        create_dir(dir.join("ab")).unwrap();
        write(dir.join("a/f"), "kept").unwrap();
        let mut open = File::open(dir.join("a/f")).unwrap();
        remove_dir_all(dir.join("a")).unwrap();
        assert!(metadata(dir.join("ab")).is_ok());
        assert!(metadata(dir.join("a/f")).is_err());
        let mut text = String::new();
        open.read_to_string(&mut text).unwrap();
        assert_eq!(text, "kept");
    }

    #[test]
    fn handles_seek_append_copy_and_overwrite_in_place() {
        let dir = dir("seek");
        let mut file = File::create(dir.join("f")).unwrap();
        file.write_all(b"0123456789").unwrap();
        file.seek(SeekFrom::Start(2)).unwrap();
        file.write_all(b"ab").unwrap();
        assert_eq!(file.seek(SeekFrom::End(-1)).unwrap(), 9);
        assert_eq!(read(dir.join("f")).unwrap(), b"01ab456789");
        assert_eq!(kind(file.read(&mut [0])), ErrorKind::PermissionDenied);

        let mut app = OpenOptions::new().append(true).open(dir.join("f")).unwrap();
        app.write_all(b"XYZ").unwrap();
        assert_eq!(read(dir.join("f")).unwrap(), b"01ab456789XYZ");

        let copied = copy(dir.join("f"), dir.join("f_copy")).unwrap();
        assert_eq!(copied, 13);
        assert_eq!(read(dir.join("f_copy")).unwrap(), b"01ab456789XYZ");
    }

    #[test]
    fn paths_are_canonicalized_and_clamped_at_root() {
        let root = dir("canon");
        create_dir_all(root.join("a/b")).unwrap();
        write(root.join("a/b/data.txt"), "ok").unwrap();

        assert_eq!(absolute(Path::new("a/./b/../c")), Path::new("/a/c"));
        assert_eq!(absolute(Path::new("/../../../x")), Path::new("/x"));
        assert_eq!(canonicalize(".").unwrap(), Path::new("/"));
        assert_eq!(
            canonicalize(root.join("a/./b/../b/data.txt")).unwrap(),
            root.join("a/b/data.txt")
        );
        assert_eq!(kind(canonicalize(root.join("nonexistent"))), ErrorKind::NotFound);
    }

    #[test]
    fn resolve_under_rejects_traversal_and_absolute_escapes() {
        let root = Path::new("/tmp/sandbox");
        assert_eq!(
            resolve_under(root, "runs/2026/sample.mzML").unwrap(),
            Path::new("/tmp/sandbox/runs/2026/sample.mzML")
        );
        assert_eq!(
            resolve_under(root, "runs/./sub/../sample.mzML").unwrap(),
            Path::new("/tmp/sandbox/runs/sample.mzML")
        );
        assert_eq!(
            kind(resolve_under(root, "../escape.txt")),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(resolve_under(root, "a/../../etc/passwd")),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            kind(resolve_under(root, "/etc/passwd")),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn dir_builder_handles_non_recursive_and_recursive_creation() {
        let root = dir("dir-builder");
        assert_eq!(
            kind(DirBuilder::new().create(root.join("missing/leaf"))),
            ErrorKind::NotFound
        );
        DirBuilder::new().create(root.join("single")).unwrap();
        assert!(metadata(root.join("single")).unwrap().is_dir());
        assert_eq!(
            kind(DirBuilder::new().create(root.join("single"))),
            ErrorKind::AlreadyExists
        );

        let mut builder = DirBuilder::new();
        builder.recursive(true);
        builder.create(root.join("deep/a/b")).unwrap();
        assert!(metadata(root.join("deep/a/b")).unwrap().is_dir());
        builder.create(root.join("deep/a/b")).unwrap();
    }
}
