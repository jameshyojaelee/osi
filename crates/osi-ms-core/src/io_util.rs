//! Bounded file I/O and SHA-256 helpers shared across `osi-ms-core` readers.

use std::fs;
use std::io::Read;
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::error::MsCoreError;

/// Compute the lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Open a regular file without following symbolic links (on Unix), rejecting directories, FIFOs,
/// and device nodes.
pub(crate) fn open_regular_file_nofollow(
    path: &Path,
) -> Result<(fs::File, fs::Metadata), MsCoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let sym = fs::symlink_metadata(path).map_err(|source| MsCoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if sym.file_type().is_symlink() {
            return Err(MsCoreError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to follow symbolic link",
                ),
            });
        }
        if !sym.is_file() {
            return Err(MsCoreError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to open non-regular file (FIFO/device/directory)",
                ),
            });
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|source| MsCoreError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        let meta = file.metadata().map_err(|source| MsCoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !meta.is_file() {
            return Err(MsCoreError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "opened descriptor is not a regular file",
                ),
            });
        }
        Ok((file, meta))
    }
    #[cfg(not(unix))]
    {
        let file = fs::File::open(path).map_err(|source| MsCoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let meta = file.metadata().map_err(|source| MsCoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if !meta.is_file() {
            return Err(MsCoreError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "opened descriptor is not a regular file",
                ),
            });
        }
        Ok((file, meta))
    }
}

/// Read a regular file into memory while enforcing a hard `max_bytes` cap.
pub(crate) fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, MsCoreError> {
    let (file, meta) = open_regular_file_nofollow(path)?;
    let meta_len = meta.len();
    if meta_len > max_bytes as u64 {
        return Err(MsCoreError::TooLarge {
            path: path.to_path_buf(),
            actual_bytes: meta_len,
            max_bytes,
        });
    }
    let initial_cap = usize::try_from(meta_len).unwrap_or(0).min(max_bytes);
    let mut bytes = Vec::with_capacity(initial_cap);
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|source| MsCoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > max_bytes {
        return Err(MsCoreError::TooLarge {
            path: path.to_path_buf(),
            actual_bytes: bytes.len() as u64,
            max_bytes,
        });
    }
    Ok(bytes)
}
