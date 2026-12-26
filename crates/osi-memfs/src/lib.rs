#![forbid(unsafe_code)]
//! `std` stand-in for `wasm32-unknown-unknown` browser builds: in-memory virtual filesystem and
//! host-injected deterministic clock.
//!
//! On `wasm32-unknown-unknown`, every `std::fs` call fails, and `Instant::now`, `SystemTime::now`,
//! `env::temp_dir`, and `process::id` panic. Shared scientific engines (such as `osi-ms-core`,
//! BondSmith, and ChromSmith) use all of them, so crates targeting the browser declare:
//!
//! ```ignore
//! #[cfg(target_arch = "wasm32")]
//! extern crate osi_memfs as std;
//! ```
//!
//! Their unchanged `std::…` paths resolve here: the real `std`, with [`fs`], [`time`], [`env`],
//! and [`process`] replaced. Native builds never compile that line and continue using the real
//! `std` directly.
//!
//! Note: `Path::exists`, `Path::is_file`, `Path::is_dir`, and `Path::canonicalize` are inherent
//! methods on `std::path::Path` that always reach the real `std::fs`, so on `wasm32` they report
//! "missing" for every path. Code shared with `wasm32` must query `fs::metadata` (or
//! `fs::canonicalize`) instead.

pub use std::*;

pub mod fs;
pub mod time;

/// `std::env` with a temp directory and current directory that exist in the in-memory filesystem.
pub mod env {
    pub use ::std::env::*;
    use ::std::path::PathBuf;

    /// Returns the root temporary directory inside the virtual filesystem (`/tmp`).
    #[must_use]
    pub fn temp_dir() -> PathBuf {
        PathBuf::from("/tmp")
    }

    /// Returns the virtual current working directory (`/`).
    pub fn current_dir() -> ::std::io::Result<PathBuf> {
        Ok(PathBuf::from("/"))
    }
}

/// `std::process` with a constant process id (single logical process inside a browser tab/worker).
pub mod process {
    pub use std::process::*;

    /// Returns the constant virtual process id (`1`).
    #[must_use]
    pub const fn id() -> u32 {
        1
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn env_and_process_defaults_are_deterministic() {
        assert_eq!(crate::env::temp_dir(), Path::new("/tmp"));
        assert_eq!(crate::env::current_dir().unwrap(), Path::new("/"));
        assert_eq!(crate::process::id(), 1);
    }
}
