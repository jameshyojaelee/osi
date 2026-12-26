//! Typed error definitions for `osi-ms-core`.

use std::path::PathBuf;

/// Errors raised while reading, streaming, decoding, or analyzing MS/chromatography/PDA data.
#[derive(Debug, thiserror::Error)]
pub enum MsCoreError {
    /// Underlying filesystem or stream I/O error.
    #[error("I/O error reading {path}: {source}")]
    Io {
        /// File or logical stream label that failed.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A required parameter or structural element is missing or invalid.
    #[error("missing or invalid parameter {key} in {file}")]
    MissingParameter {
        /// Logical parser or format source (`mzml`, `indexed_mzml`, `pda`, `chromatography`, `adductome`).
        file: &'static str,
        /// Diagnostic detail.
        key: String,
    },
    /// Binary payload is not a whole number of samples.
    #[error("{what} is truncated: {bytes} bytes is not a multiple of sample width {width}")]
    Truncated {
        /// Array or record label.
        what: String,
        /// Observed byte length.
        bytes: usize,
        /// Expected sample width in bytes.
        width: usize,
    },
    /// File, record, or decompressed payload exceeds a strict security/memory cap.
    #[error("{path} exceeds maximum allowed size of {max_bytes} bytes ({actual_bytes} bytes)")]
    TooLarge {
        /// File or logical element that exceeded the cap.
        path: PathBuf,
        /// Observed or lower-bound size in bytes.
        actual_bytes: u64,
        /// Maximum permitted size in bytes.
        max_bytes: usize,
    },
    /// Requested spectrum or chromatogram identifier was not found in the index.
    #[error("{kind} not found: {id}")]
    NotFound {
        /// Kind of record (`"spectrum"` or `"chromatogram"`).
        kind: &'static str,
        /// Requested identifier.
        id: String,
    },
}

/// Compatibility alias so downstream crates migrating from `spectra-io` can re-export 1:1.
pub type SpectraIoError = MsCoreError;

impl MsCoreError {
    pub(crate) fn missing(file: &'static str, key: impl Into<String>) -> Self {
        Self::MissingParameter {
            file,
            key: key.into(),
        }
    }
}
