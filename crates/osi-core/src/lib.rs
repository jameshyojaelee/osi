#![forbid(unsafe_code)]
//! Portable OSI contracts. Desktop process, transport and job state live in the supervisor.
pub mod caller;
pub mod canonical;
pub mod design;
pub mod envelope;
pub mod error;
pub mod handoff;
pub mod ledger;
pub mod manifest;
pub mod privacy;
pub mod recipe;
pub mod schema_gate;
pub mod style {
    pub use crate::envelope::{OKABE_ITO, StyleContract};
}
pub mod svg_firewall;
pub mod tuf;
pub mod vault;

pub use error::{ErrorCode, OsiError, Result};

/// Compiles the Rust example in the workspace README.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
struct Readme;
