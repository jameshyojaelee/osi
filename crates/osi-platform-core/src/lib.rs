//! Platform services shared by the `openscienceinfra` CLI and the desktop Hub.
//!
//! Pure Rust with no Tauri or webkit dependency, so every rule here is tested on any host.
//! Depends on `osi-core` only; `osi-supervisor` builds the store and execution lanes on top.

pub mod agent_installer;
pub mod local_cli;
pub mod permissions;
pub mod proxy;
pub mod vault_facade;

pub use local_cli::{
    ClaudeStreamLine, LocalCliId, ModelPreferences, ModelPreset, build_local_cli_args,
    build_local_cli_stream_args, clear_preferred_model, load_model_preferences, model_presets_for,
    parse_claude_stream_json_line, save_model_preferences, set_preferred_model, validate_model_id,
};
pub use permissions::{PermissionDiff, PermissionSet, UpgradeConsentToken, diff_permissions};
pub use vault_facade::{ReviewInput, ReviewReceipt, VaultFacade};
